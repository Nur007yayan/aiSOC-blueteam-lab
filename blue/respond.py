#!/usr/bin/env python3
"""
BLUE TEAM - Containment: kelola blocklist IP di WAF + reload.
  python blue/respond.py block 172.18.0.1 --reason "SQLi berulang"
  python blue/respond.py unblock 172.18.0.1
  python blue/respond.py list
  python blue/respond.py reload
Catatan: blokir hanya efektif saat WAF_MODE=On (./blue.sh waf on).
"""
import argparse
import ipaddress
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from lab.groq_ai import ROOT, cfg  # noqa: E402

BLOCKLIST = ROOT / "waf" / "blocklist.txt"
ACTIONS = ROOT / "results" / "response_actions.jsonl"
WAF = "blue-waf"


def read_list():
    return [l.strip() for l in BLOCKLIST.read_text().splitlines() if l.strip() and not l.startswith("#")]


def write_list(ips):
    header = "# Blocklist IP Blue Team (satu IP/CIDR per baris). Dikelola oleh: ./blue.sh block|unblock\n"
    # tulis in-place (inode sama) supaya bind-mount docker ikut ter-update
    with BLOCKLIST.open("r+") as f:
        f.seek(0)
        f.write(header + "\n".join(ips or ["192.0.2.250"]) + "\n")
        f.truncate()


def reload_waf():
    r = subprocess.run(["docker", "exec", WAF, "nginx", "-s", "reload"], capture_output=True, text=True)
    print("[+] WAF di-reload" if r.returncode == 0 else f"[!] Reload gagal: {r.stderr.strip()}")


def log_action(action, ip, reason):
    ACTIONS.parent.mkdir(exist_ok=True)
    with ACTIONS.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"time": datetime.now().isoformat(timespec="seconds"),
                            "action": action, "ip": ip, "reason": reason}) + "\n")


def block(ip, reason="manual", reload=True):
    ipaddress.ip_network(ip, strict=False)  # validasi
    ips = [i for i in read_list() if i != "192.0.2.250"]
    if ip in ips:
        print(f"[=] {ip} sudah di blocklist")
        return False
    write_list(ips + [ip])
    log_action("block", ip, reason)
    print(f"[+] BLOCK {ip}  ({reason})")
    if cfg("WAF_MODE", "DetectionOnly") != "On":
        print("[!] WAF_MODE bukan 'On' -> blokir belum dieksekusi. Jalankan: ./blue.sh waf on")
    if reload:
        reload_waf()
    return True


def unblock(ip):
    ips = read_list()
    if ip not in ips:
        print(f"[=] {ip} tidak ada di blocklist")
        return
    write_list([i for i in ips if i != ip])
    log_action("unblock", ip, "manual")
    print(f"[+] UNBLOCK {ip}")
    reload_waf()


def main():
    ap = argparse.ArgumentParser(description="Blue Team containment (blocklist WAF)")
    ap.add_argument("action", choices=["block", "unblock", "list", "reload"])
    ap.add_argument("ip", nargs="?")
    ap.add_argument("--reason", default="manual")
    a = ap.parse_args()
    if a.action in ("block", "unblock") and not a.ip:
        sys.exit("[!] IP wajib diisi")
    if a.action == "block":
        block(a.ip, a.reason)
    elif a.action == "unblock":
        unblock(a.ip)
    elif a.action == "list":
        print("\n".join(read_list()) or "(kosong)")
    else:
        reload_waf()


if __name__ == "__main__":
    main()
