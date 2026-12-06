#!/usr/bin/env python3
"""
BLUE TEAM - Monitor log WAF (Nginx access log + ModSecurity audit JSON) secara real-time.
1. Deteksi rule-based (regex signature) -> alert instan di terminal
2. Tiap N detik, batch alert dikirim ke Groq AI -> analisa SOC + rekomendasi mitigasi
3. (opsional) Auto-response: IP dengan alert >= ambang otomatis masuk blocklist WAF
Output: results/blue/alerts_<tanggal>.jsonl dan results/blue/soc_analysis_<tanggal>.md

Pakai:  python blue/monitor.py                 (live, Ctrl+C untuk stop)
        python blue/monitor.py --from-start    (analisa log yang sudah ada juga)
        python blue/monitor.py --once          (scan sekali lalu keluar)
        python blue/monitor.py --auto-block 10      (blokir IP setelah 10 alert)
"""
import argparse
import json
import re
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote_plus

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from lab.groq_ai import ROOT, SOC_SYSTEM, ask, cfg  # noqa: E402
from blue.respond import block  # noqa: E402

LOGDIR = ROOT / "logs" / "waf"
ACCESS = LOGDIR / "access.log"
AUDIT = LOGDIR / "audit.log"
OUT = ROOT / "results"
OUT.mkdir(parents=True, exist_ok=True)
DAY = datetime.now().strftime("%Y%m%d")
ALERTS = OUT / f"alerts_{DAY}.jsonl"
ANALYSIS = OUT / f"soc_analysis_{DAY}.md"

SIGNATURES = {
    "SQL Injection":     (r"(\bunion\b.+\bselect\b|'\s*or\s*'?\d*'?\s*=|@@version|information_schema|sleep\(|--\s|#$)", "HIGH", "T1190"),
    "XSS":               (r"(<script|onerror\s*=|onload\s*=|javascript:|alert\(|document\.cookie)", "MEDIUM", "T1189"),
    "Command Injection": (r"([;|&`]\s*(id|whoami|uname|cat|ls|nc|bash|sh|wget|curl)\b|\$\()", "CRITICAL", "T1059"),
    "Path Traversal/LFI":(r"(\.\./|\.\.%2f|/etc/passwd|/etc/shadow|file://|php://)", "HIGH", "T1083"),
    "Scanner/Recon":     (r"(nikto|sqlmap|nmap|whatweb|nuclei|ffuf|gobuster|dirb)", "LOW", "T1595"),
}
ACCESS_RE = re.compile(r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) [^"]*" '
                       r'(?P<status>\d{3}) \S+ "[^"]*" "(?P<ua>[^"]*)"')
COLORS = {"CRITICAL": "\033[95m", "HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[94m"}
RESET = "\033[0m"


class Tail:
    def __init__(self, path: Path, from_start: bool):
        self.path, self.pos = path, 0
        if path.exists() and not from_start:
            self.pos = path.stat().st_size

    def lines(self):
        if not self.path.exists():
            return []
        size = self.path.stat().st_size
        if size < self.pos:  # log di-rotate / dihapus
            self.pos = 0
        with self.path.open("r", errors="ignore") as f:
            f.seek(self.pos)
            data = f.read()
            self.pos = f.tell()
        return [l for l in data.splitlines() if l.strip()]


brute_counter = Counter()


def check_access(line: str):
    m = ACCESS_RE.search(line)
    if not m:
        return []
    d = m.groupdict()
    decoded = unquote_plus(unquote_plus(d["path"]))
    hay = f"{decoded} {d['ua']}"
    alerts = []
    for name, (rx, sev, mitre) in SIGNATURES.items():
        if re.search(rx, hay, re.I):
            alerts.append({"source": "access", "type": name, "severity": sev, "mitre": mitre,
                           "ip": d["ip"], "time": d["time"], "method": d["method"],
                           "path": decoded[:300], "status": int(d["status"]),
                           "result": "DIBLOKIR" if d["status"] == "403" else "LOLOS"})
    if "/vulnerabilities/brute/" in decoded:
        brute_counter[d["ip"]] += 1
        if brute_counter[d["ip"]] in (5, 20, 50):
            alerts.append({"source": "access", "type": "Brute Force", "severity": "HIGH",
                           "mitre": "T1110", "ip": d["ip"], "time": d["time"],
                           "path": "/vulnerabilities/brute/", "status": int(d["status"]),
                           "result": f"{brute_counter[d['ip']]} percobaan login"})
    return alerts


def check_audit(line: str):
    try:
        tx = json.loads(line).get("transaction", {})
    except json.JSONDecodeError:
        return []
    msgs = tx.get("messages") or []
    if not msgs:
        return []
    req = tx.get("request", {})
    rules = [{"id": m.get("details", {}).get("ruleId"), "msg": m.get("message")} for m in msgs][:8]
    code = tx.get("response", {}).get("http_code")
    return [{"source": "modsecurity", "type": "WAF Rule Match", "severity": "HIGH", "mitre": "T1190",
             "ip": tx.get("client_ip"), "time": tx.get("time_stamp"),
             "path": unquote_plus(str(req.get("uri", "")))[:300], "status": code,
             "result": "DIBLOKIR" if code == 403 else "TERDETEKSI (DetectionOnly)", "rules": rules}]


def show(a):
    c = COLORS.get(a["severity"], "")
    print(f"{c}[{a['severity']:8}] {a['type']:<20}{RESET} {a['ip']} -> {a['path'][:90]} "
          f"[{a['status']} {a['result']}]")


def ai_analyze(batch):
    if not batch:
        return
    stats = Counter(a["type"] for a in batch)
    print(f"\n[AI] Mengirim {len(batch)} alert ke Groq untuk analisa SOC ... {dict(stats)}")
    text = ask(SOC_SYSTEM,
               "Analisa batch alert berikut sebagai laporan insiden singkat (Markdown): "
               "ringkasan eksekutif, timeline, tabel serangan (jenis, IP, endpoint, hasil), "
               "MITRE ATT&CK, dan rekomendasi mitigasi prioritas (termasuk contoh rule "
               "ModSecurity / perbaikan kode bila relevan).\n\n"
               + json.dumps(batch[-60:], ensure_ascii=False)[:20000],
               fast=True, max_tokens=3000)
    ts = datetime.now().strftime("%H:%M:%S")
    with ANALYSIS.open("a", encoding="utf-8") as f:
        f.write(f"\n\n## Analisa SOC {ts} ({len(batch)} alert)\n\n{text}\n")
    print(f"[AI] Hasil ditambahkan ke {ANALYSIS}\n" + "-" * 70)
    print(text[:1500] + ("\n..." if len(text) > 1500 else ""))
    print("-" * 70)


def main():
    ap = argparse.ArgumentParser(description="Blue Team SOC monitor + Groq AI")
    ap.add_argument("--from-start", action="store_true", help="baca log dari awal")
    ap.add_argument("--once", action="store_true", help="scan sekali lalu keluar")
    ap.add_argument("--interval", type=int, default=60, help="detik antar analisa AI")
    ap.add_argument("--no-ai", action="store_true")
    ap.add_argument("--auto-block", type=int, default=int(cfg("AUTO_BLOCK_THRESHOLD", "0") or 0),
                    help="blokir IP otomatis setelah N alert (0=mati)")
    a = ap.parse_args()

    if not LOGDIR.exists():
        sys.exit(f"[!] Folder log {LOGDIR} tidak ada. Jalankan lab dulu (docker compose up -d).")
    tails = [(Tail(ACCESS, a.from_start or a.once), check_access),
             (Tail(AUDIT, a.from_start or a.once), check_audit)]
    print(f"[*] Blue Team monitor aktif | log: {LOGDIR} | AI tiap {a.interval}s | Ctrl+C stop")
    batch, last_ai = [], time.time()
    per_ip, blocked_ips = Counter(), set()
    try:
        while True:
            for tail, checker in tails:
                for line in tail.lines():
                    for al in checker(line):
                        show(al)
                        ip = al.get("ip")
                        per_ip[ip] += 1
                        if (a.auto_block and ip and ip not in blocked_ips
                                and per_ip[ip] >= a.auto_block):
                            print(f"\033[41m[AUTO-RESPONSE] {ip} mencapai {per_ip[ip]} alert -> BLOCK\033[0m")
                            block(ip, reason=f"auto: {per_ip[ip]} alert ({al['type']})")
                            blocked_ips.add(ip)
                        batch.append(al)
                        with ALERTS.open("a", encoding="utf-8") as f:
                            f.write(json.dumps(al, ensure_ascii=False) + "\n")
            if a.once:
                break
            if batch and not a.no_ai and time.time() - last_ai >= a.interval:
                ai_analyze(batch)
                batch, last_ai = [], time.time()
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Berhenti.")
    if batch and not a.no_ai:
        ai_analyze(batch)
    print(f"[+] Alert tersimpan: {ALERTS}")


if __name__ == "__main__":
    main()
