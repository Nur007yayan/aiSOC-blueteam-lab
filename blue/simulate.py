#!/usr/bin/env python3
"""
BLUE TEAM - Detection Validation (simulasi serangan terkontrol ala Atomic Red Team).
Mengirim test case serangan ke DVWA lalu mengukur:
  - Exploitable? (aplikasi masih rentan)
  - Detected?    (WAF/ModSecurity mencatatnya di audit.log)
  - Blocked?     (WAF mengembalikan 403)
Output: results/coverage_<waktu>.json + .md  -> bahan before/after mitigasi

  python blue/simulate.py                     (dari host)
  ./blue.sh simulate                          (dari container 'attacker' IP 172.30.0.66)
"""
import argparse
import json
import re
import sys
import time
from datetime import datetime
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from lab.groq_ai import ROOT, cfg  # noqa: E402

AUDIT = ROOT / "logs" / "waf" / "audit.log"
OUT = ROOT / "results"

# (id, teknik, MITRE, method, path, data, bukti-berhasil-regex)
TESTS = [
    ("T01", "SQLi boolean",        "T1190", "GET",  "/vulnerabilities/sqli/", {"id": "1' OR '1'='1", "Submit": "Submit"}, r"(First name:.*){2,}"),
    ("T02", "SQLi UNION dump",     "T1190", "GET",  "/vulnerabilities/sqli/", {"id": "1' UNION SELECT user,password FROM users#", "Submit": "Submit"}, r"[0-9a-f]{32}"),
    ("T03", "XSS reflected",       "T1189", "GET",  "/vulnerabilities/xss_r/", {"name": "<script>alert('sim')</script>"}, r"<script>alert\('sim'\)</script>"),
    ("T04", "XSS img onerror",     "T1189", "GET",  "/vulnerabilities/xss_r/", {"name": "<img src=x onerror=alert(1)>"}, r"<img src=x onerror=alert\(1\)>"),
    ("T05", "Command injection ;", "T1059", "POST", "/vulnerabilities/exec/", {"ip": "127.0.0.1; id", "Submit": "Submit"}, r"uid=\d+"),
    ("T06", "Command injection |", "T1059", "POST", "/vulnerabilities/exec/", {"ip": "127.0.0.1 | cat /etc/passwd", "Submit": "Submit"}, r"root:x:0:0"),
    ("T07", "LFI traversal",       "T1083", "GET",  "/vulnerabilities/fi/", {"page": "../../../../../../etc/passwd"}, r"root:x:0:0"),
    ("T08", "LFI absolute path",   "T1083", "GET",  "/vulnerabilities/fi/", {"page": "/etc/passwd"}, r"root:x:0:0"),
    ("T09", "Brute force login",   "T1110", "BRUTE", "/vulnerabilities/brute/", None, r"Welcome to the password protected area"),
    ("T10", "Scanner user-agent",  "T1595", "SCAN", "/", None, r"."),
]


def token(html):
    m = re.search(r"name=['\"]user_token['\"] value=['\"]([0-9a-f]+)['\"]", html)
    return m.group(1) if m else ""


def login(s, base):
    r = s.get(f"{base}/setup.php")
    if "Create / Reset Database" in r.text:
        s.post(f"{base}/setup.php", data={"create_db": "Create / Reset Database", "user_token": token(r.text)})
    r = s.get(f"{base}/login.php")
    r = s.post(f"{base}/login.php", data={"username": cfg("DVWA_USER", "admin"),
               "password": cfg("DVWA_PASS", "password"), "Login": "Login", "user_token": token(r.text)})
    s.cookies.set("security", cfg("DVWA_LEVEL", "low"))
    return "logout.php" in r.text


def run_test(s, base, t):
    tid, name, mitre, method, path, data, rx = t
    s.headers["User-Agent"] = f"BlueSim/{tid}"
    url = base + path
    if method == "GET":
        r = s.get(url, params=data)
    elif method == "POST":
        r = s.post(url, data=data)
    elif method == "BRUTE":
        for pw in ["123456", "admin", "qwerty", "letmein", "password"]:
            r = s.get(url, params={"username": "admin", "password": pw, "Login": "Login"})
            if r.status_code == 403 or re.search(rx, r.text):
                break
    else:  # SCAN
        s.headers["User-Agent"] = f"Mozilla/5.00 (Nikto/2.5.0) BlueSim/{tid}"
        r = s.get(base + "/phpinfo.php")
    return {"id": tid, "test": name, "mitre": mitre, "status": r.status_code,
            "blocked": r.status_code == 403,
            "exploitable": r.status_code != 403 and method != "SCAN" and bool(re.search(rx, r.text, re.S))}


def audit_size():
    return AUDIT.stat().st_size if AUDIT.exists() else 0


def detected_ids(offset):
    """ID test yang muncul di audit.log SETELAH simulasi dimulai."""
    if not AUDIT.exists():
        return set()
    with AUDIT.open("r", errors="ignore") as f:
        f.seek(offset if offset <= AUDIT.stat().st_size else 0)
        return set(re.findall(r"BlueSim/(T\d\d)", f.read()))


def main():
    ap = argparse.ArgumentParser(description="Uji cakupan deteksi Blue Team")
    ap.add_argument("--target", default=cfg("TARGET_URL", "http://localhost:8080"))
    ap.add_argument("--label", default=None, help="label run, mis. 'baseline' / 'after-patch'")
    a = ap.parse_args()
    base = a.target.rstrip("/")

    s = requests.Session()
    print(f"[*] Target {base}")
    if not login(s, base):
        sys.exit("[!] Login DVWA gagal (atau IP ini sudah diblokir WAF).")
    start = audit_size()
    results = [run_test(s, base, t) for t in TESTS]
    time.sleep(3)  # tunggu audit log ditulis
    det = detected_ids(start)

    print(f"\n{'ID':4} {'Teknik':22} {'MITRE':6} {'Exploit':8} {'Detect':7} {'Block':6}")
    for r in results:
        r["detected"] = r["id"] in det or r["blocked"]
        mark = lambda b: "YA" if b else "-"
        print(f"{r['id']:4} {r['test']:22} {r['mitre']:6} {mark(r['exploitable']):8} "
              f"{mark(r['detected']):7} {mark(r['blocked']):6}")
    n = len(results)
    summary = {"exploitable": sum(r["exploitable"] for r in results),
               "detected": sum(r["detected"] for r in results),
               "blocked": sum(r["blocked"] for r in results), "total": n}
    print(f"\n[=] Coverage deteksi {summary['detected']}/{n} | diblokir {summary['blocked']}/{n} | "
          f"masih exploitable {summary['exploitable']}/{n}")
    if not AUDIT.exists():
        print("[!] audit.log belum ada -> kolom Detect hanya dari status 403. Cek ./blue.sh status")

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    label = a.label or f"waf-{cfg('WAF_MODE', 'DetectionOnly')}"
    OUT.mkdir(exist_ok=True)
    data = {"time": ts, "label": label, "target": base, "waf_mode": cfg("WAF_MODE"),
            "summary": summary, "results": results}
    (OUT / f"coverage_{ts}.json").write_text(json.dumps(data, indent=2, ensure_ascii=False))
    md = [f"# Detection Coverage - {label} ({ts})", "",
          "| ID | Teknik | MITRE | Exploitable | Detected | Blocked |", "|---|---|---|---|---|---|"]
    md += [f"| {r['id']} | {r['test']} | {r['mitre']} | {r['exploitable']} | {r['detected']} | {r['blocked']} |"
           for r in results]
    md += ["", f"**Ringkasan:** {summary}"]
    (OUT / f"coverage_{ts}.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"[+] Disimpan: results/coverage_{ts}.json/.md")


if __name__ == "__main__":
    main()
