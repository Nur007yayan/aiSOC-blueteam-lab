#!/usr/bin/env bash
# BLUE TEAM - Triage & engineering dengan Shell GPT (backend Groq)
# Pakai: blue/triage.sh [summary|ioc|rules|fix-code|harden|hunt]
set -euo pipefail
cd "$(dirname "$0")/.."
MODE="${1:-summary}"
TS=$(date +%Y%m%d_%H%M%S); mkdir -p results
ACC="logs/waf/access.log"; AUD="logs/waf/audit.log"
[ -f "$ACC" ] || { echo "[!] $ACC belum ada. Nyalakan lab & jalankan simulasi dulu."; exit 1; }

SUSPECT=$(grep -Ei "union|select|script|onerror|\.\./|etc/passwd|%3B|%7C|%27|/brute/|nikto|sqlmap" "$ACC" | tail -n 80 || true)
RULES=$( [ -f "$AUD" ] && grep -o '"message":"[^"]*"' "$AUD" | sort | uniq -c | sort -rn | head -30 || true)
TOPIP=$(awk '{print $1}' "$ACC" | sort | uniq -c | sort -rn | head -10)

case "$MODE" in
  summary)  # ringkasan insiden
    sgpt --role blue-team "Buat ringkasan insiden dari log WAF lab DVWA.
Top IP (jumlah request):
$TOPIP
Request mencurigakan:
$SUSPECT
Rule ModSecurity terpicu:
$RULES" | tee "results/triage_summary_$TS.md" ;;
  ioc)      # ekstrak IOC
    sgpt --role blue-team "Ekstrak IOC dari log ini dalam tabel (IP, user-agent, endpoint, payload, \
jenis serangan, first/last seen). Akhiri dengan blok JSON IOC:
$SUSPECT" | tee "results/ioc_$TS.md" ;;
  rules)    # generate rule WAF -> tempel ke waf/custom-rules.conf
    sgpt --role waf-engineer "Buat custom SecRule ModSecurity v3 (id mulai 1000100) untuk memblokir \
pola serangan berikut di endpoint DVWA. Output: blok kode .conf siap tempel + penjelasan singkat:
$SUSPECT" | tee "results/waf_rules_$TS.md"
    echo; echo "[i] Review dulu, tempel ke waf/custom-rules.conf lalu: ./blue.sh waf reload" ;;
  fix-code) # secure code review source DVWA
    for f in sqli xss_r exec fi brute; do
      echo -e "\n## Patch: $f" | tee -a "results/code_fix_$TS.md"
      docker exec blue-dvwa cat "/var/www/html/vulnerabilities/$f/source/low.php" 2>/dev/null \
        | sgpt --role blue-team "Kode PHP DVWA (level low) ini rentan. Sebutkan CWE, jelaskan akar masalah, \
lalu tulis versi aman (prepared statement / htmlspecialchars / allowlist / rate limit)." \
        | tee -a "results/code_fix_$TS.md"
    done ;;
  harden)   # hardening checklist
    sgpt --role blue-team "Buat checklist hardening (perintah + konfigurasi) untuk stack Nginx WAF, \
Apache/PHP, MariaDB pada lab DVWA yang terkena serangan berikut, termasuk security headers, php.ini \
(disable_functions, allow_url_include), dan least-privilege DB:
$RULES" | tee "results/hardening_$TS.md" ;;
  hunt)     # threat hunting interaktif
    echo "[i] Sesi threat hunting interaktif (ketik 'exit' untuk keluar)"
    sgpt --role blue-team --chat "hunt_$TS" "Ini konteks log WAF saya: $TOPIP $RULES. Pandu saya threat hunting langkah demi langkah."
    sgpt --role blue-team --repl "hunt_$TS" ;;
  *) echo "Pakai: $0 [summary|ioc|rules|fix-code|harden|hunt]"; exit 1 ;;
esac
