#!/usr/bin/env bash
# Kontrol utama AI BLUE TEAM LAB  ->  ./blue.sh help
set -euo pipefail
cd "$(dirname "$0")"
[ -f .env ] && set -a && . ./.env && set +a
PY=".venv/bin/python"; [ -x "$PY" ] || PY="python3"
DC="docker compose"; $DC version >/dev/null 2>&1 || DC="docker-compose"
URL="${TARGET_URL:-http://localhost:8080}"

setenv(){ sed -i "s/^$1=.*/$1=$2/" .env; export "$1=$2"; }

case "${1:-help}" in
  up)       mkdir -p logs/waf results reports && chmod 777 logs/waf
            $DC up -d db dvwa waf; echo "[*] Menunggu aset siap ..."
            for i in $(seq 1 40); do curl -s -o /dev/null "$URL/login.php" && break; sleep 2; done
            echo "[+] Aset: $URL (admin/password). Buka $URL/setup.php -> Create / Reset Database";;
  down)     $DC down;;
  reset)    $DC down -v; : > logs/waf/access.log 2>/dev/null || true; : > logs/waf/audit.log 2>/dev/null || true
            echo "[+] Lab direset (hasil di results/ tetap disimpan)";;
  status)   $DC ps; echo "WAF_MODE=${WAF_MODE:-DetectionOnly}  DVWA_LEVEL=${DVWA_LEVEL:-low}";
            echo "Blocklist:"; grep -v '^#' waf/blocklist.txt;;
  logs)     tail -f logs/waf/access.log;;
  waf)      case "${2:-}" in
              on)     setenv WAF_MODE On;            $DC up -d waf; echo "[+] WAF BLOCKING";;
              detect) setenv WAF_MODE DetectionOnly; $DC up -d waf; echo "[+] WAF DETECTION ONLY";;
              reload) docker exec blue-waf nginx -t && docker exec blue-waf nginx -s reload && echo "[+] Rule dimuat ulang";;
              *) echo "Pakai: ./blue.sh waf [on|detect|reload]";; esac;;
  level)    setenv DVWA_LEVEL "${2:-impossible}"; echo "[+] Level DVWA untuk simulasi: $DVWA_LEVEL (low|medium|high|impossible)";;
  monitor)  shift; $PY blue/monitor.py "$@";;
  simulate) shift; if [ "${1:-}" = "--host" ]; then shift; $PY blue/simulate.py "$@";
            else $DC --profile sim run --rm attacker sh -c "pip install -q requests python-dotenv && python blue/simulate.py --target http://waf:8080 $*"; fi;;
  block)    $PY blue/respond.py block "${2:?IP}" --reason "${3:-manual}";;
  unblock)  $PY blue/respond.py unblock "${2:?IP}";;
  triage)   bash blue/triage.sh "${2:-summary}";;
  audit)    shift; bash blue/audit.sh "${@:-assess}";;
  report)   $PY scripts/incident_report.py;;
  *) cat <<EOF
AI BLUE TEAM LAB  (aset: $URL)

 LAB       ./blue.sh up | down | reset | status | logs
 WAF       ./blue.sh waf detect|on|reload         mode deteksi / blokir / muat ulang rule
 DETEKSI   ./blue.sh monitor [--auto-block 10] [--interval 30] [--from-start]
 VALIDASI  ./blue.sh simulate [--label baseline]  serangan terkontrol dari container 172.30.0.66
           ./blue.sh simulate --host              serangan dari host
 TRIAGE    ./blue.sh triage summary|ioc|rules|fix-code|harden|hunt   (Shell GPT + Groq)
 AUDIT     ./blue.sh audit surface|assess|report|chat                (Agentic Bug Hunter + Groq)
           ./blue.sh audit verify "SQLi di /vulnerabilities/sqli/?id="
 RESPONS   ./blue.sh block <ip> ["alasan"] | unblock <ip>
 PATCH     ./blue.sh level impossible             simulasi aplikasi yang sudah di-patch
 LAPORAN   ./blue.sh report                       laporan insiden NIST 800-61
EOF
  ;;
esac
