#!/usr/bin/env bash
# BLUE TEAM - Audit aset sendiri dengan Agentic Bug Hunter (provider Groq)
# Dipakai secara DEFENSIF:
#   surface  -> inventaris attack surface aset (recon)
#   assess   -> cari kerentanan sebelum penyerang menemukannya (hunt)
#   verify   -> validasi temuan / cek apakah patch sudah efektif (validate)
#   report   -> laporan temuan Bug Hunter
#   chat     -> sesi interaktif
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] && set -a && . ./.env && set +a
export GROQ_API_KEY
MODE="${1:-assess}"; shift || true
TARGET="${TARGET_URL:-http://localhost:8080}"
MODEL="${GROQ_MODEL:-openai/gpt-oss-120b}"
BH="bughunter --provider groq --model $MODEL"
command -v bughunter >/dev/null || { echo "[!] bughunter belum terpasang -> scripts/setup-kali.sh"; exit 1; }

TS=$(date +%Y%m%d_%H%M%S); mkdir -p results; LOG="results/bughunter_${MODE}_$TS.log"
echo "[*] Bug Hunter (defensif) | mode=$MODE | groq:$MODEL | aset=$TARGET"
case "$MODE" in
  surface) $BH recon "$TARGET" 2>&1 | tee "$LOG" ;;
  assess)  $BH hunt  "$TARGET" 2>&1 | tee "$LOG" ;;
  verify)  [ $# -gt 0 ] || { echo "Pakai: $0 verify \"deskripsi temuan, mis. SQLi di /vulnerabilities/sqli/?id=\""; exit 1; }
           $BH validate "$*" 2>&1 | tee "$LOG" ;;
  report)  $BH report 2>&1 | tee "$LOG" ;;
  chat)    $BH chat ;;
  *) echo "Pakai: $0 [surface|assess|verify \"temuan\"|report|chat]"; exit 1 ;;
esac
[ -f "$LOG" ] && echo "[+] Log: $LOG | output lengkap di ~/.bughunter/"
