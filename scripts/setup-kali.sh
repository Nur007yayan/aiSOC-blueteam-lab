#!/usr/bin/env bash
# Setup lengkap untuk Kali Linux / Debian / Ubuntu
# Blue Team: Docker, Python venv, Shell GPT (Groq), Agentic Bug Hunter (Groq), tools recon
set -euo pipefail
cd "$(dirname "$0")/.."
G='\033[92m'; Y='\033[93m'; R='\033[91m'; N='\033[0m'
say(){ echo -e "${G}[+]${N} $*"; }; warn(){ echo -e "${Y}[!]${N} $*"; }

# ---------- 1. .env & API key ----------
[ -f .env ] || cp .env.example .env
if grep -q "gsk_isi" .env; then
  read -rp "Masukkan GROQ API key (dari https://console.groq.com/keys): " KEY
  sed -i "s|^GROQ_API_KEY=.*|GROQ_API_KEY=$KEY|" .env
fi
set -a; . ./.env; set +a
say "API key Groq tersimpan di .env"

# ---------- 2. Paket sistem ----------
say "Install paket sistem (docker, python, nmap, whatweb, nikto, pipx, golang, jq) ..."
sudo apt-get update -qq
sudo apt-get install -y -qq docker.io docker-compose python3 python3-venv python3-pip pipx \
  curl jq golang git >/dev/null || warn "Sebagian paket gagal, lanjut..."
# docker compose v2 plugin (Kali kadang hanya punya docker-compose v1)
docker compose version >/dev/null 2>&1 || sudo apt-get install -y -qq docker-compose-plugin >/dev/null 2>&1 || true
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER" || true
pipx ensurepath >/dev/null 2>&1 || true
export PATH="$HOME/.local/bin:$PATH"

# ---------- 3. Python venv untuk skrip lab ----------
say "Membuat virtualenv .venv ..."
python3 -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q requests python-dotenv

# ---------- 4. Shell GPT -> Groq ----------
say "Install Shell GPT (sgpt) ..."
pipx install shell-gpt >/dev/null 2>&1 || pipx upgrade shell-gpt >/dev/null 2>&1 || true
CFG="$HOME/.config/shell_gpt"; mkdir -p "$CFG/roles"
cat > "$CFG/.sgptrc" <<EOF
OPENAI_API_KEY=$GROQ_API_KEY
API_BASE_URL=https://api.groq.com/openai/v1
DEFAULT_MODEL=${GROQ_MODEL:-openai/gpt-oss-120b}
USE_LITELLM=false
OPENAI_USE_FUNCTIONS=false
REQUEST_TIMEOUT=120
DEFAULT_COLOR=magenta
PRETTIFY_MARKDOWN=true
SHELL_INTERACTION=true
EOF
cp sgpt-roles/*.json "$CFG/roles/"
say "sgpt dikonfigurasi ke Groq + role blue-team & waf-engineer"

# ---------- 5. Agentic Bug Hunter -> Groq ----------
say "Install Agentic Bug Hunter ..."
if ! pipx install agentic-bug-hunter >/dev/null 2>&1; then
  warn "PyPI gagal, pakai install dari source"
  [ -d tools-src/Agentic-Bug-Hunter ] || git clone -q https://github.com/Awarexone/Agentic-Bug-Hunter.git tools-src/Agentic-Bug-Hunter
  (cd tools-src/Agentic-Bug-Hunter && ./install.sh --agent standalone)
fi
export GROQ_API_KEY
bughunter setup --provider groq --model "${GROQ_MODEL:-openai/gpt-oss-120b}" || \
  warn "Jalankan manual: bughunter setup  (pilih Groq)"

read -rp "Install tools recon Bug Hunter (subfinder, httpx, nuclei, katana, ffuf)? ~5-10 menit [y/N] " ANS
if [[ "${ANS,,}" == "y" ]]; then
  [ -d tools-src/Agentic-Bug-Hunter ] || git clone -q https://github.com/Awarexone/Agentic-Bug-Hunter.git tools-src/Agentic-Bug-Hunter
  (cd tools-src/Agentic-Bug-Hunter && chmod +x install_tools.sh && ./install_tools.sh)
fi

# ---------- 6. Folder log WAF ----------
mkdir -p logs/waf results reports
chmod 777 logs/waf   # container nginx (uid 101) harus bisa menulis log
chmod +x blue.sh blue/*.sh

# ---------- 7. Tes koneksi ----------
say "Tes Groq via sgpt ..."
sgpt "Jawab satu kata: siap" || warn "sgpt gagal - cek API key / model di ~/.config/shell_gpt/.sgptrc"

echo
say "SETUP SELESAI. Logout/login sekali (grup docker), lalu:"
echo "    ./blue.sh up       # nyalakan aset DVWA + WAF"
echo "    ./blue.sh help     # lihat semua perintah"
