# Setup untuk Windows 10/11 (PowerShell). Butuh: Docker Desktop, Python 3.10+, Git
# Jalankan:  powershell -ExecutionPolicy Bypass -File scripts\setup-windows.ps1
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

function Ok($m){ Write-Host "[+] $m" -ForegroundColor Green }
function Warn($m){ Write-Host "[!] $m" -ForegroundColor Yellow }

foreach ($c in "docker","python","git") {
  if (-not (Get-Command $c -ErrorAction SilentlyContinue)) {
    Warn "$c belum terpasang. Install dulu: winget install Docker.DockerDesktop / Python.Python.3.12 / Git.Git"; exit 1 }
}

# 1. .env
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
$envText = Get-Content .env -Raw
if ($envText -match "gsk_isi") {
  $key = Read-Host "Masukkan GROQ API key (https://console.groq.com/keys)"
  $envText = $envText -replace "GROQ_API_KEY=.*", "GROQ_API_KEY=$key"
  Set-Content .env $envText -NoNewline
}
$cfg = @{}; Get-Content .env | Where-Object { $_ -match "^\s*[A-Z_]+=" } | ForEach-Object {
  $k,$v = $_ -split "=",2; $cfg[$k.Trim()] = $v.Trim() }
$model = if ($cfg.GROQ_MODEL) { $cfg.GROQ_MODEL } else { "openai/gpt-oss-120b" }
Ok "API key tersimpan di .env"

# 2. venv + paket
python -m venv .venv
.\.venv\Scripts\python -m pip install -q --upgrade pip
.\.venv\Scripts\pip install -q requests python-dotenv shell-gpt agentic-bug-hunter
Ok "Python venv + sgpt + bughunter terpasang di .venv"

# 3. Konfigurasi sgpt -> Groq
$sg = Join-Path $HOME ".config\shell_gpt"
New-Item -ItemType Directory -Force -Path "$sg\roles" | Out-Null
@"
OPENAI_API_KEY=$($cfg.GROQ_API_KEY)
API_BASE_URL=https://api.groq.com/openai/v1
DEFAULT_MODEL=$model
USE_LITELLM=false
OPENAI_USE_FUNCTIONS=false
REQUEST_TIMEOUT=120
PRETTIFY_MARKDOWN=true
SHELL_INTERACTION=true
"@ | Set-Content "$sg\.sgptrc"
Copy-Item sgpt-roles\*.json "$sg\roles\" -Force
Ok "sgpt -> Groq, role blue-team & waf-engineer"

# 4. Bug Hunter -> Groq
$env:GROQ_API_KEY = $cfg.GROQ_API_KEY
try { .\.venv\Scripts\bughunter setup --provider groq --model $model; Ok "Bug Hunter -> Groq" }
catch { Warn "Jalankan manual: .\.venv\Scripts\bughunter setup (pilih Groq)" }

New-Item -ItemType Directory -Force -Path logs\waf,results,reports | Out-Null
.\.venv\Scripts\sgpt "Jawab satu kata: siap"
Ok "SETUP SELESAI. Jalankan:  .\blue.ps1 up   lalu  .\blue.ps1 help"
