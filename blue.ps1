# Kontrol AI BLUE TEAM LAB untuk Windows  ->  .\blue.ps1 help
param([string]$cmd = "help", [Parameter(ValueFromRemainingArguments)][string[]]$rest)
Set-Location $PSScriptRoot
$py = ".\.venv\Scripts\python.exe"; if (-not (Test-Path $py)) { $py = "python" }
$bin = ".\.venv\Scripts"
$cfg = @{}; if (Test-Path .env) { Get-Content .env | Where-Object { $_ -match "^\s*[A-Z_]+=" } | ForEach-Object {
  $k,$v = $_ -split "=",2; $cfg[$k.Trim()] = $v.Trim(); Set-Item "env:$($k.Trim())" $v.Trim() } }
$url = if ($cfg.TARGET_URL) { $cfg.TARGET_URL } else { "http://localhost:8080" }
$model = if ($cfg.GROQ_MODEL) { $cfg.GROQ_MODEL } else { "openai/gpt-oss-120b" }

function Set-EnvVal($k, $v) { (Get-Content .env) -replace "^$k=.*", "$k=$v" | Set-Content .env; Set-Item "env:$k" $v }

switch ($cmd) {
  "up"       { New-Item -ItemType Directory -Force logs\waf,results,reports | Out-Null
               docker compose up -d db dvwa waf; Start-Sleep 15
               Write-Host "[+] Aset: $url (admin/password) -> $url/setup.php, klik Create / Reset Database" }
  "down"     { docker compose down }
  "status"   { docker compose ps; Get-Content waf\blocklist.txt }
  "logs"     { Get-Content logs\waf\access.log -Wait -Tail 20 }
  "waf"      { switch ($rest[0]) {
                 "on"     { Set-EnvVal WAF_MODE On; docker compose up -d waf }
                 "reload" { docker exec blue-waf nginx -s reload }
                 default  { Set-EnvVal WAF_MODE DetectionOnly; docker compose up -d waf } } }
  "level"    { Set-EnvVal DVWA_LEVEL $(if ($rest) { $rest[0] } else { "impossible" }) }
  "monitor"  { & $py blue\monitor.py @rest }
  "simulate" { docker compose --profile sim run --rm attacker }
  "block"    { & $py blue\respond.py block $rest[0] --reason "manual" }
  "unblock"  { & $py blue\respond.py unblock $rest[0] }
  "ask"      { & "$bin\sgpt.exe" --role blue-team ($rest -join " ") }
  "logai"    { Get-Content logs\waf\access.log -Tail 60 | & "$bin\sgpt.exe" --role blue-team "Serangan apa yang terjadi di log ini? Beri IOC dan mitigasi." }
  "rules"    { Get-Content logs\waf\access.log -Tail 60 | & "$bin\sgpt.exe" --role waf-engineer "Buat SecRule untuk memblokir pola serangan di log ini." }
  "audit"    { $m = if ($rest) { $rest[0] } else { "hunt" }; if ($m -eq "assess") { $m = "hunt" }; if ($m -eq "surface") { $m = "recon" }
               & "$bin\bughunter.exe" --provider groq --model $model $m $url }
  "report"   { & $py scripts\incident_report.py }
  default    { @"
  .\blue.ps1 up | down | status | logs
  .\blue.ps1 waf detect|on|reload      .\blue.ps1 level impossible
  .\blue.ps1 monitor [--auto-block 10] deteksi real-time + Groq
  .\blue.ps1 simulate                  uji cakupan deteksi (container 172.30.0.66)
  .\blue.ps1 logai | rules             analisa log / buat rule WAF (sgpt)
  .\blue.ps1 ask "pertanyaan"          sgpt role blue-team
  .\blue.ps1 audit surface|assess      Agentic Bug Hunter
  .\blue.ps1 block <ip> | unblock <ip>
  .\blue.ps1 report                    laporan insiden
"@ }
}
