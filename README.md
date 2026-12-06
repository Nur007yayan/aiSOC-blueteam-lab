# AI Blue Team Lab
**Melindungi DVWA dengan WAF ModSecurity + AI Groq + Shell GPT + Agentic Bug Hunter**

> Lab lokal untuk latihan defensif. Port hanya di-bind ke `127.0.0.1`.

## Arsitektur

```
                         Docker network ai-blueteam-lab (172.30.0.0/24)
 ┌────────────────────┐     ┌───────────────────────────────┐     ┌────────┐   ┌─────────┐
 │ attacker (sim)     │────►│ WAF OWASP ModSecurity CRS     │────►│  DVWA  │──►│ MariaDB │
 │ 172.30.0.66        │     │ + custom-rules + blocklist    │     │ (aset) │   └─────────┘
 └────────────────────┘     └──────────────┬────────────────┘     └────────┘
   browser analis ─ localhost:8080 ─┘      │ logs/waf/access.log + audit.log (JSON)
                                           ▼
 ┌─────────────────────────────── BLUE TEAM TOOLING ─────────────────────────────────┐
 │ DETECT   monitor.py     signature + audit ModSecurity → alert real-time            │
 │ ANALYZE  Groq AI        analisa SOC otomatis, MITRE ATT&CK, IOC                    │
 │ TRIAGE   Shell GPT      ringkas insiden, ekstrak IOC, buat SecRule, patch kode     │
 │ RESPOND  respond.py     blocklist IP (manual / auto-block)                         │
 │ AUDIT    Bug Hunter     inventaris attack surface & verifikasi patch aset sendiri  │
 │ VALIDATE simulate.py    uji cakupan deteksi: Exploitable / Detected / Blocked      │
 │ REPORT   incident_report.py → Laporan Insiden NIST SP 800-61                       │
 └────────────────────────────────────────────────────────────────────────────────────┘
```

Model Groq: `openai/gpt-oss-120b` (analisa, laporan, sgpt) dan `openai/gpt-oss-20b` (monitor real-time). Hindari `llama-3.3-70b-versatile` karena sudah dipensiunkan Groq per Agustus 2026.

## Struktur
```
ai-blueteam-lab/
├── docker-compose.yml        DVWA + MariaDB + WAF (+ attacker untuk simulasi)
├── .env.example              API key Groq, model, mode WAF, auto-block
├── blue.sh / blue.ps1        perintah utama (Kali / Windows)
├── waf/custom-rules.conf     rule Blue Team: blocklist + virtual patch DVWA
├── waf/blocklist.txt         daftar IP diblokir
├── blue/monitor.py           deteksi real-time + analisa Groq + auto-block
├── blue/simulate.py          detection validation (10 test case, MITRE)
├── blue/respond.py           containment (block/unblock IP)
├── blue/triage.sh            Shell GPT: summary, ioc, rules, fix-code, harden, hunt
├── blue/audit.sh             Agentic Bug Hunter: surface, assess, verify, report
├── sgpt-roles/               role blue-team & waf-engineer
└── scripts/                  setup-kali.sh, setup-windows.ps1, incident_report.py
```

## 1. Instalasi
**Kali Linux (UTM)**
```bash
cd ai-blueteam-lab
chmod +x scripts/setup-kali.sh && ./scripts/setup-kali.sh    # minta GROQ API key
# logout/login sekali (grup docker)
./blue.sh up
```
Buka `http://localhost:8080/setup.php` → **Create / Reset Database**.

**Windows**: `powershell -ExecutionPolicy Bypass -File scripts\setup-windows.ps1` lalu `.\blue.ps1 up`.

Cek: `sgpt --role blue-team "siap?"` dan `bughunter status` (harus Groq).

## 2. Skenario PoC Blue Team (alur video)

Terminal A = monitor, Terminal B = aksi.

### Fase 1 — Identify: kenali aset & attack surface
```bash
./blue.sh audit surface          # Bug Hunter memetakan endpoint, teknologi, parameter
./blue.sh audit assess           # Bug Hunter mencari kelemahan aset sendiri
```

### Fase 2 — Detect: baseline
```bash
# A
./blue.sh waf detect
./blue.sh monitor --interval 30
# B
./blue.sh simulate --label baseline
```
Tabel hasil: semua serangan **Exploitable = YA**, sebagian **Detected = YA**, **Blocked = -**.
Terminal A menampilkan alert berwarna, dan tiap 30 detik Groq menulis analisa SOC ke `results/soc_analysis_*.md`.

### Fase 3 — Analyze: triage dengan AI
```bash
./blue.sh triage summary      # ringkasan insiden
./blue.sh triage ioc          # tabel + JSON IOC
./blue.sh triage hunt         # threat hunting interaktif (sgpt chat)
```

### Fase 4 — Respond: containment
```bash
./blue.sh waf on
./blue.sh block 172.30.0.66 "SQLi & RCE berulang"
./blue.sh simulate             # login pun langsung ditolak (403)
./blue.sh unblock 172.30.0.66
# atau otomatis:  ./blue.sh monitor --auto-block 10
```

### Fase 5 — Recover/Eradicate: perbaikan
```bash
./blue.sh triage rules         # sgpt (waf-engineer) buat SecRule → tempel ke waf/custom-rules.conf
./blue.sh waf reload
./blue.sh triage fix-code      # sgpt baca source DVWA, tulis versi PHP aman
./blue.sh triage harden        # checklist hardening
./blue.sh level impossible     # simulasikan aplikasi yang sudah di-patch
./blue.sh simulate --label after-patch
./blue.sh audit verify "SQL injection di /vulnerabilities/sqli/?id="
```
Bandingkan `results/coverage_*.md`: baseline dan after-patch.

### Fase 6 — Laporan
```bash
./blue.sh report     # reports/LAPORAN_INSIDEN_*.md (NIST 800-61, timeline, MITRE, metrik before/after)
```

## 3. Perintah sgpt manual (bagus untuk video)
```bash
tail -50 logs/waf/access.log | sgpt --role blue-team "serangan apa ini? beri IOC"
sgpt --role waf-engineer --code "SecRule blok UNION SELECT di ARGS:id endpoint /vulnerabilities/sqli/"
sgpt --role blue-team --shell "cari 10 IP dengan request terbanyak di logs/waf/access.log"
jq -r '.transaction.messages[].message' logs/waf/audit.log | sort | uniq -c | sgpt --role blue-team "jelaskan rule CRS ini"
```

## 4. Catatan & troubleshooting
| Masalah | Solusi |
|---|---|
| Blokir IP tidak bekerja | Blokir/virtual patch hanya aktif saat `./blue.sh waf on` |
| Browser sendiri ikut terblokir | Jangan blokir IP gateway (172.30.0.1); simulasi pakai container `172.30.0.66` |
| Kolom *Detected* kosong | `chmod 777 logs/waf` lalu `docker compose restart waf`; cek `logs/waf/audit.log` |
| `waf reload` error | `docker exec blue-waf nginx -t` untuk melihat rule yang salah (biasanya hasil AI perlu dikoreksi) |
| Groq 429 | Free tier terbatas; naikkan `--interval` monitor |
| Bug Hunter bukan Groq | `export GROQ_API_KEY=...`, `bughunter setup` → Groq, cek `bughunter status` |
| Kali ARM (UTM di Mac M1/M2) | Image multi-arch; jika gagal tambahkan `platform: linux/amd64` |

Rule hasil AI wajib direview sebelum dipakai. Rule yang salah bisa membuat nginx gagal reload, atau memblokir traffic normal (false positive).
