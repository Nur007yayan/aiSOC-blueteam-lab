#!/usr/bin/env python3
"""
Laporan Insiden (NIST SP 800-61) via Groq dari semua data Blue Team:
alert monitor, analisa SOC, aksi respons (blocklist), hasil coverage before/after.
Output: reports/LAPORAN_INSIDEN_<waktu>.md
"""
import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from lab.groq_ai import IR_SYSTEM, ROOT, ask  # noqa: E402

R = ROOT / "results"


def jsonl(paths):
    out = []
    for p in paths:
        out += [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
    return out


alerts = jsonl(sorted(R.glob("alerts_*.jsonl"))[-3:])
actions = jsonl([R / "response_actions.jsonl"]) if (R / "response_actions.jsonl").exists() else []
coverage = [json.loads(p.read_text()) for p in sorted(R.glob("coverage_*.json"))]
coverage = [coverage[0], coverage[-1]] if len(coverage) > 1 else coverage  # baseline vs terakhir
soc = "\n".join(p.read_text(encoding="utf-8")[-4000:] for p in sorted(R.glob("soc_analysis_*.md"))[-1:])

if not alerts and not coverage:
    sys.exit("[!] Belum ada data. Jalankan ./blue.sh monitor dan ./blue.sh simulate dulu.")

data = {
    "alert": {"total": len(alerts), "per_jenis": Counter(a["type"] for a in alerts),
              "per_ip": Counter(a.get("ip") for a in alerts),
              "per_hasil": Counter(a.get("result") for a in alerts),
              "pertama": alerts[0] if alerts else None, "terakhir": alerts[-1] if alerts else None,
              "contoh": alerts[-20:]},
    "aksi_respons": actions,
    "coverage_before_after": [{"label": c["label"], "waf_mode": c.get("waf_mode"),
                               "summary": c["summary"], "time": c["time"]} for c in coverage],
}
prompt = (
    "Tulis LAPORAN INSIDEN Blue Team (Markdown) untuk lab DVWA yang dilindungi WAF OWASP ModSecurity, "
    "dengan AI Groq, Shell GPT, dan Agentic Bug Hunter sebagai alat bantu. Struktur:\n"
    "1. Ringkasan Eksekutif\n2. Lingkup & Aset\n3. Timeline Insiden\n"
    "4. Deteksi & Analisa (tabel jenis serangan, IP, endpoint, hasil; MITRE ATT&CK; IOC)\n"
    "5. Containment, Eradication, Recovery (aksi blokir, virtual patch, perbaikan kode)\n"
    "6. Metrik: detection coverage & block rate sebelum vs sesudah mitigasi (tabel)\n"
    "7. Peran AI di tiap tahap + keterbatasan/false positive\n8. Lessons Learned & Rekomendasi\n\n"
    f"DATA:\n{json.dumps(data, ensure_ascii=False, default=dict)[:18000]}\n\n"
    f"CUPLIKAN ANALISA SOC SEBELUMNYA:\n{soc[:4000]}"
)
print("[*] Groq menyusun laporan insiden ...")
text = ask(IR_SYSTEM, prompt, max_tokens=8000)
ts = datetime.now().strftime("%Y%m%d_%H%M%S")
out = ROOT / "reports" / f"LAPORAN_INSIDEN_{ts}.md"
out.parent.mkdir(exist_ok=True)
out.write_text(text + "\n", encoding="utf-8")
print(f"[+] {out}")
