"""Backend AI Blue Team: Groq (OpenAI-compatible API)."""
import os
import sys
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
try:
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env")
except ImportError:
    pass

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"


def cfg(key, default=None):
    return os.getenv(key, default)


def ask(system: str, user: str, fast: bool = False, max_tokens: int = 2048,
        temperature: float = 0.2, retries: int = 3) -> str:
    key = cfg("GROQ_API_KEY")
    if not key or key.startswith("gsk_isi"):
        sys.exit("[!] GROQ_API_KEY belum diisi di file .env")
    model = cfg("GROQ_MODEL_FAST" if fast else "GROQ_MODEL", "openai/gpt-oss-120b")
    payload = {"model": model, "temperature": temperature, "max_completion_tokens": max_tokens,
               "messages": [{"role": "system", "content": system},
                            {"role": "user", "content": user}]}
    headers = {"Authorization": f"Bearer {key}"}
    for attempt in range(1, retries + 1):
        try:
            r = requests.post(GROQ_URL, json=payload, headers=headers, timeout=120)
            if r.status_code == 429:
                wait = int(float(r.headers.get("retry-after", 10)))
                print(f"[groq] rate limit, tunggu {wait}s ...")
                time.sleep(wait)
                continue
            r.raise_for_status()
            return r.json()["choices"][0]["message"]["content"].strip()
        except requests.RequestException as e:
            print(f"[groq] gagal (percobaan {attempt}/{retries}): {e}")
            time.sleep(3 * attempt)
    return "[AI tidak tersedia - cek koneksi / API key / kuota Groq]"


SOC_SYSTEM = (
    "Kamu adalah analis SOC Tier-2 / Blue Team. Jawab dalam Bahasa Indonesia, ringkas dan teknis. "
    "Dari alert/log yang diberikan: identifikasi jenis serangan, IP sumber, endpoint, berhasil atau "
    "diblokir, severity, mapping MITRE ATT&CK, IOC, dan rekomendasi respons + mitigasi konkret "
    "(rule ModSecurity, perbaikan kode PHP, hardening). Jangan mengarang data yang tidak ada."
)

IR_SYSTEM = (
    "Kamu adalah incident responder yang menulis laporan insiden mengikuti NIST SP 800-61 "
    "(Preparation, Detection & Analysis, Containment-Eradication-Recovery, Post-Incident). "
    "Bahasa Indonesia, rapi, akurat sesuai data, tanpa mengarang."
)
