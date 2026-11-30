"""
test_api.py — Tahap 2: "Hello World" ke Gemini API.

Tujuan file ini cuma satu: membuktikan bahwa
  1) API key kamu terbaca, dan
  2) program Python kamu bisa "ngobrol" dengan model AI.

Cara jalankan:  python test_api.py
"""

import os
import sys

from dotenv import load_dotenv   # membaca file .env
from google import genai         # SDK resmi Gemini

# 1. Baca isi file .env lalu masukkan ke environment variable
load_dotenv()

api_key = os.getenv("GEMINI_API_KEY")
model = os.getenv("GEMINI_MODEL", "gemini-3.6-flash")  # nilai default kalau tidak diisi

# 2. Cek dulu: API key sudah diisi belum?
if not api_key or api_key == "isi_api_key_kamu_di_sini":
    print("❌ API key belum diisi. Buka file .env lalu isi GEMINI_API_KEY.")
    sys.exit(1)

# 3. Buat "client" (objek penghubung ke server Google)
client = genai.Client(api_key=api_key)

# 4. Kirim pertanyaan sederhana yang masih nyambung dengan proyek kita
pertanyaan = (
    "Jelaskan dalam 2 kalimat bahasa Indonesia: apa arti baris log MikroTik ini?\n"
    "login failure for user admin from 203.0.113.45 via ssh"
)

print(f"⏳ Mengirim ke model {model} ...\n")

try:
    response = client.models.generate_content(model=model, contents=pertanyaan)
    print("✅ Berhasil! Jawaban AI:\n")
    print(response.text)
except Exception as e:
    # Error paling umum: 400 (key salah), 404 (nama model salah), 429 (kuota habis)
    print(f"❌ Gagal memanggil API:\n{e}")
    sys.exit(1)
