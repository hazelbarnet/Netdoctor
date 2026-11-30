# 🩺 NetDoctor — Analisis Log MikroTik Berbasis AI

Asisten diagnosa log **MikroTik RouterOS** untuk teknisi RT/RW Net dan ISP kecil.
Pengguna mengunggah log router, lalu NetDoctor mengelompokkan masalah berdasarkan
tingkat keparahan dan memberi penjelasan serta langkah perbaikan dalam bahasa Indonesia.

## Alur kerja

```
log mentah → [1] Sanitasi → [2] Pra-filter → [3] Analisis AI (Gemini) → hasil JSON → tampilan web
              (samarkan IP     (hitung pola     (jelaskan & beri
               publik, MAC,     pasti dengan      solusi, format
               pelanggan)       Python)           terstruktur)
```

- **Sanitasi:** IP publik, MAC address, dan nama pelanggan PPPoE diganti label konsisten
  (`IP_PUBLIK_1`, `MAC_1`, `PELANGGAN_1`) sebelum dikirim ke AI.
- **Pra-filter:** hitungan (login gagal per IP, link down per interface, dsb.) dikerjakan
  Python karena LLM tidak andal dalam berhitung.
- **Analisis AI:** Gemini dipaksa menjawab mengikuti skema JSON (`response_schema`)
  sehingga hasilnya terstruktur dan bisa dievaluasi.

## Struktur file

| File | Fungsi |
|---|---|
| `app.py` | Tampilan web (Streamlit) |
| `analyzer.py` | Sanitasi, pra-filter, dan pemanggilan AI |
| `coba_analisis.py` | Pengujian lewat terminal, termasuk cek privasi log asli |
| `test_api.py` | Tes koneksi ke Gemini API |
| `sample_logs/mikrotik_contoh.log` | Log uji berisi 5 skenario masalah |

## Menjalankan di komputer sendiri

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows
pip install -r requirements.txt
copy .env.example .env          # lalu isi GEMINI_API_KEY
streamlit run app.py
```

## Keterbatasan

- Hasil AI bisa keliru dan dapat sedikit berbeda di setiap percobaan (LLM tidak deterministik).
  Selalu verifikasi sebelum menjalankan perintah di router produksi.
- Sanitasi berbasis pola (regex); data sensitif dengan format yang belum dikenali bisa lolos.
- Memakai Gemini API tier gratis: ada batas kuota, dan data yang dikirim dapat dipakai Google
  untuk pengembangan produk.
