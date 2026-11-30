"""
coba_analisis.py — Menguji analyzer.py lewat terminal (sebelum/selain lewat web).

Cara pakai:
    python coba_analisis.py                          -> log contoh, lengkap dengan AI
    python coba_analisis.py --tanpa-ai               -> sanitasi + statistik saja (hemat kuota)
    python coba_analisis.py log_asli/router_a.log --tanpa-ai
        -> CEK PRIVASI log asli dulu. Hasil sanitasi disimpan ke
           log_asli/router_a.aman.txt supaya bisa diperiksa sebelum dikirim ke AI.
"""

import json
import sys
from pathlib import Path

from analyzer import POLA_BARIS, analisis_log

argumen = [a for a in sys.argv[1:] if not a.startswith("--")]
pakai_ai = "--tanpa-ai" not in sys.argv
file_log = Path(argumen[0] if argumen else "sample_logs/mikrotik_contoh.log")

teks = file_log.read_text(encoding="utf-8", errors="replace")
hasil = analisis_log(teks, pakai_ai=pakai_ai)

# Simpan log hasil sanitasi untuk diperiksa manual
file_aman = file_log.with_suffix(".aman.txt")
file_aman.write_text(hasil["log_aman"], encoding="utf-8")

print("═" * 70)
print("[1] CEK SANITASI")
print("═" * 70)
print(f"Log hasil sanitasi disimpan ke: {file_aman}")
print("→ Buka file itu dan periksa: masih adakah data sensitif yang lolos?")
print("  (nama pelanggan hotspot, nama klien, email, nomor HP, dsb.)")

print("\nPeta samaran (hanya disimpan di laptop, TIDAK dikirim ke AI):")
for label, asli in hasil["peta_samaran"].items():
    print(f"  {label:<14} = {asli}")

# Baris yang formatnya tidak dikenali -> tanda regex perlu disesuaikan
tak_terbaca = [b for b in hasil["log_aman"].splitlines()
               if b.strip() and not POLA_BARIS.match(b.strip())]
if tak_terbaca:
    print(f"\n⚠️  {len(tak_terbaca)} baris formatnya tidak dikenali. Contoh:")
    for b in tak_terbaca[:5]:
        print(f"   | {b}")

print("\n" + "═" * 70)
print("[2] STATISTIK HASIL PRA-FILTER")
print("═" * 70)
print(json.dumps(hasil["statistik"], indent=2, ensure_ascii=False))

if hasil["hasil"]:
    r = hasil["hasil"]
    print("\n" + "═" * 70)
    print(f"[3] ANALISIS AI — STATUS: {r.status_umum}")
    print("═" * 70)
    print(r.ringkasan)
    for i, t in enumerate(r.temuan, 1):
        print(f"\n{i}. [{t.tingkat}] {t.judul}  ({t.kategori})")
        print(f"   Bukti     : {t.bukti}")
        print(f"   Penjelasan: {t.penjelasan}")
        print("   Langkah   :")
        for langkah in t.langkah_perbaikan:
            print(f"     - {langkah}")
