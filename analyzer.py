"""
analyzer.py — Otak NetDoctor.

Alur kerja (pipeline) file ini:

    log mentah ──► [1] SANITASI ──► [2] PRA-FILTER ──► [3] ANALISIS AI ──► hasil JSON
                   (sembunyikan     (hitung pola       (jelaskan &
                    data sensitif)   dengan Python)     beri solusi)

Kenapa dipecah begini?
- Data sensitif TIDAK BOLEH keluar dari laptop  -> disamarkan dulu sebelum dikirim.
- LLM lemah dalam MENGHITUNG, tapi kuat dalam MENJELASKAN -> hitungan dikerjakan
  Python (pasti benar), penjelasan dikerjakan AI.
"""

import ipaddress
import os
import re
import time
from collections import Counter, defaultdict
from typing import Literal

from dotenv import load_dotenv
from google import genai
from google.genai import errors, types
from pydantic import BaseModel, Field

load_dotenv()

# Batas jumlah baris yang dikirim ke AI (hemat kuota & token).
# Statistik tetap dihitung dari SEMUA baris.
MAKS_BARIS_KE_AI = 1500


# ════════════════════════════════════════════════════════════════════
# [1] SANITASI — menyamarkan data sensitif
# ════════════════════════════════════════════════════════════════════

POLA_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
POLA_MAC = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
# Nama pelanggan PPPoE, contoh: "<pppoe-pelanggan07>" atau "pelanggan07 logged out"
POLA_PPPOE_TAG = re.compile(r"<pppoe-([^>]+)>")
# Pakai koma: log PPPoE berbunyi "pelanggan07 logged out, <alasan>", sedangkan log
# login admin berbunyi "user admin logged out from ..." (tanpa koma) — jangan ikut kena.
POLA_PPPOE_LOGOUT = re.compile(r"\b(\S+) logged out,")

# Rentang IP lokal (RFC 1918 + loopback + link-local). IP di luar ini dianggap publik.
# Catatan: kita TIDAK pakai ipaddress.is_private, karena fungsi itu juga menganggap
# rentang dokumentasi (203.0.113.x dsb.) sebagai "private" — padahal di log kita
# rentang itu berperan sebagai IP publik.
JARINGAN_LOKAL = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
              "127.0.0.0/8", "169.254.0.0/16")
]


def _ip_lokal(ip_teks: str) -> bool:
    ip = ipaddress.ip_address(ip_teks)
    return any(ip in jaringan for jaringan in JARINGAN_LOKAL)


class Penyamar:
    """
    Mengganti data sensitif dengan label yang KONSISTEN.
    IP yang sama selalu jadi label yang sama (misal IP_PUBLIK_1), sehingga
    AI tetap bisa melihat pola "satu penyerang mencoba berkali-kali"
    tanpa tahu IP aslinya.
    """

    def __init__(self):
        self.peta = {}                 # label -> nilai asli (TIDAK pernah dikirim ke AI)
        self._balik = {}               # nilai asli -> label
        self._hitung = Counter()       # penomoran per jenis label

    def _label(self, jenis: str, asli: str) -> str:
        if asli not in self._balik:
            self._hitung[jenis] += 1
            label = f"{jenis}_{self._hitung[jenis]}"
            self._balik[asli] = label
            self.peta[label] = asli
        return self._balik[asli]

    def _ganti_ip(self, cocok: re.Match) -> str:
        teks = cocok.group(0)
        try:
            if _ip_lokal(teks):
                return teks            # IP lokal aman & berguna untuk diagnosa
        except ValueError:
            return teks                # bukan IP valid (misal "999.1.1.1"), biarkan
        return self._label("IP_PUBLIK", teks)

    def samarkan(self, teks: str) -> str:
        teks = POLA_IPV4.sub(self._ganti_ip, teks)
        teks = POLA_MAC.sub(lambda m: self._label("MAC", m.group(0).upper()), teks)
        teks = POLA_PPPOE_TAG.sub(
            lambda m: f"<pppoe-{self._label('PELANGGAN', m.group(1))}>", teks)
        teks = POLA_PPPOE_LOGOUT.sub(
            lambda m: f"{self._label('PELANGGAN', m.group(1))} logged out,", teks)
        return teks


# ════════════════════════════════════════════════════════════════════
# [2] PRA-FILTER — menghitung pola dengan aturan pasti (tanpa AI)
# ════════════════════════════════════════════════════════════════════

# Format baris log RouterOS:  <waktu> <topik,topik,...> <pesan>
POLA_BARIS = re.compile(
    r"^(?P<waktu>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}"      # 2026-11-28 08:15:32 (v7)
    r"|[a-z]{3}/\d{2}(?:/\d{4})? \d{2}:\d{2}:\d{2}"         # nov/28 08:15:32     (v6)
    r"|\d{2}:\d{2}:\d{2})"                                  # 08:15:32            (hari ini)
    r"\s+(?P<topik>[\w,-]+)\s+(?P<pesan>.*)$"
)
POLA_LOGIN_GAGAL = re.compile(r"login failure for user (\S+) from (\S+) via (\S+)")
POLA_LINK_DOWN = re.compile(r"^(\S+) link down")
POLA_POOL_HABIS = re.compile(r"pool <([^>]+)> is empty")
POLA_PPPOE_PUTUS = re.compile(r"<pppoe-([^>]+)>: disconnected")


def hitung_statistik(baris_baris: list[str]) -> dict:
    """Menerima baris log (yang SUDAH disamarkan) dan mengembalikan ringkasan angka."""
    per_tingkat = Counter()                 # error / warning / info
    login_gagal_per_ip = Counter()
    username_dicoba = defaultdict(set)      # ip -> {username yang dicoba}
    protokol_login_gagal = Counter()
    link_down = Counter()
    pool_habis = Counter()
    pppoe_putus = Counter()
    tidak_terbaca = 0

    for baris in baris_baris:
        m = POLA_BARIS.match(baris.strip())
        if not m:
            tidak_terbaca += 1
            continue
        topik, pesan = m["topik"].split(","), m["pesan"]

        for t in ("critical", "error", "warning"):
            if t in topik:
                per_tingkat[t] += 1
                break
        else:
            per_tingkat["info"] += 1

        if g := POLA_LOGIN_GAGAL.search(pesan):
            user, ip, via = g.groups()
            login_gagal_per_ip[ip] += 1
            username_dicoba[ip].add(user)
            protokol_login_gagal[via] += 1
        if g := POLA_LINK_DOWN.search(pesan):
            link_down[g.group(1)] += 1
        if g := POLA_POOL_HABIS.search(pesan):
            pool_habis[g.group(1)] += 1
        if g := POLA_PPPOE_PUTUS.search(pesan):
            pppoe_putus[g.group(1)] += 1

    return {
        "total_baris": len(baris_baris),
        "baris_tidak_terbaca": tidak_terbaca,
        "jumlah_per_tingkat": dict(per_tingkat),
        "login_gagal_per_ip": dict(login_gagal_per_ip.most_common()),
        "username_dicoba_per_ip": {ip: sorted(u) for ip, u in username_dicoba.items()},
        "login_gagal_per_protokol": dict(protokol_login_gagal),
        "link_down_per_interface": dict(link_down.most_common()),
        "dhcp_pool_habis": dict(pool_habis),
        "pppoe_putus_per_pelanggan": dict(pppoe_putus.most_common()),
    }


# ════════════════════════════════════════════════════════════════════
# [3] ANALISIS AI — bentuk jawaban dipaksa mengikuti skema JSON
# ════════════════════════════════════════════════════════════════════

class Temuan(BaseModel):
    judul: str = Field(description="Judul singkat masalah, maks 8 kata")
    kategori: Literal["Keamanan", "Fisik/Kabel", "DHCP", "PPPoE", "WAN/Internet", "Lainnya"]
    tingkat: Literal["KRITIS", "TINGGI", "SEDANG", "RENDAH"]
    bukti: str = Field(description="Angka dari statistik dan/atau kutipan baris log pendukung")
    penjelasan: str = Field(description="Penjelasan bahasa awam: apa yang terjadi dan dampaknya")
    langkah_perbaikan: list[str] = Field(description="Langkah konkret berurutan untuk teknisi")


class HasilAnalisis(BaseModel):
    status_umum: Literal["SEHAT", "PERLU PERHATIAN", "KRITIS"]
    ringkasan: str = Field(description="Ringkasan kondisi router dalam 2-3 kalimat")
    temuan: list[Temuan]


INSTRUKSI_SISTEM = """\
Kamu adalah NetDoctor, asisten diagnosa jaringan untuk teknisi RT/RW Net dan ISP kecil
di Indonesia yang memakai router MikroTik RouterOS.

Aturan:
1. Analisis HANYA berdasarkan log dan statistik yang diberikan. Jangan mengarang kejadian
   yang tidak ada di log.
2. Angka di bagian STATISTIK sudah dihitung pasti oleh program. Pakai angka itu sebagai
   bukti; jangan menghitung ulang sendiri.
3. Label seperti IP_PUBLIK_1, MAC_1, PELANGGAN_1 adalah data yang sengaja disamarkan.
   Pakai label itu apa adanya; jangan menebak nilai aslinya.
4. Kelompokkan kejadian yang berkaitan menjadi satu temuan. Urutkan temuan dari yang
   paling parah.
5. Tulis dalam bahasa Indonesia yang mudah dipahami teknisi lapangan.
6. Jika menyarankan perintah RouterOS, gunakan sintaks RouterOS v7 dan beri catatan
   "(cek dulu sebelum dijalankan)". Jika tidak yakin, sarankan langkah manual saja.
7. Jika log tidak menunjukkan masalah berarti, nyatakan status SEHAT dan jangan
   memaksakan temuan.
"""


def _buat_prompt(log_aman: str, statistik: dict) -> str:
    import json
    return (
        "=== STATISTIK (dihitung program) ===\n"
        f"{json.dumps(statistik, indent=2, ensure_ascii=False)}\n\n"
        "=== LOG ROUTER (data sensitif sudah disamarkan) ===\n"
        f"{log_aman}"
    )


def analisis_log(teks_log: str, pakai_ai: bool = True) -> dict:
    """
    Fungsi utama. Dipanggil oleh aplikasi web nanti.
    Mengembalikan dict berisi: log_aman, statistik, peta_samaran, dan hasil (dari AI).
    """
    baris_baris = [b for b in teks_log.splitlines() if b.strip()]
    if not baris_baris:
        raise ValueError("Log kosong.")

    # [1] Sanitasi
    penyamar = Penyamar()
    baris_aman = [penyamar.samarkan(b) for b in baris_baris]

    # [2] Pra-filter (dari SEMUA baris)
    statistik = hitung_statistik(baris_aman)

    # Yang dikirim ke AI hanya N baris TERAKHIR (paling relevan & hemat kuota)
    terpotong = len(baris_aman) > MAKS_BARIS_KE_AI
    log_aman = "\n".join(baris_aman[-MAKS_BARIS_KE_AI:])

    keluaran = {
        "log_aman": log_aman,
        "statistik": statistik,
        "peta_samaran": penyamar.peta,   # hanya untuk ditampilkan lokal, TIDAK dikirim
        "log_terpotong": terpotong,
        "model_dipakai": None,
        "hasil": None,
    }
    if not pakai_ai:
        return keluaran

    # [3] Panggil AI (dengan coba ulang + model cadangan)
    response, model_dipakai = _panggil_ai_tangguh(_buat_prompt(log_aman, statistik))
    keluaran["model_dipakai"] = model_dipakai
    keluaran["hasil"] = response.parsed  # otomatis jadi objek HasilAnalisis
    if keluaran["hasil"] is None:        # jaga-jaga kalau model gagal ikut skema
        keluaran["hasil"] = HasilAnalisis.model_validate_json(response.text)
    return keluaran


# ════════════════════════════════════════════════════════════════════
# Ketangguhan: coba ulang & model cadangan
# ════════════════════════════════════════════════════════════════════
# Error yang layak dicoba lagi (sifatnya sementara):
#   503 UNAVAILABLE      -> server Google sedang sibuk
#   500 / 504            -> gangguan server / waktu habis
#   429 RESOURCE_EXHAUSTED -> kuota model ini habis; model lain punya kuota sendiri
# Error lain (400 permintaan salah, 403 key tidak valid) TIDAK dicoba ulang,
# karena diulang berapa kali pun hasilnya tetap gagal.
KODE_SEMENTARA = {429, 500, 503, 504}
JEDA_COBA_ULANG = [2, 5]   # detik menunggu sebelum percobaan ke-2 dan ke-3


def _daftar_model() -> list[str]:
    utama = os.getenv("GEMINI_MODEL", "gemini-3.6-flash")
    cadangan = os.getenv("GEMINI_MODEL_CADANGAN", "gemini-3.5-flash-lite")
    return [utama] if cadangan == utama else [utama, cadangan]


def _panggil_ai_tangguh(prompt: str):
    """Coba model utama hingga 3x; jika tetap gagal karena error sementara, pindah ke model cadangan."""
    client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))
    config = types.GenerateContentConfig(
        system_instruction=INSTRUKSI_SISTEM,
        response_mime_type="application/json",   # wajib jawab JSON
        response_schema=HasilAnalisis,           # ...dengan bentuk persis seperti ini
    )
    error_terakhir = None
    for model in _daftar_model():
        for percobaan in range(len(JEDA_COBA_ULANG) + 1):
            try:
                response = client.models.generate_content(
                    model=model, contents=prompt, config=config)
                return response, model
            except errors.APIError as e:
                if e.code not in KODE_SEMENTARA:
                    raise                        # error permanen: langsung laporkan
                error_terakhir = e
                if e.code == 429:
                    break                        # kuota habis: tak ada gunanya menunggu, pindah model
                if percobaan < len(JEDA_COBA_ULANG):
                    time.sleep(JEDA_COBA_ULANG[percobaan])
    raise error_terakhir
