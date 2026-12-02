"""
app.py — Tampilan web NetDoctor (Streamlit).

Cara jalankan:   streamlit run app.py
Browser akan terbuka otomatis di http://localhost:8501

Catatan cara kerja Streamlit:
Setiap kali pengguna menekan tombol / mengubah input, SELURUH file ini dijalankan
ulang dari atas ke bawah. Karena itu hasil analisis disimpan di st.session_state
(semacam "memori" halaman), supaya AI tidak dipanggil ulang tanpa perlu.
"""

import hmac
import os
import time
from pathlib import Path

import streamlit as st

from analyzer import analisis_log

# ── Pengaturan halaman ────────────────────────────────────────────────
st.set_page_config(page_title="NetDoctor", page_icon="🩺", layout="wide")

WARNA_TINGKAT = {"KRITIS": "🔴", "TINGGI": "🟠", "SEDANG": "🟡", "RENDAH": "🟢"}
FILE_CONTOH = Path(__file__).parent / "sample_logs" / "mikrotik_contoh.log"

# ── Sidebar: info & privasi ───────────────────────────────────────────
with st.sidebar:
    st.header("🩺 NetDoctor")
    st.write(
        "Asisten diagnosa log **MikroTik RouterOS** untuk teknisi RT/RW Net "
        "dan ISP kecil."
    )
    st.subheader("🔒 Privasi")
    st.write(
        "Sebelum dikirim ke AI, **IP publik, MAC address, dan nama pelanggan "
        "PPPoE disamarkan** oleh server aplikasi ini. Nilai aslinya tidak "
        "dikirim ke AI dan tidak disimpan."
    )
    st.caption(
        "Aplikasi ini memakai Gemini API tier gratis; data yang dikirim ke AI "
        "dapat dipakai Google untuk pengembangan produk. Jangan unggah log "
        "yang sangat rahasia."
    )
    st.caption(f"Model AI: `{os.getenv('GEMINI_MODEL', 'gemini-3.6-flash')}`")
    st.caption(
        "⚠️ Hasil AI bisa keliru. Selalu verifikasi sebelum menjalankan "
        "perintah di router produksi."
    )

# ── Gerbang kode akses (aktif hanya jika KODE_AKSES diisi) ──────────
# Di laptop: KODE_AKSES tidak diisi -> langsung masuk.
# Saat online: isi KODE_AKSES di Secrets supaya kuota API tidak dipakai sembarang orang.
KODE_AKSES = os.getenv("KODE_AKSES")
if KODE_AKSES and not st.session_state.get("lolos_akses"):
    st.title("🩺 NetDoctor")
    kode = st.text_input("Masukkan kode akses:", type="password")
    if kode:
        # compare_digest: membandingkan teks tanpa bocor info lewat waktu proses
        if hmac.compare_digest(kode, KODE_AKSES):
            st.session_state["lolos_akses"] = True
            st.rerun()
        else:
            st.error("Kode akses salah.")
    st.stop()  # hentikan sisa halaman sampai kode benar

MAKS_UKURAN_LOG = 2_000_000  # ~2 MB teks; log lebih besar dari ini ditolak

# ── Judul ─────────────────────────────────────────────────────────────
st.title("🩺 NetDoctor — Analisis Log MikroTik")
st.write("Unggah atau tempel log router, lalu klik **Analisis**.")

# ── Input log ─────────────────────────────────────────────────────────
kolom_kiri, kolom_kanan = st.columns([3, 1])
with kolom_kiri:
    file_unggah = st.file_uploader("Unggah file log (.log / .txt)", type=["log", "txt"])
with kolom_kanan:
    st.write("")  # spasi agar tombol sejajar
    if st.button("📄 Pakai log contoh", width="stretch"):
        st.session_state["teks_log"] = FILE_CONTOH.read_text(encoding="utf-8")

if file_unggah is not None:
    st.session_state["teks_log"] = file_unggah.getvalue().decode("utf-8", errors="replace")

teks_log = st.text_area(
    "Atau tempel log di sini:",
    key="teks_log",
    height=200,
    placeholder="2026-11-28 08:15:32 system,error,critical login failure for user admin ...",
)

# ── Tombol analisis ───────────────────────────────────────────────────
if st.button("🔍 Analisis", type="primary", disabled=not teks_log.strip()):
    if len(teks_log) > MAKS_UKURAN_LOG:
        st.error("Log terlalu besar (maks ~2 MB). Ambil bagian yang relevan saja.")
        st.stop()
    with st.spinner("NetDoctor sedang menganalisis log... (bisa 10–60 detik; jika server sibuk, otomatis dicoba ulang)"):
        mulai = time.perf_counter()
        try:
            st.session_state["hasil"] = analisis_log(teks_log)
            st.session_state["durasi"] = time.perf_counter() - mulai
        except Exception as e:
            st.session_state.pop("hasil", None)
            pesan = str(e)
            if "429" in pesan or "RESOURCE_EXHAUSTED" in pesan:
                st.error("Kuota AI gratis sedang habis. Kuota harian di-reset sekitar "
                         "pukul 15.00 WIB; coba lagi nanti.")
            elif "503" in pesan or "UNAVAILABLE" in pesan or "500" in pesan:
                st.error("Server AI Google sedang sibuk. NetDoctor sudah mencoba ulang dan "
                         "memakai model cadangan, tetapi masih gagal. Coba lagi beberapa menit lagi.")
            elif "API key" in pesan or "401" in pesan or "403" in pesan:
                st.error("API key tidak valid. Periksa isi file .env.")
            else:
                st.error(f"Terjadi kesalahan: {pesan}")

# ── Tampilkan hasil ───────────────────────────────────────────────────
keluaran = st.session_state.get("hasil")
if keluaran:
    hasil = keluaran["hasil"]
    statistik = keluaran["statistik"]
    st.divider()

    # Status umum dengan warna sesuai kondisi
    teks_status = f"**Status router: {hasil.status_umum}** — {hasil.ringkasan}"
    if hasil.status_umum == "KRITIS":
        st.error(teks_status, icon="🚨")
    elif hasil.status_umum == "PERLU PERHATIAN":
        st.warning(teks_status, icon="⚠️")
    else:
        st.success(teks_status, icon="✅")

    # Angka ringkas
    per_tingkat = statistik["jumlah_per_tingkat"]
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Baris log", statistik["total_baris"])
    m2.metric("Critical + Error", per_tingkat.get("critical", 0) + per_tingkat.get("error", 0))
    m3.metric("Temuan", len(hasil.temuan))
    m4.metric("Waktu analisis", f"{st.session_state.get('durasi', 0):.1f} dtk")

    if keluaran.get("model_dipakai"):
        st.caption(f"Dianalisis oleh model: `{keluaran['model_dipakai']}`")

    if keluaran["log_terpotong"]:
        st.info("Log sangat panjang: hanya baris-baris terakhir yang dikirim ke AI. "
                "Statistik tetap dihitung dari seluruh log.")

    tab_temuan, tab_statistik, tab_log, tab_peta = st.tabs(
        ["🩻 Temuan", "📊 Statistik", "📜 Log yang dikirim ke AI", "🔑 Peta samaran"]
    )

    with tab_temuan:
        for i, t in enumerate(hasil.temuan, 1):
            ikon = WARNA_TINGKAT.get(t.tingkat, "⚪")
            with st.expander(f"{ikon} {i}. [{t.tingkat}] {t.judul} — {t.kategori}",
                             expanded=(i == 1)):
                st.markdown(f"**Bukti:** {t.bukti}")
                st.markdown(f"**Penjelasan:** {t.penjelasan}")
                st.markdown("**Langkah perbaikan:**")
                for no, langkah in enumerate(t.langkah_perbaikan, 1):
                    st.markdown(f"{no}. {langkah}")

    with tab_statistik:
        st.caption("Dihitung oleh program (bukan AI), jadi angkanya pasti.")
        st.json(statistik)

    with tab_log:
        st.caption("Inilah persis log yang dikirim ke AI, setelah data sensitif disamarkan.")
        st.code(keluaran["log_aman"], language="log")

    with tab_peta:
        st.caption("Pasangan label ↔ nilai asli. Hanya ada di komputer ini, TIDAK dikirim ke AI.")
        if keluaran["peta_samaran"]:
            st.table({"Label": list(keluaran["peta_samaran"].keys()),
                      "Nilai asli": list(keluaran["peta_samaran"].values())})
        else:
            st.write("Tidak ada data yang perlu disamarkan.")
