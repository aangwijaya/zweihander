# Exposure mengelompokkan temuan, bukan skor kepatuhan

Tujuan Zweihander adalah menunjukkan bagian mana yang bisa ditembus dari luar. Karena itu setiap **Finding** membawa **Exposure**, dan tampilan serta laporan utama memisahkan **Outside Finding** dari **Inside Finding**, lalu mengurutkan berdasarkan severity di dalam tiap kelompok; ringkasan 5 teratas diambil dari Outside. Tidak ada skor gabungan 0–100, karena skor yang tinggi bisa menutupi satu `.env` yang terbuka ke internet; **Hardening Score** hanya ada untuk area yang punya **Rule** lulus/gagal. Kalau Exposure tidak bisa dipastikan, yang dipakai adalah kemungkinan paling terbuka beserta **Assumption**-nya, bukan yang paling ringan. Exposure adalah bagian dari format **Report**, jadi mengubah nilai-nilainya berarti menaikkan versi laporan.

## Considered Options

- **Memakai Attack Vector dari CVSS** (Network, Adjacent, Local, Physical). Ditolak karena tidak bisa membedakan dua titik masuk yang paling khas untuk developer yang memakai AI: orang yang bisa mengubah repo atau dependency (`repo`) dan orang yang bisa menaruh konten yang dibaca **Coding Agent** atau **LLM App** (`content`).
- **Urutan ketat: Exposure dulu, baru severity.** Ditolak karena header `Referrer-Policy` yang hilang (`internet`, Low) akan tampil di atas akun lokal tanpa password (`local`, Critical).
