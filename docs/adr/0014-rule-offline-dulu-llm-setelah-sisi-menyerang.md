# Rule offline dulu, LLM setelah sisi menyerang

Sebelum jalur serangan (M7P), Zweihander menambah Rule yang bisa berjalan tanpa jaringan dan tanpa LLM: GitHub Actions, dependency, login dan sesi, serta setelan framework dan container (M7B, v0.2.8). Semuanya masuk ke Area Code, jadi `zwei` tanpa subcommand langsung menjalankannya. Idenya berasal dari perbandingan dengan `cloudflare/security-audit-skill`, yang mengaudit repo memakai LLM. Bagian yang bisa ditulis sebagai aturan pasti diambil sekarang. Bagian yang butuh LLM baru dipertimbangkan setelah `zwei attack` (M15–M17), dengan ADR baru, dan [ADR 0008](0008-tidak-ada-llm-di-dalam-zweihander.md) tetap berlaku sampai saat itu.

Syarat di [ADR 0013](0013-jalur-serangan-tanpa-jaringan-lebih-dulu.md) bahwa 3 developer lain mencoba Zweihander sebelum M7P dibatalkan, karena tidak ada orangnya dan proyek tidak boleh berhenti menunggu. Gantinya adalah uji lapangan di proyek nyata milik sendiri.

## Considered Options

- **Memanggil LLM sekarang untuk mencari celah logika.** Ditolak untuk saat ini. Kode user keluar dari mesin, hasilnya berubah di setiap scan, dan ada biaya.
- **Langsung M7P tanpa Rule baru.** Ditolak. Di 21 folder proyek, 35 dari 57 Finding hanya soal `.gitignore`, sedangkan workflow CI sama sekali tidak diperiksa. Jalur serangan butuh bahan yang lebih baik.
- **Semua Rule v0.3 (M11) sekaligus.** Ditolak. Pola `innerHTML` dan sejenisnya muncul di 50 file, jadi pemeriksaan itu menunggu analisis AST. Pemeriksaan versi dependency butuh database yang harus diunduh.
- **Perintah terpisah untuk Rule baru.** Ditolak. Satu `zwei` harus mencakup semua pemeriksaan yang hanya membaca.

## Consequences

- Uji lapangan hanya menemukan Finding yang salah. Apakah orang lain memahami tampilannya tetap belum diketahui.
- Rule berbasis pencocokan teks tidak melihat alur data. Confidence-nya paling tinggi `medium`, kecuali polanya sendiri sudah pasti.
- Pola yang aman secara default di versi library sekarang tidak menjadi Rule, misalnya `jwt.verify` tanpa `algorithms`.
