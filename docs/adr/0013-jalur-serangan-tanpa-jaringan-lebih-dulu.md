# Jalur serangan tanpa jaringan lebih dulu

Setelah M7W, Zweihander menampilkan kedua sisinya, bertahan dan menyerang, dalam satu siklus: temukan celah, rangkai menjadi **Attack Path**, perbaiki, lalu buktikan bahwa celahnya tertutup. Tahap pertamanya (M7P, v0.3.0) hanya memakai **Finding** dari Code, Coding Agents, dan Host yang sudah ada, tanpa satu request pun. Tahap ini dipilih karena risikonya paling kecil, tidak butuh **Verified Target**, dan tetap utuh sebagai demo portofolio kalau proyek berhenti di sana. Keputusan ini menarik sebagian M14 ke depan dan memperluas [ADR 0010](0010-jalur-portofolio-v01-ramping-lalu-m7.md).

Dua tahap berikutnya hanya dicatat sebagai arah: scan web pasif dengan lab lokal `testbed/` (M9), lalu versi kecil `zwei attack` (M15–M17). Keduanya butuh persetujuan baru.

## Considered Options

- **Langsung `zwei attack`.** Ditolak. Perintah itu butuh scan web, Verified Target, dan verifikasi aman, dan belum satu pun ada. Demo baru terlihat setelah semuanya selesai.
- **Scan web pasif lebih dulu.** Ditolak sebagai tahap pertama. Hasilnya mirip scanner lain, sedangkan rangkaian antar-Area adalah hal yang hanya bisa dilakukan Zweihander.
- **Sisi bertahan dengan membaca log atau memantau terus-menerus.** Ditolak. Zweihander adalah alat scan, bukan layanan yang selalu berjalan, dan kebutuhan itu sudah dilayani Wazuh dan CrowdSec.
- **Mode blue team dan red team yang dipilih user.** Ditolak. Keduanya tahap dari alur yang sama. `zwei` tanpa subcommand menjalankan semua pemeriksaan yang hanya membaca (Code, Coding Agents, dan Host) sekaligus merangkainya. Hanya bagian yang memakai jaringan atau mengirim **Probe** yang mendapat perintah sendiri, sehingga mengetik `zwei` selalu aman.
- **Attack Path menaikkan severity Finding atau ikut `--fail-on`.** Ditolak untuk versi pertama. CI user tidak boleh tiba-tiba gagal karena korelasi yang belum teruji di lapangan.
- **Hanya menampilkan jalur yang hubungannya pasti.** Ditolak. Zweihander sering tidak bisa tahu apakah sebuah repo berjalan di server tertentu. Jalurnya tetap tampil dengan **Assumption** dan confidence yang turun satu tingkat, sama seperti **Exposure**.
- **Skor kepatuhan ISO 27001.** Ditolak, dengan alasan yang sama seperti di [ADR 0002](0002-exposure-mengelompokkan-temuan.md). Yang boleh dibuat adalah satu halaman yang memetakan Area ke kontrol, tanpa klaim "compliant".

## Consequences

- Attack Path yang disusun dari Finding yang salah juga salah. Karena itu Finding diuji dulu di proyek nyata sebelum kode M7P ditulis. Syarat semula, yaitu dicoba oleh 3 developer lain, dibatalkan di [ADR 0014](0014-rule-offline-dulu-llm-setelah-sisi-menyerang.md).
- `zwei` harus mencakup Host lebih dulu (M7A, v0.2.7), supaya jalur antara repo dan host di mesin yang sama terbentuk tanpa langkah tambahan. `zwei paths` hanya untuk Report dari mesin yang berbeda.
- Finding hanya disebut **Closed** kalau scan kedua memang memeriksa bagian itu. Karena itu Report harus mencatat pemakaian `--baseline`, yang sekarang menghapus Finding tanpa jejak. `REPORT_VERSION` naik menjadi 3.
- Password database biasanya berentropi rendah, jadi tidak dikorelasikan lewat hash ([ADR 0009](0009-fingerprint-secret-lemah-memakai-versi-termask.md)). Hubungannya disimpulkan dari jenis layanan, sehingga selalu membawa Assumption sampai user memastikannya di `zwei.toml`.
- Larangan di SPEC tetap berlaku untuk semua tahap: tanpa eksploitasi, dan Probe hanya ke target milik sendiri.
