# Web Scanner adalah program terpisah

Setelah M7P, Zweihander mendapat Area Web pasif (M9, v0.4.0), dan untuk pertama kalinya punya kode yang membuka koneksi internet. Kode itu ditaruh di program sendiri, `zwei-web`, bukan di dalam `zwei`. Dengan begitu janji [ADR 0007](0007-tidak-ada-jaringan-kecuali-diminta.md) bisa dibuktikan, bukan hanya ditulis: CI gagal kalau `zwei` memuat crate jaringan. User tetap memasang satu kali dan mengetik satu perintah, karena skrip install memasang keduanya dan `zwei web` yang menjalankan `zwei-web`.

`zwei` hanya menjalankan `zwei-web` yang ada di folder yang sama dengannya dan versinya sama. Tidak ada pencarian lewat `$PATH`. Keduanya bicara lewat stdout berformat JSON Lines, seperti dengan Host Scanner.

## Considered Options

- **`zwei-web` sebagai library di dalam `zwei`,** seperti rencana semula di SPEC. Ditolak. Setiap `zwei` yang terpasang akan membawa klien HTTP, dan orang yang memeriksa klaim "offline" harus percaya bahwa kode itu tidak terpanggil.
- **Library di balik fitur Cargo.** Ditolak. Program di halaman Release harus memilih salah satu: tanpa Area Web, atau tanpa bukti offline.
- **`tokio`, `reqwest`, dan `hickory`.** Ditolak untuk M9. Empat koneksi bersamaan cukup dengan thread biasa, dan setiap crate tambahan adalah kode orang lain yang ikut dipercaya. Dipakai `ureq` 3 di atas `rustls` dengan `aws-lc-rs`, karena provider itu menyediakan `X25519MLKEM768`.
- **Bukti kepemilikan lewat DNS TXT sejak awal.** Ditunda. DNS butuh crate sendiri, sedangkan file `/.well-known/zwei-verify.txt` cukup dengan klien HTTP yang sudah ada.
- **Lab uji dengan docker-compose.** Ditolak. Pipeline dan CI menjalankan test tanpa Docker dan tanpa jaringan. Server uji ditulis dalam Rust dan hanya mendengarkan di `127.0.0.1`.

## Consequences

- Rilis berisi satu program lagi. Skrip install, arsip, dan cara memperbarui ikut berubah.
- Situs yang tidak bisa ditambahi file belum bisa dipindai sampai verifikasi DNS ada.
- Pemilihan provider TLS di `ureq` belum dijamin stabil antar-versi, jadi versinya dikunci dan kenaikannya diuji.
- Build statis `aws-lc-rs` untuk Linux x86\_64 dan aarch64 serta lisensinya harus terbukti di M9.1. Kalau gagal, keputusan crate dibuka lagi sebelum pekerjaan lain dimulai.
- Di Windows `zwei web` menyarankan WSL, karena build `aws-lc-rs` di sana butuh pengaturan tambahan.
- Fitur lain yang memakai jaringan ikut terikat: Cloud Account (v0.3) menjadi program terpisah juga, dan `--online` serta `update-db` untuk OSV tidak boleh menambah crate jaringan ke `zwei`. Bentuk OSV diputuskan saat M11 dimulai.
- Keputusan ini menarik M9 ke jalur portofolio dan memperluas [ADR 0010](0010-jalur-portofolio-v01-ramping-lalu-m7.md). `zwei attack` (M15–M17) tetap butuh persetujuan baru.
