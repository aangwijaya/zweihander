# Host Scanner juga mencari jejak peretasan

Setelah `zwei web` (M9), Host Scanner mendapat grup Rule baru, `traces` (M7T, v0.5.0). Sampai sekarang Zweihander hanya menjawab "apakah server ini mudah ditembus?". Grup ini menambah pertanyaan kedua: "apakah ada tanda bahwa seseorang sudah pernah masuk dan meninggalkan sesuatu?" Ide ini sebelumnya disisihkan karena dianggap penanganan insiden. Yang diambil hanya bagian yang cocok dengan cara kerja Zweihander: sekali jalan, hanya membaca, dan tanpa jaringan.

Hasilnya adalah **Trace**, yaitu petunjuk dan bukan bukti. Report tidak pernah menyatakan sebuah host bersih, karena penyerang yang sudah menjadi root bisa menyembunyikan jejaknya dari program apa pun yang berjalan di host itu, termasuk Host Scanner.

## Considered Options

- **SIEM atau pemantauan terus-menerus.** Ditolak. Itu butuh program yang selalu menyala, penyimpanan log, dan data dari banyak mesin. Zweihander berjalan sekali lalu selesai.
- **Mencocokkan hash malware, daftar IP, atau nama kelompok penyerang.** Ditolak. Datanya cepat usang dan harus diperbarui lewat jaringan ([ADR 0007](0007-tidak-ada-jaringan-kecuali-diminta.md)). Yang dicari adalah cara bertahan di host, yang jarang berubah.
- **Perintah terpisah.** Ditolak. Satu `zwei` harus mencakup semua pemeriksaan yang hanya membaca.
- **Memakai kategori Host yang sudah ada.** Ditolak. Jejak akan tercampur dengan konfigurasi yang salah, padahal tindakannya berbeda: yang satu diperbaiki, yang lain diselidiki dulu.
- **Menjalankan `dpkg --verify` atau `rpm -V`.** Ditolak untuk versi pertama. Daftar file paket milik `dpkg` cukup dibaca sebagai teks. Distro lain menyusul.
- **Melaporkan semua yang tidak berasal dari paket sebagai gagal.** Ditolak. Service buatan sendiri itu wajar. Hal seperti itu menjadi inventaris (status `info`), dan yang baru muncul terlihat lewat `zwei diff`.

## Consequences

- `zwei --fail-on` di server bisa gagal karena Trace, bukan hanya karena konfigurasi.
- Kategori baru `traces` menaikkan `REPORT_VERSION` menjadi 4. `zwei` versi lama menolak Report itu.
- Trace tidak ikut dihitung dalam Hardening Score. Tidak adanya jejak bukan pengerasan, dan skor lama tidak boleh berubah karena Rule ini.
- `zwei diff`, yang sebelumnya hanya membaca Finding gagal, juga membandingkan dua Rule inventaris.
- Isi cron, service, dan file shell bisa memuat password, jadi baris perintahnya tidak pernah masuk ke Report.
- Penyaringan paket hanya bekerja di Debian dan Ubuntu. Di distro lain Rule inventaris paket berstatus `skipped`.
- Keputusan ini menambah M7T ke jalur portofolio dan memperluas [ADR 0010](0010-jalur-portofolio-v01-ramping-lalu-m7.md).
