# Windows native hanya untuk Area Code

Zweihander mendapat binary Windows native (M7W) dengan cakupan Area Code: `zwei code`, TUI, laporan, `--report`, `--baseline`, dan `--fail-on`. Hasil scan sebuah repo sama dengan di Linux, termasuk Fingerprint, sehingga baseline dari Windows berlaku di CI Linux. Coding Agents dan Host Scanner tidak tersedia di Windows native; keduanya tetap jalan lewat WSL. Keputusan ini menggantikan kalimat "Windows native belum direncanakan" di SPEC.

Pengaman pembacaan file memakai cara Windows, dan hanya `std`, tanpa `unsafe` dan tanpa crate baru. Setiap file dibuka dengan `FILE_FLAG_OPEN_REPARSE_POINT`, sehingga link yang ditukar setelah pengecekan ikut terbuka sebagai link, bukan sebagai targetnya, lalu ditolak. Symlink, junction, dan link buatan WSL semuanya terbaca sebagai link oleh Rust; ini sudah dicoba di Windows (2026-12-24).

## Considered Options

- **Cukup menyarankan WSL.** Ditolak. Developer yang membangun dengan AI di Windows sering tidak memakai WSL, sedangkan mesin scan-nya sudah bisa dikompilasi untuk Windows.
- **Ikut memeriksa Coding Agents di Windows native.** Ditunda. Lokasi config, sandbox, dan setting bawaan tiap tool di Windows harus diverifikasi dulu ke dokumentasi resminya. Tanpa itu, penilaian Lethal Trifecta bisa salah.
- **Menyamakan file lewat nomor volume dan indeks file (crate `same-file`).** Ditolak. Membuka file tanpa mengikuti link sudah menutup celahnya, tanpa dependency baru di `zwei-core`.
- **Tanda tangan digital (code signing).** Ditunda. Sertifikatnya berbayar. Pengguna bisa mencocokkan checksum dan attestation seperti di Linux.
- **Binary Windows arm64.** Ditunda sampai ada yang membutuhkan.

## Consequences

- Windows tidak punya uid. Pengecekan pemilik file (`zwei.toml`, `--report`) dan penolakan root tidak berlaku di sana. Yang tetap berlaku: tidak mengikuti link, hanya file biasa, dan batas ukuran.
- `(dev, ino)` tidak tersedia, jadi batas 100 nama per file tidak berlaku di Windows. Jumlahnya tetap dibatasi oleh batas entri.
- File yang isinya hanya ada di cloud (mis. OneDrive Files On-Demand) tidak dibaca, karena membacanya memicu unduhan ([ADR 0007](0007-tidak-ada-jaringan-kecuali-diminta.md)). File itu dicatat di Coverage sebagai tidak terbaca.
- File ekspor dari TUI memakai izin folder tempatnya ditulis, bukan mode 0600.
- `zwei.exe` tidak bertanda tangan, sehingga Windows bisa menampilkan peringatan SmartScreen. README harus menyebutnya.
- CI menjalankan test di Windows. Sandbox Worker hanya Linux dan Gate tidak bisa menjalankan test Windows, jadi Node M7W dikerjakan Lead.
