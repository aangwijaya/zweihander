# Fingerprint secret berentropi rendah memakai versi termask

**Fingerprint** Code dihitung dari isi yang cocok, sehingga secret yang dirotasi menjadi **Finding** baru. Untuk secret berentropi rendah (< 4.0 bit/karakter atau panjang < 20), hash dari isi penuh bisa ditebak dengan brute-force oleh siapa pun yang memegang laporan JSON atau SARIF. Karena itu Fingerprint secret seperti itu memakai versi termask ditambah panjangnya, dan secret itu tidak dikorelasikan lewat hash di jalur serangan. Laporan Markdown dan HTML, yang paling sering dibagikan ke luar tim, tidak memuat Fingerprint sama sekali.

## Considered Options

- **Hash isi penuh untuk semua secret, dan nyatakan bahwa laporan bersifat rahasia.** Ditolak karena laporan memang dibagikan, misalnya ke konsultan atau atasan yang tidak punya akses ke repo, dan password lemah di URL database bisa terbaca dari hash-nya.
- **Hash lambat (mis. Argon2) untuk isi secret.** Ditolak karena menambah dependency dan memperlambat scan, tetapi password yang sangat lemah tetap bisa ditebak.

## Consequences

- Rotasi secret berentropi rendah dengan awalan dan panjang yang sama tidak terdeteksi sebagai Finding baru di baseline CI.
