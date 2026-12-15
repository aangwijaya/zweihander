# Mesin scan sendiri, dengan Rule secret yang di-port dari gitleaks

Zweihander memakai mesin scan sendiri di Rust untuk secret dan dependency, bukan menjalankan gitleaks atau osv-scanner. Dengan begitu Zweihander tetap satu binary, masking secret, **Fingerprint**, dan **Exposure** terjamin di setiap **Finding**, dan tidak ada binary luar yang dijalankan terhadap repo yang tidak tepercaya. Supaya tidak mulai dari nol, **Rule** secret di-port dari config gitleaks (lisensi MIT, regex RE2 yang cocok dengan crate `regex`) dengan atribusi lalu dirawat sendiri. Data dependency diambil dari dump OSV offline per ekosistem.

## Considered Options

- **Adapter ke binary gitleaks dan osv-scanner.** Ditolak karena menambah dependency instalasi, output harus dinormalkan ulang tanpa jaminan masking, dan gitleaks sudah dinyatakan feature-complete (maintainer beralih ke Betterleaks), sehingga bergantung pada binary-nya tidak memberi keuntungan ke depan.
- **Menulis semua Rule secret dari nol** (spec awal). Ditolak karena membuang pola yang sudah teruji di lapangan.
