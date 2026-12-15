# Tidak ada Probe ke project BaaS tanpa bukti kepemilikan

Project Supabase atau Firebase berada di domain provider, bukan di domain user, jadi verifikasi lewat DNS atau `.well-known` tidak membuktikan apa pun tentang project itu. Anon key yang ditemukan di bundle JS juga bisa saja milik orang lain yang disalin ke situs yang sudah terverifikasi. Karena itu BaaS diperiksa secara statis dari repo (migration tanpa RLS, rules yang terbuka), dan anon key yang ditemukan di bundle hanya dicatat. **Probe** ke project BaaS baru boleh dikirim setelah pemilik menaruh token verifikasi di dalam project itu sendiri, dan Probe hanya meminta jumlah baris tanpa membaca isinya.

## Considered Options

- **Probe memakai anon key yang ditemukan di bundle**, seperti yang dilakukan penyerang. Ditolak karena membuat Zweihander bisa dipakai untuk memeriksa project milik orang lain.
