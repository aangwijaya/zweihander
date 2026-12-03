# Tidak ada lalu lintas jaringan kecuali diminta

Zweihander membaca secret dan sebagian berjalan sebagai root, jadi ia harus bisa dibuktikan diam. Ia tidak mengirim telemetri, statistik pemakaian, atau pengecekan update. Jaringan hanya dipakai ketika user memintanya secara eksplisit: `--online`, `zwei code update-db`, scan web, dan `--ssh`.

## Considered Options

- **Pengecekan update otomatis.** Ditolak karena satu request diam-diam sudah cukup merusak janji ini, dan request itu sendiri membocorkan bahwa sebuah mesin sedang diaudit.
