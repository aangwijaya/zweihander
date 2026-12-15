# Zweihander tidak pernah menulis ke server yang diaudit

Mode `--ssh` menjalankan **Host Scanner** yang sudah terpasang di server lewat binary `ssh` milik sistem, lalu membaca output-nya. Zweihander tidak meng-upload binary sementara ke server. Cara upload memang lebih praktis, tetapi berarti menulis ke server dan menjalankan file sementara sebagai root, yang bertentangan dengan prinsip read-only dan meninggalkan file yang bisa ditukar oleh user lain di server sebelum dijalankan.

## Considered Options

- **Upload binary sementara, jalankan, lalu hapus.** Ditolak karena alasan di atas.
- **Manual saja dengan `scp`.** Ditolak karena audit lewat SSH adalah salah satu tujuan produk.
