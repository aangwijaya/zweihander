# Developer yang membangun dengan AI adalah pengguna utama

Zweihander dirancang pertama untuk developer dan tim kecil yang membangun aplikasi dengan bantuan **Coding Agent** dan tidak punya orang security, bukan untuk sysadmin atau pentester. Urutan fitur, kategori yang dikerjakan lebih dulu, dan bentuk antarmuka mengikuti kebutuhan pengguna ini.

## Considered Options

- **Sysadmin/DevOps lebih dulu.** Spec awal memulai v0.1 dari audit host sebagai root. Ditolak karena hardening server sudah dilayani Lynis dan CIS Benchmark, sedangkan masalah yang memicu proyek ini adalah kebocoran, **Coding Agent** tanpa sandbox, **Agentic App** yang tidak aman, dan biaya yang membengkak di tangan developer.
- **Pentester lebih dulu.** Ditolak karena nuclei dan Burp sudah melayani kebutuhan itu. Sisi menyerang Zweihander tetap ada, tetapi sebagai peta awal untuk pentester, bukan pengganti mereka.

## Consequences

- v0.1 bekerja dari dalam, yaitu repo dan mesin developer, tanpa root, jaringan, atau verifikasi domain. **Host Scanner** dan pemeriksaan pasif domain milik user menyusul di v0.2.
