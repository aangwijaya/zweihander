# Versi web berjalan di browser, tanpa upload

Setelah v0.1 (M6) dan sebelum M7, Zweihander mendapat versi web (M6W) sebagai demo portofolio yang bisa langsung dicoba tanpa instal. Mesin `zwei-core` dan `zwei-code` dikompilasi ke WebAssembly lewat crate `zwei-wasm`. Pengguna memilih folder atau file `.zip`, dan scan berjalan di tab browser mereka sendiri. Tidak ada kode, file, atau hasil scan yang dikirim ke mana pun. Cakupannya hanya Area Code, ditambah tiga alat kecil yang memakai `scan_text` yang sama.

Tampilan ditulis dengan TypeScript polos yang dikompilasi oleh `tsc` saja, tanpa framework dan tanpa bundler, di folder `web/` pada repo yang sama. Content-Security-Policy yang ketat dan test CI terhadap URL di hasil build membuat klaim "tidak ada yang terkirim" dijaga oleh browser, bukan hanya oleh janji. Kode yang dimuat cukup kecil untuk dibaca siapa pun. Situs statis di GitHub Pages, di-deploy hanya saat Release ke `main`, tanpa analytics.

## Considered Options

- **Upload ke server kita.** Ditolak. Scanner secret yang menerima kode berarti menerima semua secret orang lain, butuh server berbayar, dan bertentangan dengan [ADR 0007](0007-tidak-ada-jaringan-kecuali-diminta.md).
- **Mesin ditulis ulang di JavaScript.** Ditolak. Dua mesin berarti dua sumber bug, dan hasil scan web dan CLI bisa berbeda untuk repo yang sama.
- **Framework UI (React, Svelte, Leptos).** Ditolak untuk UI sekecil ini. Framework menambah dependency npm yang harus dipercaya di dalam alat yang mengklaim tidak mengirim apa pun, dan bagian yang ingin ditonjolkan adalah mesin Rust-nya.
- **Vite sebagai bundler.** Ditolak (2026-12-15, menggantikan pilihan awal di ADR ini). Vite menambah dependency npm, termasuk binary native untuk tiap platform. `tsc` saja cukup untuk modul ES, Web Worker, dan memuat `.wasm`, dengan satu devDependency yang tidak punya dependency lain.
- **Membongkar `.zip` di TypeScript dengan `DecompressionStream`.** Ditolak. Parser dan batas zip bomb hanya teruji oleh test TypeScript, sedangkan di Rust keduanya teruji dengan fixture seperti parser lain.
- **Repo terpisah untuk web.** Ditolak. Web akan tertinggal dari Rule terbaru, dan versi mesin bisa berbeda dari CLI.
- **Menggantikan M7.** Ditolak. Web menunjukkan sisi yang bisa langsung dicoba, sedangkan M7 menunjukkan sisi root dan sistem.

## Consequences

- File `.zip` dibongkar di `zwei-wasm` dengan parser zip sendiri dan `miniz_oxide` (Rust murni, `forbid(unsafe_code)`), dengan batas ukuran yang sama dengan scan folder.
- Batas 20.000 file atau 200 MB dihitung setelah aturan walk (`.git`, `node_modules`, `vendor`, `dist`, `build`, `.gitignore`, > 1 MiB), supaya repo JavaScript biasa dengan `node_modules` tetap muat.
- `zwei-code` memisahkan `scan_files` (murni, tanpa filesystem) dari `scan_codebase` (walk, `.git`, cek root) di belakang fitur Cargo `fs`, sehingga `zwei-wasm` cukup memanggil `scan_files`.
- Coding Agents, Host, dan Web tetap hanya ada di CLI. Halaman web menjelaskan hal ini dan menautkan ke CLI.
- Halaman berbahasa English dengan toggle Bahasa Indonesia, karena teks Rule sudah dua bahasa.
- URL repo GitHub sebagai input ditunda, karena butuh jaringan ke GitHub dan CORS-nya belum dipastikan.
