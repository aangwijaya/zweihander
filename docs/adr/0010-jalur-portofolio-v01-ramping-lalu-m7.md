# Jalur portofolio: v0.1 ramping, lalu M7

Zweihander dibangun sebagai proyek portofolio dengan biaya sekecil mungkin. Karena itu hanya v0.1 dalam bentuk ramping (M1–M6) lalu M7 (Host Scanner) yang dikerjakan. v0.1 sudah bisa didemokan dengan lengkap (TUI, SARIF di GitHub Code Scanning, AI leak, dan Coding Agents). M7 menambahkan sisi root dan jaringan dari tujuan awal. Milestone lain beserta item yang ditunda tetap tertulis di SPEC sebagai rencana, tetapi tidak dikerjakan selama keputusan ini berlaku. Daftar pemangkasannya ada di bagian "Jalur portofolio" di SPEC.

## Considered Options

- **Spec penuh (M1–M17).** Ditolak. Perkiraannya 4–5 bulan full-time, dan nilai portofolio v0.4 (Web aktif) kecil dibanding biaya dan risikonya.
- **v0.1 saja tanpa M7.** Ditolak. Tanpa Host Scanner, tujuan "serangan dari root dan jaringan" sama sekali tidak tersentuh.

## Consequences

- Tanpa Area Web, Cloud Account, dan jalur serangan, Zweihander hanya menyimpulkan Exposure secara statis. Ia tidak membuktikan apa pun terhadap Target yang berjalan. README harus menyebut batasan ini.
- Batas v0.1 tetap berlaku: M7 baru dimulai setelah v0.1 dijalankan di 3–5 repo atau mesin developer lain.
- [ADR 0011](0011-versi-web-berjalan-di-browser-tanpa-upload.md) menambahkan versi web (M6W) di antara M6 dan M7.
- [ADR 0012](0012-windows-native-hanya-area-code.md) menambahkan versi Windows native (M7W) setelah M7.
- [ADR 0013](0013-jalur-serangan-tanpa-jaringan-lebih-dulu.md) menambahkan jalur serangan tanpa jaringan (M7P) setelah M7W, didahului M7A (satu perintah `zwei` untuk semua Area).
- [ADR 0014](0014-rule-offline-dulu-llm-setelah-sisi-menyerang.md) menambahkan Rule offline (M7B) di antara M7A dan M7P.
- [ADR 0015](0015-web-scanner-program-terpisah.md) menambahkan web pasif (M9) setelah M7P.
- [ADR 0016](0016-host-scanner-mencari-jejak-peretasan.md) menambahkan jejak peretasan di host (M7T) setelah M9.
