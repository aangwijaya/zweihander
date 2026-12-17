# Changelog

Satu bagian per merge ke `main`: versi, tanggal, lalu poin singkat. Yang terbaru di atas.

## Unreleased
- Host Scanner `zwei-host`: Rules for accounts, SSH (including post-quantum key exchange), setuid files, network listeners, sysctl, firewall and Docker port bypass, and readable secret files
- `zwei host`: runs the local Host Scanner only from a root-owned path, with sudo, and `R` to rescan as root
- CI: cache, prebuilt cargo-deny/cargo-audit and parallel jobs
- `firewall.docker_bypass` reads Docker's iptables-nft DNAT rules from `nft -j` (Ubuntu 24.04); the TUI footer lists `R` (rescan as root)

## 0.1.3
2026-12-16
- Web: nama file hasil build memakai hash isi, jadi cache browser tidak lagi mencampur file versi lama dan baru
- Web: area drop menampilkan spinner, nama pilihan, lalu tanda selesai atau gagal
- Web: header kembali berupa teks; mark Zweihander tetap di area drop

## 0.1.2
2026-12-16
- Web: favicon, logo, dan mark Zweihander yang mengikuti tema terang atau gelap
- Web: judul Report menyebut sumbernya (folder, `.zip`, teks tempelan, atau jenis rules); Report alat kecil hilang saat pindah tab
- Web: JWT inspector menerima awalan `Bearer ` dan memberi pesan jelas untuk token yang tersamarkan (`•`)
- Web: nama folder atau `.zip` yang memuat `$&` tampil apa adanya

## 0.1.1
2026-12-16
- Versi web di browser (ADR 0011): Rule `zwei code` jalan di tab lewat WebAssembly, tanpa upload, backend, akun, atau analytics
- Web: pilih folder, drag-and-drop, atau `.zip` (dibongkar di Rust, zip bomb dan symlink ditolak); batas 20.000 file atau 200 MB dengan pesan "gunakan CLI"
- Web: matriks Exposure × Severity, 5 Outside Finding teratas, tabel Finding yang bisa difilter, unduh JSON dan Markdown
- Web: Tempel & cek, JWT inspector, dan cek rules Supabase/Firebase; English dengan toggle Bahasa Indonesia
- Web: CSP tanpa domain luar, dicek di CI pada hasil build; TypeScript dipin dengan hash
- CI: job `web`; deploy GitHub Pages hanya dari tag `v*` yang commit-nya ada di `main`

## 0.1.0
2026-12-15
- `zwei code`: Rule Secrets (di-port dari gitleaks), Client exposure (Supabase, Firebase, variabel `NEXT_PUBLIC_*`/`VITE_*`), dan Config
- `zwei code`: Rule AI leak, termasuk file Coding Agent di folder web dan repo yang menjalankan perintah saat dibuka
- `zwei code`: Rule LLM App dan Agentic App untuk OpenAI SDK, Claude Agent SDK, LangChain, dan Vercel AI SDK
- `zwei code`: Rule Crypto post-quantum untuk key exchange TLS/SSH dan inventaris kunci RSA/ECDSA; `crypto_lifetime = "long"` menaikkan severity
- `zwei coding-agents`: audit Claude Code, Codex CLI, Gemini CLI, OpenCode, dan Jcode, termasuk Lethal Trifecta
- Finding diurutkan berdasarkan Exposure; secret selalu dimask; Fingerprint `zwei-fp-v1`
- TUI, serta output text, JSON, Markdown, dan SARIF dengan `--fail-on`, `--baseline`, dan `.zweiignore`
- CI: fmt, clippy, test, `cargo deny`, `cargo audit`, dan scan repo ini sendiri dengan upload SARIF
- Release: binary Linux musl x86\_64 dan aarch64 dengan `SHA256SUMS` dan attestation
- Spesifikasi, glossary, ADR 0001–0011, dan aturan kerja Coding Agent di `AGENTS.md`
- Logo dan icon (`assets/brand/`), README yang mencakup semua audit v0.1
- Lisensi: all rights reserved untuk sementara (`LICENSE`), atribusi pihak ketiga di `NOTICE`
