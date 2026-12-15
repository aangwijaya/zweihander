# Changelog

Satu bagian per merge ke `main`: versi, tanggal, lalu poin singkat. Yang terbaru di atas.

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
