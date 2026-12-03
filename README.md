# Zweihander

A security auditor for developers who build with AI. Zweihander shows what someone outside could get into: secrets and leaks in your repo, Coding Agents running without a sandbox, and the LLM apps you ship.

> **Status:** early development. Nothing to install yet. The first release (v0.1) covers your repo and your own machine.

- **Rust + terminal UI.** One binary, `zwei`.
- **Read-only and quiet.** No telemetry, no update checks, and no network unless you ask (ADR 0007).
- **No LLM inside.** Results are deterministic and repeatable (ADR 0008).
- **Findings grouped by Exposure:** what the internet, a repo contributor, or a malicious document could reach, before what needs a foothold inside.

Planned for v0.1: secret and AI-leak checks in your code, checks for LLM and agentic apps, and a review of the Coding Agents on your machine (Claude Code, Codex CLI, Gemini CLI), with text, JSON, Markdown and SARIF output for CI. The Host Scanner for Linux servers follows in v0.2.

The full design is in [`docs/SPEC.md`](docs/SPEC.md), the terms in [`GLOSSARY.md`](GLOSSARY.md), and the decisions in [`docs/adr/`](docs/adr/). Changes per release are in [`CHANGELOG.md`](CHANGELOG.md).

## Bahasa Indonesia

Zweihander adalah auditor keamanan untuk developer yang membangun aplikasi dengan bantuan AI. Ia menunjukkan bagian mana yang bisa ditembus dari luar: secret yang bocor di repo, Coding Agent yang jalan tanpa sandbox, dan LLM App yang Anda buat. Proyek ini masih dalam tahap awal pengembangan. Spesifikasinya ada di [`docs/SPEC.md`](docs/SPEC.md).

## License

MIT OR Apache-2.0.
