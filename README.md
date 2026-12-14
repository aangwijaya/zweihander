<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/v2/zweihander-logo-dark.svg">
    <img alt="Zweihander" src="assets/brand/v2/zweihander-logo.svg" width="360">
  </picture>
</p>

# Zweihander

A security auditor for developers who build with AI. Zweihander answers one question: **what could someone outside get into?** It looks at your code, the Coding Agents on your machine, and later your servers and running apps, and sorts every Finding by how reachable it is.

> **Status:** early development. Nothing to install yet. The first release (v0.1) covers your repo and your own machine.

- **Rust + terminal UI.** One binary, `zwei`, with an equivalent non-interactive mode for CI.
- **Read-only and quiet.** No telemetry, no update checks, and no network unless you ask (ADR 0007).
- **No LLM inside.** Results are deterministic and repeatable (ADR 0008).
- **Findings grouped by Exposure:** what the internet, a repo contributor, or a malicious document could reach, before what needs a foothold inside.

## What v0.1 checks

**Your code**
- **Secrets:** around 40 rules ported from gitleaks for LLM providers, cloud, Git hosts, payments, Supabase/Firebase, private keys and database URLs, plus committed `.env` files.
- **Client exposure:** server keys in `NEXT_PUBLIC_*`/`VITE_*` variables, Supabase tables without row level security, open Firebase rules.
- **Config:** debug mode in production, published source maps, containers running as root, databases exposed on `0.0.0.0`.
- **AI leak:** Coding Agent history and MCP configs with tokens committed to the repo, agent files in public web folders, hidden Unicode or injected instructions in `AGENTS.md`/`CLAUDE.md`-style files, and repos that run commands when opened.
- **LLM and agentic apps:** for the OpenAI SDK, Claude Agent SDK, LangChain and Vercel AI SDK: code execution without a sandbox, model output in `eval`/SQL/shell, user input in the system prompt, unsanitised HTML output, unauthenticated MCP servers, and agent loops without limits.
- **Post-quantum readiness:** TLS and SSH key exchange without a hybrid post-quantum group, and an inventory of RSA and ECDSA keys. Fixes always point to hybrid key exchange (`X25519MLKEM768`) through upgrades and library defaults, never to hand-rolled crypto.

**Your machine**
- **Coding Agents:** Claude Code, Codex CLI, Gemini CLI, OpenCode and Jcode. Sandbox and approval settings, permissions, MCP servers, hooks, which credential files are present (their contents are never read), and the Lethal Trifecta: private data, untrusted content and a way out, in one agent.

Output: text, JSON, Markdown and SARIF, with `--fail-on` and `--baseline` for CI.

## Next

- **Host Scanner** (`zwei-host`): a static, read-only binary that audits a Linux server from the inside (accounts, SSH, filesystem, network, kernel, firewall), without opening a port.
- **Web:** headers, TLS, exposed files and BaaS settings of apps you have verified you own.
- **Later:** cost guardrails, deeper code rules (auth, crypto, injection, dependencies, supply chain) and attack paths built from combined Findings.

The full design is in [`docs/SPEC.md`](docs/SPEC.md), the terms in [`GLOSSARY.md`](GLOSSARY.md), and the decisions in [`docs/adr/`](docs/adr/). Changes per release are in [`CHANGELOG.md`](CHANGELOG.md).

## Bahasa Indonesia

Zweihander adalah auditor keamanan untuk developer yang membangun aplikasi dengan bantuan AI. Ia menunjukkan bagian mana yang bisa ditembus dari luar. Rilis pertama (v0.1) memeriksa secret yang bocor di repo, konfigurasi yang terbuka, LLM App yang Anda buat, kesiapan post-quantum pada key exchange TLS dan SSH, serta Coding Agent di mesin Anda yang jalan tanpa sandbox. Setelah itu menyusul audit server Linux (Host Scanner) dan aplikasi web milik sendiri. Proyek ini masih dalam tahap awal pengembangan. Spesifikasinya ada di [`docs/SPEC.md`](docs/SPEC.md).

## License

MIT OR Apache-2.0.
