<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/v2/zweihander-logo-dark.svg">
    <img alt="Zweihander" src="assets/brand/v2/zweihander-logo.svg" width="360">
  </picture>
</p>

# Zweihander

**Zweihander is a private, offline security auditor for developers.** It scans your repo, your dev machine and your Linux servers for leaked secrets, exposed keys and risky config, finds unsafe code and supply chain risks, checks the AI parts of your stack (LLM apps, agentic apps and the Coding Agents you run), and flags TLS and SSH key exchange that is not yet post-quantum ready. Findings that fit together become an [Attack Path](#attack-paths): how someone gets in, what they reach, and the cheapest place to break it. Every Finding is sorted by Exposure, so what the internet can reach comes first.

**Nothing leaves your machine.** No upload, no account, no telemetry, no update checks and no third-party server. The network is used only when you ask for it with an explicit flag.

> **Status:** v0.3.1. It covers your repo, your own machine and the Linux servers you run the Host Scanner on. On Windows it covers your repo.

**Try it in the browser:** [aangwijaya.github.io/zweihander](https://aangwijaya.github.io/zweihander/). Pick a folder or a `.zip` and the code Rules run in your tab, compiled to WebAssembly. Nothing is uploaded; check the Network tab yourself. It also has Paste & check, a JWT inspector and a Supabase/Firebase rules check. Coding Agents and Host stay CLI only.

**Install.** On Linux (x86\_64 and aarch64):

```sh
curl -fsSL https://github.com/aangwijaya/zweihander/releases/latest/download/install.sh | sh
```

On Windows (x86\_64), in PowerShell:

```powershell
irm https://github.com/aangwijaya/zweihander/releases/latest/download/install.ps1 | iex
```

On macOS, or to build from source:

```sh
cargo install --locked --git https://github.com/aangwijaya/zweihander zwei-tui
```

Then run `zwei`: it scans the repo of this folder, the Coding Agents of your user and, on a Linux machine with the [Host Scanner](#host), the host, all in one Report. `zwei code <path>`, `zwei coding-agents` and `zwei host` scan one of them. [What the install scripts do](#install-scripts), and how to install by hand, is below.

- **Rust + terminal UI.** One binary, `zwei`, with an equivalent non-interactive mode for CI.
- **Read-only.** It never changes the code or machines it audits.
- **No LLM inside.** Results are deterministic and repeatable.
- **Findings grouped by Exposure:** what the internet, a repo contributor, or a malicious document could reach, before what needs a foothold inside.

<p align="center">
  <img alt="zwei code . on a sample repo: Findings sorted by Exposure, a Detail with the masked secret, the category tree and live search" src="docs/media/zwei-tui.gif" width="900">
</p>

<sub>A sample repo built from the test fixtures; every secret in it is fake. Re-record with <code>docs/media/make-demo.sh</code>.</sub>

## What it checks

**Your code**
- **Secrets:** around 40 rules ported from gitleaks for LLM providers, cloud, Git hosts, payments, Supabase/Firebase, private keys and database URLs, plus committed `.env` files.
- **Client exposure:** server keys in `NEXT_PUBLIC_*`/`VITE_*` variables, Supabase tables without row level security, open Firebase rules.
- **Config:** debug mode in production, published source maps, containers running as root, privileged or with dangerous capabilities, the Docker socket in a container, databases exposed on `0.0.0.0`, default passwords and login turned off for databases and dashboards in Compose and `.env` files.
- **Local AI services:** Ollama published on every interface and Open WebUI with login turned off.
- **Auth, injection and crypto:** JWT checks turned off, CORS open to every origin with cookies, session secrets in code, session cookies that JavaScript can read, SQL and shell commands built from variables, TLS verification turned off, predictable random tokens.
- **Supply chain:** GitHub Actions workflows that run pull request code or text with secrets, actions not pinned to a commit, dependencies from a URL, missing lockfiles, and installs that can change versions.
- **AI leak:** Coding Agent history and MCP configs with tokens committed to the repo, agent files in public web folders, hidden Unicode or injected instructions in `AGENTS.md`/`CLAUDE.md`-style files, and repos that run commands when opened.
- **LLM and agentic apps:** for the OpenAI SDK, Claude Agent SDK, LangChain and Vercel AI SDK: code execution without a sandbox, model output in `eval`/SQL/shell, user input in the system prompt, unsanitised HTML output, unauthenticated MCP servers, and agent loops without limits.
- **Post-quantum readiness:** TLS and SSH key exchange without a hybrid post-quantum group, and an inventory of RSA and ECDSA keys. Fixes always point to hybrid key exchange (`X25519MLKEM768`) through upgrades and library defaults, never to hand-rolled crypto.

**Your machine**
- **Coding Agents:** Claude Code, Codex CLI, Gemini CLI, OpenCode and Jcode. Sandbox and approval settings, permissions, MCP servers, hooks, which credential files are present (their contents are never read), and the Lethal Trifecta: private data, untrusted content and a way out, in one agent.

**Your Linux servers**
- **Host:** accounts, SSH, files, open services, kernel settings, firewall and deployed apps, with the separate [Host Scanner](#host).

Output: text, JSON, Markdown and SARIF, with `--fail-on` and `--baseline` for CI, and [`zwei diff`](#compare-two-scans) to see what a fix closed.

Every code scan says how complete it was. Text files over 1 MiB, files it cannot read and files that are not UTF-8 are not checked; the text, JSON and Markdown reports then say `partial` and name up to 20 of them.

## Attack paths

One Finding is a hole; an Attack Path shows where it leads. A database password in the repo and a database port open to the internet are two Findings and one path to your data:

```text
1. Database login in repo opens the database [db_password_to_data:postgres; score 60; confidence medium]
   attacker: Anyone who can read the repository and reach the exposed database port
   steps:
     - Read the database password in the repository, or see that authentication is off. [T1552.001; gains cred.db]
     - Connect to the database service that is reachable from the network. [T1133; gains db.access]
     - Read the data stored in the database. [T1213.006; gains db.data]
   break here: Close the database port, then turn authentication on and replace the password from the repo with one from a secret store.
```

<sub>Shortened: the real output also names the Findings behind each step, the missing control and the impact.</sub>

There are six kinds: a secret in the repo to a provider account, a database password to its data, content read by a Coding Agent to your credentials, a repo you open to your machine, an open Docker API to root, and an outside contributor to your CI secrets. Paths come from fixed rules and only from failed Findings. They are conclusions, not proof: Zweihander does not attack anything, and paths do not change severity, exit codes or SARIF.

`zwei` builds paths from everything it scans on one machine. When the repo and the server are apart, save a JSON Report on each and join them:

```sh
zwei paths repo.json server.json
```

Whether that repo runs on that server is an Assumption, listed under "Questions for the owner". Answer it in `zwei.toml`:

```toml
[context.host."web-01"]
runs_this_repo = true
```

### Compare two scans

```sh
zwei code . --format json -o before.json
# fix something, then scan again
zwei code . --format json -o after.json
zwei diff before.json after.json
```

Each Finding and path is `new`, `open`, `closed` or `unknown`. It is `closed` only when the second scan checked that part; otherwise it is `unknown` with the reason, such as a skipped file or a different `zwei` version. A closed secret still has to be rotated, because it can live on in the git history. Extra Rules from `--rules` are not recorded in a Report, so use the same Rules for both scans.

## Install scripts

[`install.sh`](scripts/install.sh) and [`install.ps1`](scripts/install.ps1) need no admin rights, except that `install.sh --host` uses `sudo` for its one install step. They download the archive of their own Release, compare it with `SHA256SUMS`, and install nothing when the hash differs. Run them again to update.

On Linux, add `--host` to also install the [Host Scanner](#host) as `/usr/local/bin/zwei-host` (owner `root:root`, mode 0755):

```sh
curl -fsSL https://github.com/aangwijaya/zweihander/releases/latest/download/install.sh | sh -s -- --host
```

`sudo` is used only for that step, after the hash is checked and `zwei` is installed. Without `--host`, `sudo` is never called. If `sudo` is missing or refused, `zwei` stays installed and the script prints the command to run again and exits 1.

| | Installs | `PATH` | Uninstall |
|---|---|---|---|
| Linux | `~/.local/bin/zwei`; with `--host` also `/usr/local/bin/zwei-host` | prints the line to add when the folder is missing | delete `~/.local/bin/zwei` (with `--host`: `sudo rm /usr/local/bin/zwei-host`) |
| Windows | `%LOCALAPPDATA%\Programs\zwei\zwei.exe` | adds the folder for your user | delete the folder and its `PATH` entry |

Without `--host`, the [Host Scanner](#host) stays in the Linux archive to install by hand.

The hash catches a broken download, not a Release that someone tampered with, because the script, the archive and the hashes come from the same place. The build attestation shows that a file was built from this repo. To check it first, download `install.sh` or an archive from the [Releases](https://github.com/aangwijaya/zweihander/releases) page and run `gh attestation verify <file> --repo aangwijaya/zweihander`.

## Windows

`zwei.exe` (x86\_64) scans **code**: `zwei code <path>`, the terminal UI, all report formats, `--report`, `--baseline`, `--fail-on`, `zwei paths` and `zwei diff`. For the same files it gives the same Findings and Fingerprints as on Linux, so a baseline works on both. `zwei` without a command scans the git repo of the current folder. `zwei coding-agents` and `zwei host` are not available there; run them in WSL.

To install by hand, download `zwei-<tag>-x86_64-pc-windows-msvc.zip` and `SHA256SUMS` from the [Releases](https://github.com/aangwijaya/zweihander/releases) page and compare the hash in PowerShell before you unpack it:

```powershell
Get-FileHash .\zwei-<tag>-x86_64-pc-windows-msvc.zip
```

`zwei.exe` is not signed, so Windows SmartScreen may warn on the first start. Files that OneDrive keeps only online are not read, because that would download them; the report then says `partial`.

## Limits

Zweihander reads files; it does not run your code, call your services or look at what is deployed.

- **A Finding is a lead, not proof.** Patterns can miss a secret built at runtime, and can flag something harmless. Confidence says how sure a Rule is; `zwei-ignore` and `.zweiignore` record what you decided to accept.
- **Exposure is a best guess.** Without your infrastructure, Zweihander assumes the most open case (a public repo, a served folder, no cloud firewall), writes that Assumption next to the Finding, and lowers its confidence. `zwei.toml` `[context]` tells it what is actually true.
- **Only what is on disk.** Settings that live only in a dashboard (Supabase, Firebase) are out of sight, and Coding Agent settings kept in SQLite are reported as skipped, not guessed.
- **A clean report is not a security audit.** It means none of these Rules matched.

## Host

The Host Scanner, `zwei-host`, is a static, read-only binary that audits a Linux server from the inside: accounts, SSH, filesystem, network, kernel, firewall (including Docker ports published past UFW) and deployed apps. It opens no port, uses no network and never changes what it audits. It ships next to `zwei` in each release archive.

Install it owned by root, in a folder only root can write, with the install script's `--host` option:

```sh
curl -fsSL https://github.com/aangwijaya/zweihander/releases/latest/download/install.sh | sh -s -- --host
```

Or install it by hand from a release archive:

```sh
sudo install -o root -g root -m 0755 zwei-host /usr/local/bin/
```

To uninstall the Host Scanner, run `sudo rm /usr/local/bin/zwei-host`.

Then `zwei` includes the host, on Linux but not on WSL. It never calls `sudo` by itself, so Rules that need root are `skipped`; in the TUI, `R` asks for your sudo password and rescans with root. `zwei --fail-on` counts Host Findings too, so in CI use `zwei code` or `--no-host` to leave the host out. When the Host Scanner is refused or fails, the rest is still reported, with the reason and exit 3.

To scan only the host, run `zwei host` as your normal user. `zwei` looks for the Host Scanner only at `/usr/local/bin/zwei-host` and `/usr/bin/zwei-host`, never through `$PATH`, and refuses to run it (exit 3) when the file or any folder above it is not owned by root or is writable by group or other. `zwei host` asks for your sudo password before the TUI opens; `--no-sudo` scans without root, and in the TUI `R` rescans with sudo. Without a terminal, `zwei host --format json` prints the Report, and `--only ssh,firewall` limits the groups. The Host Scanner also runs on its own: `sudo zwei-host scan --format json > r.json`, then `zwei --report r.json`.

Limits:

- **Without root,** Rules that read root-only files are `skipped` with "needs root", never guessed.
- **Linux only.** It reads `/proc`, `/etc`, nftables and iptables.
- **WSL is not a server.** It runs under WSL2, but SSH, firewall and sysctl there say nothing about a real server; test on a Linux VM or VPS.
- **Inside the host only.** A cloud firewall or security group in front of the server is out of sight, so Exposure assumes there is none and says so.
- **Bounded walks.** Large filesystem walks stop at an entry and depth cap and report the Rule as `skipped`, not `pass`.

## Next

- **Next, web apps:** headers, TLS, exposed files and BaaS settings of apps you have verified you own.
- **After that, traces of a break-in:** hints on a Linux server that someone was there before, such as odd startup jobs and unknown SSH keys.
- **Later:** cost guardrails, known vulnerabilities in dependencies, and code rules that need a real parser.

The full design is in [`docs/SPEC.md`](docs/SPEC.md), the terms in [`GLOSSARY.md`](GLOSSARY.md), and the decisions in [`docs/adr/`](docs/adr/). Changes per release are in [`CHANGELOG.md`](CHANGELOG.md).

## Bahasa Indonesia

Zweihander adalah auditor keamanan untuk developer yang berjalan sepenuhnya di mesin Anda. Ia memindai repo, mesin developer, dan server Linux untuk secret yang bocor, key yang terekspos, dan konfigurasi berisiko; mencari kode yang tidak aman dan risiko supply chain; memeriksa bagian AI (LLM App, Agentic App, dan Coding Agent yang Anda jalankan); serta menandai key exchange TLS dan SSH yang belum siap post-quantum. Setiap Finding diurutkan berdasarkan Exposure, jadi yang bisa dijangkau dari internet muncul lebih dulu. Finding yang saling menyambung dirangkai menjadi Attack Path beserta langkah termurah untuk memutusnya, dan `zwei diff` menunjukkan apa yang tertutup setelah perbaikan. Tidak ada yang keluar dari mesin Anda: tanpa upload, tanpa akun, tanpa telemetri, tanpa server pihak ketiga. Jaringan hanya dipakai kalau Anda memintanya lewat flag eksplisit. Di server Linux dengan Host Scanner terpasang, `zwei` ikut memeriksa host-nya; `zwei host` memeriksa host saja. Di Windows, `zwei.exe` memindai kode (`zwei code <path>`) dengan hasil yang sama seperti di Linux; Coding Agent dan server diperiksa lewat WSL. Audit aplikasi web milik sendiri menyusul. Batasannya: Zweihander hanya membaca file, tidak menjalankan kode atau menghubungi layanan Anda, jadi setiap Finding adalah petunjuk, bukan bukti, dan Exposure yang tidak pasti ditulis sebagai Assumption. Proyek ini masih dalam tahap awal pengembangan. Spesifikasinya ada di [`docs/SPEC.md`](docs/SPEC.md).

## License

Copyright (c) 2026 Aang Wijaya Sakti. All rights reserved: the source is public to read, but no license to use, copy, modify, or distribute it is granted yet. See [`LICENSE`](LICENSE) and, for third-party credits, [`NOTICE`](NOTICE).
