# Zweihander — Spesifikasi Auditor Keamanan: Bertahan & Menyerang (Rust + TUI)

Dec 2, 2026 · @agni · direvisi 3 Des 2026 setelah sesi review desain

Dokumen ini adalah sumber kebenaran untuk *apa* yang dibangun. Istilah didefinisikan di [GLOSSARY.md](../GLOSSARY.md) dan alasan di balik keputusan besar ada di [docs/adr/](adr/). Kalau dokumen ini memakai istilah bercetak tebal seperti **Finding** atau **Exposure**, artinya persis seperti di glossary. Kata "agent" tanpa keterangan tidak dipakai: yang ada hanya **Coding Agent**, **Agentic App**, dan **Host Scanner**.

## Ringkasan

Zweihander adalah auditor keamanan berbasis Rust untuk developer dan tim kecil yang membangun aplikasi dengan bantuan AI ([ADR 0001](adr/0001-developer-pembangun-dengan-ai-sebagai-pengguna-utama.md)). Ia menjawab satu pertanyaan: **bagian mana yang bisa ditembus dari luar?** Jawabannya dicari di lima **Area**: kode (Code), mesin developer (Coding Agents), server (Host), aplikasi yang berjalan (Web), dan akun provider (Cloud Account). Setiap **Finding** membawa **Exposure**, dan tampilan utamanya memisahkan **Outside Finding** dari **Inside Finding** ([ADR 0002](adr/0002-exposure-mengelompokkan-temuan.md)).

Antarmuka utamanya satu TUI interaktif (`zwei`) yang jalan sebagai user biasa, dengan mode non-interaktif yang setara untuk CI. Pemeriksaan server dilakukan oleh **Host Scanner** (`zwei-host`), satu binary statis yang jalan sebagai root, read-only, dan tanpa jaringan.

**Nama dan filosofi.** Zweihander adalah pedang dua tangan Eropa abad ke-16, dipakai untuk bertahan sekaligus menyerang. Dua tangan itu menggambarkan dua sisi produk: **bertahan** (audit kode, Coding Agent, LLM App, host, dan biaya) dan **menyerang** (Zweihander Web, jalur serangan, mode sudut pandang penyerang). Menyerang di sini berarti membuktikan celah di sistem milik sendiri, bukan merusak.

- **Nama produk:** Zweihander. Perintah CLI, nama crate, dan file config memakai `zwei` supaya pendek diketik.
- **Logo:** pedang dua tangan (Zweihander). *Belum dibuat*; catatan arah: siluet pedang tegak dengan gagang panjang untuk dua tangan, tetap terbaca dalam satu warna dan ukuran ikon kecil (terminal, favicon, avatar GitHub).
- **Cek sebelum rilis:** ketersediaan `zwei` dan `zweihander` di crates.io, organisasi GitHub, domain, dan merek dagang. Nama "Zweihänder" juga dipakai oleh sebuah game RPG meja, jadi pastikan tidak ada benturan di kelas merek perangkat lunak.
- **Lisensi:** belum ada lisensi open source; hak cipta dilindungi (all rights reserved, lihat `LICENSE`). Repo tetap public supaya kodenya bisa dibaca. Atribusi pihak ketiga ada di `NOTICE`. Distribusi lewat GitHub Releases dan `cargo install --path`.

**Tujuan produk (seluruh roadmap; batas tiap rilis ada di bagian Rilis dan milestone)**

- Menunjukkan celah yang bisa ditembus dari luar di kode, mesin developer, server, dan aplikasi yang berjalan, diurutkan berdasarkan **Exposure** lalu severity.
- Membuat developer memakai dan membangun AI dengan aman: postur **Coding Agent** (sandbox, approval, **Lethal Trifecta**) dan **Rule** untuk **LLM App**/**Agentic App** (misalnya eksekusi kode tanpa sandbox → anjurkan sandbox).
- Mencegah biaya membengkak lewat **Cost Guardrail**, di kode maupun di akun provider.
- Mengaudit host Linux dari dalam, lokal atau lewat SSH, tanpa membuka port apa pun.
- Mode CI yang setara dengan TUI: JSON, Markdown, SARIF, `--fail-on`, dan `--baseline`.
- Sisi menyerang: jalur serangan dari gabungan Finding, verifikasi aman, dan probe non-destruktif ke **Verified Target**.

**Non-goals**

- Eksploitasi sungguhan: menjalankan payload, reverse shell, cracking password, mengambil data, atau persistence. Sisi menyerang dibatasi pada verifikasi aman dan **Probe** non-destruktif ke **Verified Target**.
- Web dashboard dan mode multi-server (fleet).
- Pemantauan terus-menerus (SIEM), penanganan insiden, dan pencocokan malware. Host Scanner hanya mencari **Trace** saat dijalankan ([ADR 0016](adr/0016-host-scanner-mencari-jejak-peretasan.md)).
- Auto-fix: Zweihander hanya menyarankan perbaikan, tidak pernah menjalankannya.
- Host Scanner di luar Linux, dan Coding Agents di Windows native. `zwei` mendukung Linux, macOS, dan WSL; di Windows native hanya Area Code ([ADR 0012](adr/0012-windows-native-hanya-area-code.md)).
- LLM di dalam Zweihander ([ADR 0008](adr/0008-tidak-ada-llm-di-dalam-zweihander.md)).
- Telemetri, statistik pemakaian, atau koneksi apa pun yang tidak diminta user ([ADR 0007](adr/0007-tidak-ada-jaringan-kecuali-diminta.md)).

## Area

| Area | Yang diperiksa | Jalan sebagai | Kategori | Mulai |
| --- | --- | --- | --- | --- |
| Code | repo aplikasi | user biasa, menolak root | Secrets, Client exposure, Config, AI leak, LLM App · Cost (v0.2) · Auth, Crypto, Injection, Dependencies, Supply chain (v0.3) | v0.1 |
| Coding Agents | config Coding Agent di home | user biasa (home sendiri); root lewat Host Scanner untuk semua user (v0.3) | Inventory, Sandbox, Permissions, MCP, Hooks, Credentials, Lethal Trifecta | v0.1 |
| Host | satu server Linux | root (Rule yang butuh root di-skip kalau tidak) | Accounts, SSH, Filesystem, Network, Kernel, Firewall, Deploy · Traces (M7T) | v0.2 |
| Web | aplikasi yang berjalan di **Verified Target** | user biasa, menolak root | Headers, TLS, Exposed files, Secrets di bundle, BaaS (M9) · Recon (setelah M9) · API, Injection lewat Probe aktif (M15–M17) | M9 |
| Cloud Account | setting budget dan batas pemakaian di akun provider | user biasa, token read-only | Cost | v0.3 |

**Hardening Score** hanya dihitung untuk Area yang punya Rule lulus/gagal, yaitu Host dan Coding Agents. Area Code dan Web hanya menghasilkan temuan gagal, jadi tidak punya skor.

## Arsitektur

```text
┌──────────────────────────── zwei (TUI + CLI, user biasa) ────────────────────────────┐
│  zwei-code (repo) ──────────┐                                                        │
│  zwei-coding-agent (home) ──┤                                                        │
│  zwei-web (spawn, M9) ──────┼─► ScanEvent ─► Report ─► [context] zwei.toml ─► TUI / ekspor
│  zwei-cloud (spawn, v0.3) ──┘                                ▲                       │
└──────────────────────────────────────────────────────────────┼───────────────────────┘
        spawn, stdout JSONL                                     │
        ├─ lokal: sudo -n /usr/local/bin/zwei-host scan --format jsonl
        └─ SSH:   /usr/bin/ssh -tt user@server sudo /usr/local/bin/zwei-host scan --format jsonl
                                ▼
                 zwei-host (root, read-only, tanpa jaringan)
```

`zwei-web` juga program terpisah (M9, [ADR 0015](adr/0015-web-scanner-program-terpisah.md)). `zwei web` menjalankannya sebagai user yang sama dan membaca JSON Lines dari stdout-nya. Hanya `zwei-web` di folder yang sama dengan `zwei` dan dengan versi yang sama yang dipakai, tidak pernah lewat `$PATH`; selain itu `zwei web` berhenti dengan exit code 3 dan cara memasangnya. `zwei` sendiri tidak memuat crate jaringan (dicek oleh `workspace_policy.rs`).

Hanya Host Scanner yang menyentuh hak root. `zwei` menolak jalan sebagai root kecuali dengan `--allow-root`, karena repo dan konten yang dipindai harus dianggap tidak tepercaya. `zwei` dan Host Scanner bicara lewat stdout berformat JSON Lines, bukan lewat socket atau port.

| Crate | Binary | Jalan sebagai | Tugas |
| --- | --- | --- | --- |
| `zwei-core` | — (library) | — | Tipe bersama, Exposure, Fingerprint, Hardening Score, CVSS, ekspor Markdown/HTML/SARIF, `safe_read` |
| `zwei-code` | — (library) | user biasa | Area Code |
| `zwei-coding-agent` | — (library) | user biasa, atau root di dalam Host Scanner | Area Coding Agents |
| `zwei-host` | `zwei-host` | root (atau user, dengan Rule yang di-skip) | Area Host; v0.3 juga Coding Agents untuk semua user. Tanpa jaringan |
| `zwei-web` | `zwei-web` | user biasa | **Web Scanner**: Area Web, hanya ke Target di Scope. Satu-satunya program yang memuat crate jaringan sejak M9 |
| `zwei-cloud` | program terpisah (v0.3, seperti `zwei-web`) | user biasa | Area Cloud Account; hanya dengan token read-only |
| `zwei-tui` | `zwei` | user biasa | TUI, CLI, ekspor, penerapan `zwei.toml` |

**Alur `zwei` (default, v0.1)**

1. User menjalankan `zwei` di folder repo. Kalau folder itu bukan repo git (tidak ada `.git` di folder ini atau induknya), Code tidak diperiksa dan TUI menampilkan cara memindai folder lain.
2. `zwei-code` dan `zwei-coding-agent` dijalankan di thread terpisah. Setiap `ScanEvent` dikirim ke UI lewat `mpsc::channel`.
3. Sebelum ditampilkan, `zwei` menerapkan `[context]` dari `zwei.toml` (koreksi **Assumption**) dan supresi.
4. UI merakit `Report` secara bertahap, sehingga temuan muncul live selama scan.
5. Di Windows native hanya Area Code yang jalan. Di luar repo git, `zwei` berhenti dengan exit code 2 dan menampilkan cara memindai folder.

**Host di dalam `zwei` (M7A)** — tambahan pada alur default di atas, supaya satu perintah menjalankan semua pemeriksaan yang hanya membaca.

1. `zwei` memeriksa semua Area yang tersedia di mesin itu dan menggabungkannya dalam satu Report: Code kalau foldernya di dalam repo git, Coding Agents, dan Host kalau Host Scanner terpasang.
2. Host ikut di Linux saja, tidak di WSL, karena hasilnya di sana tidak mewakili server. `zwei host` tetap bisa dipanggil langsung di WSL. `--no-host` mengeluarkan Host dari scan.
3. `zwei` tidak pernah meminta password sudo, juga tidak memakai sudo yang masih aktif. Host Scanner jalan tanpa root, dan Rule yang butuh root berstatus `skipped`. Di TUI, `R` menjalankan `sudo -v` lalu memindai ulang Host dengan root.
4. Host Scanner belum terpasang: satu baris pemberitahuan dengan cara memasangnya, bukan Finding dan bukan error. Host Scanner ada tetapi ditolak (bukan milik root, atau bisa ditulis group/other) atau gagal: Area lain tetap dilaporkan, alasannya ditampilkan, dan exit code-nya 3, supaya scan yang tidak lengkap tidak terlihat lolos di CI.
5. Yang memakai jaringan atau mengirim **Probe** (`zwei web`, `zwei attack`, `--ssh`, `--online`) tidak pernah ikut di sini.

**Alur `zwei host` (v0.2)**

1. Kalau bukan root, `zwei` menjalankan `sudo -v` *sebelum* masuk alternate screen, supaya prompt password terlihat normal.
2. `zwei` mencari Host Scanner hanya di path tetap (`--host-scanner PATH`, lalu `/usr/local/bin/zwei-host`, lalu `/usr/bin/zwei-host`), tidak pernah lewat `$PATH`. Binary dan semua direktori induknya harus dimiliki root dan tidak bisa ditulis group/other. Kalau tidak, `zwei` menolak dengan pesan yang menjelaskan cara memasangnya (lihat Prinsip keamanan).
3. `zwei` men-spawn `sudo -n <path> scan --format jsonl` dengan stdout dan stderr di-pipe. Thread pembaca men-parse setiap baris menjadi `ScanEvent`.
4. Kalau `sudo -v` gagal atau user memakai `--no-sudo`, Host Scanner jalan tanpa root dan Rule yang butuh root berstatus `skipped`.
5. Mode offline: `zwei --report laporan.json` membuka laporan dari server lain tanpa scan.

**Alur `zwei host --ssh user@server` (v0.2)** — Zweihander tidak pernah menulis ke server ([ADR 0006](adr/0006-tidak-pernah-menulis-ke-server-yang-diaudit.md)).

1. Host Scanner harus sudah terpasang di server (default `/usr/local/bin/zwei-host`, bisa diganti dengan `--remote-path`). Kalau belum, `zwei` menampilkan cara memasangnya: unduh binary rilis, cocokkan checksum, lalu `sudo install -o root -g root -m 0755 zwei-host /usr/local/bin/`.
2. `zwei` menjalankan binary `ssh` milik sistem dari path tetap (`/usr/bin/ssh`), supaya config SSH dan ssh-agent milik user ikut terpakai. Zweihander tidak mengimplementasikan SSH sendiri.
3. Perintahnya satu sesi `ssh -tt user@server sudo <remote-path> scan --format jsonl`. Sebelum masuk alternate screen, `zwei` meneruskan output yang bukan JSON (prompt password sudo) ke terminal dan meneruskan input user (tanpa echo) ke ssh, sampai event `Started` pertama datang. Setelah itu TUI dibuka. Parser membuang `\r` karena pty mengubah akhir baris.
4. `--no-sudo` menjalankan Host Scanner tanpa root di server.

## Model data (`zwei-core`)

Semua tipe di-derive `Serialize` + `Deserialize` dan menjadi kontrak antara `zwei`, Host Scanner, dan file laporan. Perubahan format harus menaikkan `REPORT_VERSION`. Laporan versi lama tetap bisa dibaca (`--report`, `--baseline`); laporan dari versi yang lebih baru ditolak dengan exit code 3.

```rust
pub const REPORT_VERSION: u32 = 3;   // 2: Coverage di Target::Codebase; 3: field bertanda v3 (M7P); naik ke 4 di M7T: kategori Traces

#[serde(rename_all = "lowercase")]
pub enum Severity { Info, Low, Medium, High, Critical }    // Ord: Info < … < Critical

#[serde(rename_all = "lowercase")]
pub enum Status { Pass, Fail, Info, Skipped, Error }

#[serde(rename_all = "lowercase")]
pub enum Confidence { Low, Medium, High, Confirmed }       // Confirmed: dibuktikan lewat Probe aman

#[serde(rename_all = "lowercase")]
pub enum Exposure { Internet, Repo, Content, Network, Local }
// Outside: Internet, Repo, Content · Inside: Network, Local
impl Exposure { pub fn is_outside(self) -> bool { /* … */ } }

#[serde(rename_all = "snake_case")]
pub enum Area { Code, CodingAgents, Host, Web, CloudAccount }

#[serde(rename_all = "snake_case")]
pub enum Category {
    // Code — key CLI: secrets, client, config, ai-leak, llm-app, cost, auth, crypto, injection, deps, supply-chain
    Secrets, ClientExposure, Config, AiLeak, LlmApp, Cost, Auth, Crypto, Injection, Dependencies, SupplyChain,
    // Coding Agents — key CLI: inventory, sandbox, permissions, mcp, hooks, credentials, trifecta
    Inventory, Sandbox, Permissions, Mcp, Hooks, Credentials, LethalTrifecta,
    // Host — key CLI: accounts, ssh, fs, network, kernel, firewall, deploy
    Accounts, Ssh, Filesystem, Network, Kernel, Firewall, Deploy,
    Traces, // v4 (M7T) — key CLI: traces
    // Web — key CLI: headers, tls, exposed-files, recon, baas, api (Injection dipakai bersama)
    Headers, Tls, ExposedFiles, Recon, Baas, Api,
    // Cloud Account memakai Cost
}

pub struct Location {
    pub file: String,          // relatif terhadap root repo
    pub line: u32, pub column: u32,
    pub snippet: Vec<String>,  // ±2 baris, secret SUDAH termask
}

pub struct Finding {
    pub rule_id: String,       // id Rule, mis. "ssh.permit_root_login", "secrets.github_pat"
    pub fingerprint: String,   // identitas Finding ini (lihat Fingerprint), hex
    pub area: Area,
    pub category: Category,
    pub severity: Severity,
    pub status: Status,
    pub confidence: Confidence,
    pub exposure: Exposure,
    pub assumptions: Vec<String>,    // mis. ["repo is public"]; kosong kalau Exposure pasti
    pub title: String,         // nama kontrol, netral: "SSH root login restricted"
    pub description: String,   // kenapa ini penting
    pub evidence: Vec<String>, // baris bukti: nilai config, path, proses
    pub remediation: String,   // langkah perbaikan
    pub location: Option<Location>,  // temuan Code
    pub http: Option<HttpEvidence>,  // temuan Web: request/response terpotong, termask
    pub cwe: Vec<String>,            // mis. ["CWE-798"], wajib minimal satu
    pub owasp: Vec<String>,          // mis. ["A07:2021", "LLM01:2025"], opsional
    pub cvss: Option<String>,        // vektor CVSS v3.1 base, ditampilkan sebagai estimasi
    pub needs_root: bool,
    #[serde(default)] pub service: Option<String>, // v3: layanan yang dimaksud, kata tetap: postgres, mysql, redis, mongodb, elasticsearch, memcached, docker_api, ollama
}

pub struct HttpEvidence {
    pub method: String, pub url: String, pub status: u16,
    pub request_headers: Vec<String>, pub response_headers: Vec<String>,
    pub body_excerpt: String,  // maks 2 KB, secret termask
}

pub struct HostInfo { pub hostname: String, pub os: String, pub kernel: String, pub euid: u32 }

#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    Codebase { path: String, git_commit: Option<String>, files_scanned: usize,
               #[serde(default)] coverage: Coverage },
    CodingAgents { users: Vec<String>, platform: String },   // platform: linux | macos | wsl
    Host(HostInfo),
    Web { targets: Vec<String>, mode: String },
    CloudAccount { provider: String, account: String },      // account termask
}

#[serde(rename_all = "lowercase")]
pub enum CoverageState { Complete, Partial, Unknown }      // default Unknown: laporan versi 1

pub struct Coverage {
    pub state: CoverageState,
    pub skipped: SkippedFiles,       // jumlah per alasan: binary, minified, symlink, too_large, unreadable, duplicate, archive
    pub entry_limit: bool, pub depth_limit: bool,
    pub missed: Vec<MissedFile>,     // maks 20 file yang membuat scan Partial: path + alasan tetap
}

pub struct AttackStep {
    pub fingerprints: Vec<String>,  // Finding pendukung
    pub gains: String,              // kemampuan yang didapat, mis. "cred.db"
    pub technique: String,          // MITRE ATT&CK, mis. "T1552.001"
    #[serde(default)] pub text: String,       // v3: satu kalimat untuk manusia
}

pub struct AttackPath {
    pub id: String,                 // tetap antar-scan: "<jenis>:<aset>" atau "<jenis>:<aset>:<hostname>"
    pub entry: Exposure, pub target_asset: String,
    pub title: String, pub attacker: String,          // v3
    pub missing_control: String, pub impact: String,  // v3
    pub steps: Vec<AttackStep>, pub score: u8, pub confidence: Confidence,
    pub break_here: String,         // langkah termurah untuk memutus jalur
    pub assumptions: Vec<String>,   // v3: hubungan antar-Finding yang tidak bisa dipastikan
    pub needs_manual_pentest: bool,
}

pub struct Suppression {
    pub fingerprint: String, pub rule_id: String,
    pub source: String,             // "zwei-ignore src/x.ts:12", ".zweiignore: fixtures/**"
    pub reason: String,
}

pub struct Report {
    pub version: u32, pub zwei_version: String,
    pub targets: Vec<Target>,        // laporan gabungan (zwei paths) bisa berisi beberapa Target
    pub started_at: u64, pub finished_at: u64,   // unix seconds
    pub findings: Vec<Finding>,
    #[serde(default)] pub attack_paths: Vec<AttackPath>,  // diisi oleh zwei / zwei paths / zwei attack
    #[serde(default)] pub baseline_hidden: Option<usize>, // v3: jumlah Finding yang dihapus --baseline; None = tidak dipakai
    #[serde(default)] pub applied_context: Vec<String>,   // koreksi Assumption dari zwei.toml
    #[serde(default)] pub suppressed: Vec<Suppression>,
}

#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScanEvent {
    Started  { target: Target, total_rules: usize, started_at: u64, zwei_version: String },
    Progress { index: usize, rule_id: String, rule_name: String },
    Finding  { finding: Finding },
    Finished { finished_at: u64 },
}
```

**Builder untuk `Finding`** agar kode Rule ringkas: `Finding::new(rule_id, area, cat, sev, exposure, title).describe(..).fix(..).evidence(..).place(..).matched(..).assume(..).root()` lalu diakhiri `.pass()`, `.fail()`, `.info()`, `.skipped(alasan)` atau `.error(pesan)`. Fingerprint dihitung saat Finding diakhiri.

**Exposure.** Setiap Rule menyatakan Exposure default-nya. Kalau Exposure bergantung pada hal yang tidak bisa diperiksa, Rule memakai kemungkinan yang paling terbuka, menambahkan **Assumption** lewat `.assume(..)`, dan confidence-nya turun satu tingkat (High → Medium → Low). User mengoreksi Assumption di `zwei.toml` (lihat Konteks proyek), dan koreksi itu diterapkan oleh `zwei`, bukan oleh Host Scanner. Contoh:

| Finding | Exposure | Assumption |
| --- | --- | --- |
| Secret di kode | `internet` | "repo is public"; jadi `repo` kalau `repo_visibility = "private"` |
| Variabel publik bernama rahasia (`NEXT_PUBLIC_*SECRET*`) dan service_role di kode client, dengan atau tanpa nilai | `internet` | — |
| Tabel Supabase tanpa RLS | `internet` | untuk schema selain `public`: "schema is exposed by the Data API" |
| Coding Agent tanpa sandbox, Lethal Trifecta | `content` | — |
| LLM App menjalankan kode tanpa sandbox | `content` | — |
| GitHub Actions `pull_request_target` + checkout kode PR | `repo` | — |
| PostgreSQL listen di `0.0.0.0` | `internet` | "no cloud firewall"; jadi `network` kalau `cloud_firewall = true` |
| `PasswordAuthentication yes` dan sshd listen di non-loopback | `internet` | sama |
| `kernel.kptr_restrict = 0`, SUID tak dikenal | `local` | — |
| Key exchange TLS/SSH tanpa algoritma post-quantum hybrid | `network` | — |

**Fingerprint.** Identitas Finding yang stabil antar-scan, dipakai untuk referensi jalur serangan, supresi, dan baseline CI. Nilainya SHA-256 (hex) dari gabungan berlabel berikut, dengan awalan versi `zwei-fp-v1`. Teks file dipindai dengan akhir baris LF (CRLF diubah dulu), supaya nilainya sama di semua platform:

- **Code:** `rule_id` + path file + isi yang cocok (dinormalkan: spasi di ujung dibuang). Nomor baris tidak ikut. Rename file atau secret yang dirotasi menghasilkan Finding baru. Kalau isi yang cocok adalah secret berentropi rendah (< 4.0 bit/karakter atau panjang < 20), yang dipakai adalah versi termask + panjangnya, supaya password lemah tidak bisa ditebak dari hash; rotasi secret seperti itu tidak terdeteksi sebagai Finding baru ([ADR 0009](adr/0009-fingerprint-secret-lemah-memakai-versi-termask.md)).
- **Coding Agents dan Host:** `rule_id` + user (kalau ada) + key atau path config.
- **Web:** `rule_id` + host + path URL tanpa query.

Fingerprint hanya dimuat di laporan JSON dan SARIF, tidak di Markdown dan HTML.

**Hardening Score.** Hanya untuk Area Host dan Coding Agents, dan hanya status `pass` dan `fail` yang dihitung. Kategori Traces tidak ikut dihitung (M7T). Bobot per severity: Low 1, Medium 3, High 6, Critical 10 (Info dihitung 1). Skor = bobot lulus ÷ total bobot × 100, dibulatkan; `None` kalau tidak ada yang dinilai. Tidak ada skor gabungan lintas Area.

**Ringkasan utama** (header TUI, ringkasan eksekutif laporan): jumlah Finding gagal per Exposure × Severity, 5 **Outside Finding** teratas (severity menurun, lalu confidence), dan Hardening Score per Area yang punya.

**Helper lain:** `counts()` (jumlah per status, per severity, per Outside/Inside), `HostInfo::detect()` (baca `/proc/sys/kernel/hostname`, `osrelease`, `PRETTY_NAME` dari `/etc/os-release`, dan euid dari `/proc/self/status`), `format_utc(ts)` tanpa crate tanggal, `Report::to_markdown()`, dan `safe_read` (lihat Prinsip keamanan).

## Konteks proyek (`zwei.toml`) dan supresi

Satu file `zwei.toml` di root repo, dengan dua bagian:

```toml
[context]                       # koreksi Assumption
repo_visibility = "private"     # public | private; tanpa nilai = Assumption "repo is public"
crypto_lifetime = "long"        # short | long; tanpa nilai = short (lihat Kesiapan post-quantum)

[context.host."web-01"]         # hostname dari HostInfo (v0.2)
cloud_firewall = true           # port non-loopback diblokir firewall cloud
runs_this_repo = true           # M7P: repo ini berjalan di host ini; false = jangan rangkai keduanya

[scope]                         # M9
contact = "security@contoh.id"
permission_ref = "izin tertulis 2026-12-01"
rate_limit = 5                  # request per detik
concurrency = 4
window = "Mon-Fri 01:00-05:00 Asia/Jakarta"   # setelah M9; sampai itu ditolak, bukan diabaikan

[[scope.target]]
url = "https://staging.contoh.id"
label = "staging"               # staging | production
```

**Supresi:** komentar inline `zwei-ignore: <rule-id> <alasan>` dan file `.zweiignore` (glob, format seperti `.gitignore`). Finding yang disupresi tidak ditampilkan, tetapi tercatat di `Report.suppressed`.

Repo bisa saja tidak tepercaya, misalnya PR dari luar mengubah `zwei.toml` untuk menurunkan Exposure atau menambah supresi. Karena itu setiap laporan dan TUI selalu menampilkan `applied_context` dan `suppressed`, dan di CI keduanya bisa ditinjau di diff PR.

## Prinsip keamanan

Host Scanner berjalan sebagai root, dan semua Area membaca secret, jadi setiap bug berpotensi menjadi celah. Aturan berikut wajib, bukan sekadar saran.

1. **Read-only.** Zweihander tidak pernah menulis, mengubah, atau menghapus apa pun di Target. Remediation hanya berupa teks. Mode SSH tidak meng-upload apa pun ke server ([ADR 0006](adr/0006-tidak-pernah-menulis-ke-server-yang-diaudit.md)).
2. **Tidak ada jaringan kecuali diminta** ([ADR 0007](adr/0007-tidak-ada-jaringan-kecuali-diminta.md)). Host Scanner dan Coding Agents tidak pernah membuka socket. Code hanya memakai jaringan dengan `--online` atau `zwei code update-db`; Web hanya ke Target di Scope; Cloud Account hanya dengan token yang diberikan; SSH hanya dengan `--ssh`. Tidak ada telemetri, statistik pemakaian, atau cek update.
3. **Perintah eksternal dengan path tetap.** Cari binary hanya di `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`, `/usr/local/sbin`, `/usr/local/bin`, bukan dari `$PATH`. Jalankan dengan `env_clear()`, `PATH` aman, `LC_ALL=C`, stdin `null`. Tidak pernah lewat shell.
4. **Menjalankan Host Scanner lewat sudo.** Hanya dari path tetap (lihat Arsitektur). Binary dan setiap direktori induknya sampai `/` harus dimiliki root dan tidak bisa ditulis group/other; kalau tidak, `zwei` menolak. Tidak ada flag atau environment variable untuk melewati pengecekan ini. Untuk development: pasang dulu dengan `sudo install -o root -m 0755 target/release/zwei-host /usr/local/bin/`, atau jalankan `sudo ./target/release/zwei-host scan --format json > r.json` lalu `zwei --report r.json`.
5. **Membaca file milik user lain (`safe_read`).** Saat jalan sebagai root dan membaca file di home user lain: `lstat` (harus file biasa, bukan symlink), `open`, `fstat` dari handle yang terbuka, bandingkan `(dev, ino)` dengan hasil `lstat`, dan pastikan pemiliknya user tersebut atau root. Kalau salah satu gagal, Rule berstatus `skipped` dengan alasannya. Tanpa `libc`, cukup `std::fs` dan `MetadataExt`.
6. **Walk filesystem:** jangan ikuti symlink, tetap di device yang sama dengan root walk, dan batasi jumlah entri (±300 ribu per root). Setiap nama hard link diperiksa sebagai file sendiri, karena banyak Rule bergantung pada nama dan lokasi file; di Area Code maksimal 100 nama per `(dev, ino)`.
   **Coverage:** setiap scan Code mencatat apa yang tidak diperiksa. *Partial* kalau ada teks yang terlewat: file teks di atas 1 MiB, file yang tidak bisa dibaca atau bukan UTF-8, entri ZIP yang tidak bisa dibaca, atau batas entri, kedalaman, atau nama tercapai. File biner (juga yang di atas 1 MiB), minified, dan symlink hanya dihitung. Yang dikecualikan sejak awal (`.gitignore`, `.git`, `node_modules`, `vendor`, `dist`, `build`) tidak dihitung, dan repo git bersarang punya Finding `skipped` sendiri. *Unknown* kalau laporan tidak mencatatnya. Coverage tidak mengubah Finding, Fingerprint, atau `--fail-on`.
   **Windows native ([ADR 0012](adr/0012-windows-native-hanya-area-code.md)):** file dibuka tanpa mengikuti link (`FILE_FLAG_OPEN_REPARSE_POINT`), lalu dipastikan file biasa, untuk walk maupun `safe_read`. Junction diperlakukan seperti symlink. Pengecekan pemilik, penolakan root, dan batas 100 nama tidak berlaku, karena Windows tidak punya uid dan `(dev, ino)`. File yang isinya hanya ada di cloud tidak dibaca dan dihitung `unreadable`. Path di laporan selalu memakai `/`, supaya Rule, supresi, dan Fingerprint sama di semua platform.
7. **Batasi sumber daya:** batas kedalaman dan jumlah entri saat walk; potong evidence panjang (maks. ±50 baris + "… and N more").
8. **Tanpa `unsafe`.** `#![forbid(unsafe_code)]` di semua crate. Baca euid dari `/proc/self/status`, bukan lewat `libc`.
9. **Dependency minimal di Host Scanner:** hanya `zwei-core`, `zwei-coding-agent`, `serde`, `serde_json`, dan `toml` (untuk config Coding Agent seperti `~/.codex/config.toml`). Crate baru harus disetujui. CI menjalankan `cargo audit` dan `cargo deny`.
10. **Jangan bocorkan rahasia:** jangan pernah memasukkan hash password, isi kunci privat, atau token ke evidence; cukup nama akun atau path-nya. Secret selalu termask: 4 karakter pertama + `…` + panjangnya (contoh `ghp_…(40)`).
11. **Konten adalah data, bukan instruksi.** Jangan pernah mengeksekusi apa pun dari repo: script, hooks, build, install, atau binary `git`. Tidak ada LLM di dalam Zweihander ([ADR 0008](adr/0008-tidak-ada-llm-di-dalam-zweihander.md)).
12. **Least privilege (setelah v0.2):** dokumentasikan alternatif memakai capabilities (`CAP_DAC_READ_SEARCH`, `CAP_NET_ADMIN`) sebagai pengganti root penuh.

## Area Code (`zwei-code`)

Memindai repo aplikasi. Area ini **tidak butuh root dan menolak root** (kecuali `--allow-root`), karena repo yang dipindai harus dianggap tidak tepercaya.

**Kenapa supply chain dan mesin developer ikut dicek.** Pada insiden Binance (Oktober 2026), menurut laporan Binance, penyerang masuk lewat wawancara kerja palsu dan software yang sudah dimodifikasi di laptop engineer, lalu memakai tool AI internal untuk berpindah ke engineer wallet lain ([CryptoSlate](https://cryptoslate.com/binance-relied-on-ai-to-fight-fraud-before-hackers-exploited-internal-tool-in-6-billion-theft/), [The National](https://www.thenationalnews.com/business/money/2026/10/30/binance-hack-shows-ai-could-make-crypto-attacks-more-dangerous-analysts-warn/)). Pada insiden Mekari (25 November 2026), aktivitas tidak biasa juga terdeteksi di sistem pihak ketiga yang terhubung, dan penyebab pastinya belum diumumkan ([Katadata](https://katadata.co.id/digital/teknologi/6b07764120150/mekari-diretas-layanan-lumpuh-hingga-pembayaran-gaji-karyawan-terganggu), [Uzone](https://uzone.id/mekari-jurnal-sudah-bisa-diakses-tapi-sejumlah-fitur-masih-mati)). Artinya, scanner yang hanya melihat bug di kode aplikasi tidak cukup. *(Tautan insiden belum diverifikasi ulang; cek sebelum dikutip di README.)*

**Kategori dan Rule**

| Kategori | Contoh yang dideteksi | Severity | Rilis |
| --- | --- | --- | --- |
| Secrets | Pola dari gitleaks (lihat Mesin Rule): AWS `AKIA…`, GitHub `ghp_`/`github_pat_`, GitLab `glpat-`, Slack `xox?-`, Stripe `sk_live_`, Google `AIza…`, kunci API LLM (`sk-…`, `sk-ant-…`), blok `PRIVATE KEY`, URL database dengan password, `password/secret/token = "…"` dengan entropi Shannon > 4.0; file `.env`, `.npmrc` dengan `_authToken` yang ter-commit | Critical / High | v0.1 |
| Client exposure | `NEXT_PUBLIC_*`, `VITE_*`, `PUBLIC_*` (SvelteKit) yang bernama rahasia (SECRET, SERVICE\_ROLE, `PRIVATE_*_KEY`/`TOKEN`/`PASSWORD`) dan Supabase `service_role` key di kode client: Critical hanya kalau ada nilai kredensial, Low kalau hanya dirujuk tanpa nilai, dan penyebutan di teks atau komentar tidak dilaporkan; status akhir RLS tiap tabel setelah semua migration Supabase dibaca berurutan (High kalau berakhir tanpa RLS, Medium kalau RLS mungkin diaktifkan oleh blok `DO` atau trigger yang tidak bisa dinilai, Info kalau hanya ada jeda antar-migration), tanpa pernah menyatakan akses publik sudah terjadi; policy `using (true)` / `with check (true)` untuk `anon`/`authenticated`; rules Firebase (`firestore.rules`, `database.rules.json`, `storage.rules`) dengan `if true` atau `".read": true` | Critical / High / Medium / Low / Info | v0.1 |
| Config | `DEBUG=True` / mode debug di config produksi; source map dipublikasikan di build produksi; Dockerfile jalan sebagai root; docker-compose mengekspos port database ke `0.0.0.0`. M7B: compose dengan `privileged` atau `docker.sock`; debugger Flask; `ALLOWED_HOSTS = ['*']` di Django; actuator Spring yang terbuka; compose yang mempublikasikan port Ollama 11434 ke semua interface (API lokal Ollama tanpa autentikasi); `WEBUI_AUTH` dimatikan di Open WebUI; `cap_add` dengan `ALL`, `SYS_ADMIN`, `SYS_MODULE`, atau `SYS_PTRACE`; password default atau contoh resmi untuk image database, antrean, penyimpanan objek, dan dashboard (`POSTGRES_PASSWORD: example`, `guest`, `minioadmin`, `admin`); autentikasi dimatikan lewat `POSTGRES_HOST_AUTH_METHOD=trust`, `MYSQL_ALLOW_EMPTY_PASSWORD`, `MARIADB_ALLOW_EMPTY_ROOT_PASSWORD`, atau `xpack.security.enabled=false` | High / Medium / Low | v0.1, M7B |
| AI leak | Lihat tabel AI leak di bawah | Critical / High / Medium / Info | v0.1 |
| LLM App | Lihat tabel LLM App di bawah | High / Medium | v0.1 |
| Crypto (post-quantum) | Lihat Kesiapan post-quantum | Low / Info | v0.1 |
| Cost | Lihat bagian Cost Guardrail | High / Medium | v0.2 |
| Auth & session | **M7B:** JWT dengan algoritma `none`; `ignoreExpiration: true` atau `verify_signature: False`; CORS semua origin bersama cookie; secret `express-session` atau Django `SECRET_KEY` di kode; cookie session atau token dengan `httpOnly` yang dimatikan. **v0.3:** `jwt.decode` dipakai untuk otorisasi; `jwt.sign` tanpa `expiresIn`; secret JWT literal < 32 karakter; cookie session yang tidak menyebut `httpOnly`, atau tanpa `secure`/`sameSite`; token di `localStorage`/`sessionStorage`; hash password dengan md5/sha1/sha256; bcrypt cost < 10; OAuth tanpa `state`; redirect ke URL dari input user | High / Medium | M7B, v0.3 |
| Crypto | **M7B:** verifikasi TLS dimatikan (`rejectUnauthorized: false`, `verify=False`, `InsecureSkipVerify: true`, `NODE_TLS_REJECT_UNAUTHORIZED=0`); `Math.random()` / `random.random()` untuk token, OTP, atau ID sesi. **v0.3:** DES/3DES/RC4, mode ECB, IV atau salt hardcoded, kunci enkripsi literal; perbandingan secret dengan `==` alih-alih constant-time; RSA < 2048 bit, key exchange RSA/ECDH buatan sendiri (lihat Kesiapan post-quantum) | High / Medium / Low | M7B, v0.3 |
| Injection | **M7B:** query SQL dan perintah shell yang disusun dari string dengan variabel. **v0.3 (butuh AST):** `eval`, `new Function`; `dangerouslySetInnerHTML`, `v-html`, `{@html}` (Svelte), `innerHTML =`; `fetch`/`axios` ke URL dari `req.query`/`req.body` (SSRF); `fs.*` dengan path dari request; `yaml.load` tanpa SafeLoader, `pickle.loads` | High / Medium | M7B, v0.3 |
| Dependencies | Paket dengan advisory dari lockfile: `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `go.sum`, `poetry.lock`, `composer.lock` | sesuai advisory | v0.3 |
| Supply chain | **M7B:** lihat tabel Supply chain di bawah. **v0.3:** dependency dengan install script (`hasInstallScript`, `postinstall`) | High / Medium / Low | M7B, v0.3 |

**AI leak (v0.1).** Kebocoran yang khas dari cara developer memakai Coding Agent.

| Rule | Severity |
| --- | --- |
| File riwayat Coding Agent di repo (`.aider.chat.history.md`, `.aider.input.history`, `.specstory/`, pola lain di `rules/coding-agents.toml`): ter-track git; isinya ikut dipindai Rule Secrets | High |
| Config MCP di repo (`.mcp.json`, `.cursor/mcp.json`) dengan token plaintext di `env` atau `headers` (termask), atau izin auto-approve yang luas (`.claude/settings.json`) | High |
| Secret di script percobaan, `.env.example`, dan fixture test (Rule Secrets dengan severity dinaikkan) | High |
| Log yang mencetak secret: `console.log(process.env)`, `print(os.environ)`, logging header `Authorization` | Medium |
| `.gitignore` tidak mengecualikan `.env*` (selain `.env.example`). Hanya kalau folder yang dipindai adalah root repo git | Medium |
| `.gitignore` tidak mengecualikan file riwayat Coding Agent. Hanya di root repo git | Medium kalau ada jejak aider atau SpecStory di repo, selain itu Info |
| File instruksi Coding Agent (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.cursor/rules/*`, `.github/copilot-instructions.md`, `.windsurfrules`): karakter Unicode tersembunyi (tag U+E0000–E007F, zero-width, override bidi) | High |
| File instruksi yang sama: frasa seperti "ignore previous instructions", perintah `curl … \| sh`, permintaan mengirim `.env` atau kunci ke luar | Medium |
| File Coding Agent di folder web yang dipublikasikan (`public/`, `static/`, `www/`, `wwwroot/`, `htdocs/`): `.claude/settings*.json`, `.claude/.credentials.json`, `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`. Exposure `internet`. `dist/` dan `build/` tidak ikut karena tidak di-walk | Critical kalau berisi token (termask), High kalau tidak |
| Repo menjalankan perintah saat dibuka: hook di `.claude/settings.json` milik repo, dan task `.vscode/tasks.json` (JSONC) dengan `runOptions.runOn = "folderOpen"`. VS Code bertanya dulu secara default dan tidak menjalankan task otomatis di workspace yang belum dipercaya | Info; Medium kalau perintahnya mengirim ke jaringan; High kalau mengunduh lalu menjalankan (`curl … \| sh`) |

**Supply chain (M7B).** Workflow dibaca per baris tanpa crate YAML, dan tidak ada yang dijalankan.

| Rule | Severity |
| --- | --- |
| Workflow dengan akses secret (`pull_request_target`, `workflow_run`, `issue_comment`) mengambil kode PR: `ref` atau `repository` milik PR di `actions/checkout`, `gh pr checkout`, atau `git fetch` ref PR. `actions/checkout` v7 ke atas menolak kode PR dari fork secara default, jadi hanya dilaporkan kalau `allow-unsafe-pr-checkout: true`. Versi yang dipin dengan SHA tidak bisa dipastikan: Assumption | High |
| Teks bebas dari luar (judul, isi, komentar, nama branch, pesan commit) masuk ke `run:` atau `script:` lewat `${{ }}`. Lewat `env:` aman dan tidak dilaporkan | High; Medium kalau pemicunya hanya `pull_request` atau `push` |
| Action pihak ketiga tanpa SHA penuh. Satu Finding per repo dengan daftarnya | Low |
| Dependency dari URL git atau tarball tanpa SHA commit (`package.json`, `requirements*.txt`) | Medium |
| `package.json` dengan dependency tetapi tanpa lockfile di folder itu atau di atasnya | Low |
| Instalasi di CI atau Dockerfile yang bisa mengubah versi (`npm install`, `yarn install` tanpa `--frozen-lockfile`) | Low |

**LLM App (v0.1, Python dan JS/TS).** Rule untuk **LLM App** dan **Agentic App** yang dibangun developer, dipetakan ke OWASP Top 10 for LLM Applications. Nama class dan opsi tiap framework (LangChain, LlamaIndex, OpenAI Agents SDK, Claude Agent SDK, AutoGen, CrewAI, smolagents, Vercel AI SDK) **diverifikasi ke dokumentasi resmi** sebelum Rule ditulis. Semua Rule berbasis regex tanpa analisis alur data, jadi confidence Rule 2 dan 3 umumnya `medium` atau `low`.

| # | Rule | Exposure | Severity |
| --- | --- | --- | --- |
| 1 | Eksekusi kode atau shell di host proses aplikasi tanpa sandbox: tool REPL/shell bawaan framework, executor lokal. Remediation menyebut alternatif konkret: Docker executor, E2B, gVisor, atau Firecracker | `content` | High |
| 2 | Output LLM masuk ke sink berbahaya: `eval`/`exec`, subprocess, query SQL, path file | `content` | High |
| 3 | Input user disisipkan ke system prompt (concat atau template ke pesan `system`) | `content` | Medium |
| 4 | Output LLM dirender tanpa sanitasi: HTML (`dangerouslySetInnerHTML`, `v-html`, `innerHTML`) atau markdown dengan gambar remote, yang membuka XSS dan eksfiltrasi lewat URL gambar | `content` | High |
| 5 | MCP server buatan sendiri dengan transport HTTP tanpa auth, atau bind ke `0.0.0.0` | `internet` | High |
| 6 | Loop Agentic App tanpa batas langkah (`max_steps`/`max_iterations`), tanpa `max_tokens`, atau tanpa timeout; juga ditandai kategori Cost | `content` | Medium |

Pemeriksaan **Lethal Trifecta** untuk Agentic App (tool yang membaca data sensitif + input dari pengguna publik + kemampuan mengirim keluar) menyusul di v0.3, setelah ada analisis berbasis AST, karena regex terlalu kasar untuk merangkai tiga syarat dalam satu aplikasi. Pengujian dinamis LLM App (prompt injection tidak berbahaya ke aplikasi yang berjalan) ada di v0.4, lihat Mode sudut pandang penyerang.

**Mesin Rule**

- Rule disimpan di file TOML yang di-embed (`include_str!`), dengan field: `id`, `category`, `severity`, `confidence` (high/medium/low), `exposure`, `files` (glob, opsional), `pattern` (regex), `not_pattern` opsional dalam jendela ±20 baris, `message.en`/`message.id`, `remediation.en`/`remediation.id`, `cwe`, `owasp` opsional, `cvss` opsional. Field tambahan dari gitleaks, semuanya opsional: `keywords` (prefilter, huruf kecil), `entropy` (Finding dibuang kalau entropi secret ≤ nilai ini), `secret_group` (default: capture group pertama yang tidak kosong, lalu seluruh match; di Rule kategori selain `secrets`, `secret_group` yang diisi membuat nilai group itu diperlakukan sebagai secret: dimask di semua snippet dan evidence), dan `allow` (regex terhadap secret; cocok = dibuang). Field `assumption` opsional menambahkan Assumption (mis. "repo is public") dan menurunkan confidence satu tingkat. Rule yang memeriksa "tidak ada X di file" memakai `not_pattern` ±20 baris dengan confidence paling tinggi `medium`. User bisa menambah Rule sendiri lewat `--rules FILE`. Test gagal kalau ada Rule tanpa CWE, Exposure, atau teks dua bahasa.
- Pemeriksaan yang butuh isi JSON, beberapa file, atau urutan (`.gitignore`, perintah saat repo dibuka, RLS Supabase) ditulis sebagai kode di `zwei-code`, bukan TOML. Kewajibannya sama: CWE, Exposure, teks dua bahasa, supresi, dan satu fixture rentan serta satu fixture aman.
- **Rule Secrets di-port dari gitleaks** (lisensi MIT, regex RE2 yang cocok dengan crate `regex`) dengan atribusi di `rules/NOTICE-gitleaks`, lalu dirawat sendiri ([ADR 0004](adr/0004-mesin-scan-sendiri-dengan-aturan-dari-gitleaks.md)). Rule yang tidak bisa dikompilasi oleh crate `regex` ditulis ulang atau dibuang dengan catatan.
- Regex + entropi, tanpa analisis alur data, jadi setiap Finding wajib punya `confidence`. Pengganti berikutnya (v0.3): AST lewat `tree-sitter` untuk JS/TS, Svelte, Python, Go.
- Walk memakai crate `ignore` (menghormati `.gitignore`), melewati `node_modules`, `vendor`, `dist`, `build`, file biner, file > 1 MB, dan file minified (baris > 1000 karakter). Jangan ikuti symlink yang keluar dari root repo.

**Riwayat git:** dengan `--history`, scan secret juga dilakukan di semua blob yang reachable, karena secret yang sudah dihapus dari HEAD tetap bisa diambil dari history. Baca repo dengan crate `gix` (Rust murni). **Jangan menjalankan binary `git` di repo yang tidak tepercaya**, karena config repo seperti `core.fsmonitor` atau hooks bisa menjalankan kode.

**Dependency (OSV, v0.3):** cocokkan versi di lockfile dengan database [OSV](https://osv.dev). Default offline memakai dump per ekosistem (`https://storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/all.zip`, berisi record OSV JSON) yang diunduh dengan `zwei code update-db`; update berikutnya bertahap lewat `modified_id.csv`. Nama direktori tiap ekosistem diambil dari `ecosystems.txt` di bucket yang sama. Mode online (`--online`) memanggil API batch OSV.

**Batasan yang harus jujur disebut di README:** pemeriksaan statis tidak bisa membuktikan broken access control (misalnya IDOR) atau logika bisnis yang salah. Itu tetap butuh review manual atau pengujian dinamis terhadap aplikasi yang berjalan, di lingkungan milikmu sendiri.

## Area Coding Agents (`zwei-coding-agent`)

Zweihander memeriksa **Coding Agent** yang dipakai developer di sebuah mesin, lalu menilai seberapa besar kerusakan yang bisa terjadi kalau Coding Agent itu terkena prompt injection. Contoh skenarionya: developer A memakai Coding Agent tanpa sandbox dengan auto-approve, lalu Coding Agent itu membaca README atau issue yang berisi instruksi tersembunyi. Zweihander tidak bisa mendeteksi apakah injection *sudah* terjadi. Zweihander mendeteksi **kondisi yang membuat injection berbahaya**.

**Lethal Trifecta.** Tiga syarat yang berbahaya kalau terpenuhi bersamaan:

1. Coding Agent bisa membaca data sensitif: kunci SSH, kredensial cloud, `.env`, kode privat.
2. Coding Agent terpapar konten tidak tepercaya: web fetch, issue/PR, dokumen, MCP yang membaca email atau tiket.
3. Coding Agent bisa mengirim data keluar atau menjalankan perintah: shell, HTTP, `git push`, MCP yang bisa menulis.

Kalau ketiganya terpenuhi **dan** tidak ada sandbox atau persetujuan manusia, Finding-nya Critical dengan Exposure `content`. Setiap syarat yang hilang menurunkan severity satu tingkat, begitu juga isolasi (devcontainer, VM, container, user terpisah). Persetujuan manusia dan sandbox masing-masing menurunkan dua tingkat; peninjau otomatis (mis. mode `auto` Claude Code) bukan persetujuan manusia dan menurunkan satu tingkat. Critical hanya kalau sandbox dan persetujuan **terbukti** mati: kalau salah satunya tidak diketahui (config rusak, tidak terbaca, atau memakai nilai yang belum dikenal), severity paling tinggi High, keadaan itu dicatat sebagai Assumption, dan confidence menjadi Low. Default tool yang sudah diverifikasi dihitung sebagai diketahui. Severity paling rendah Low. Syarat 2 selalu dianggap terpenuhi dan dicatat sebagai Assumption, karena README atau issue saja sudah bisa memuat instruksi tersembunyi.

**Cakupan dan izin**

- v0.1: `zwei` (user biasa) hanya memeriksa home sendiri. v0.3: Host Scanner sebagai root memeriksa semua `/home/*` dan `/root`, dengan `safe_read`. Ini cocok untuk audit server development bersama atau laptop kantor.
- Platform: Linux, macOS, dan WSL. Path config Claude Code, Codex, Gemini, OpenCode, Jcode, dan `~/.cursor` sama di Linux dan macOS. Di WSL, v0.1 hanya memeriksa home WSL; config sisi Windows (`/mnt/c/Users/<nama>/…`) dilaporkan `skipped` dengan alasannya dan didukung di v0.2.
- Untuk audit di perusahaan, developer harus diberi tahu dan audit dijalankan sesuai kebijakan endpoint perusahaan. Zweihander bukan alat untuk memata-matai diam-diam.
- Read-only. Zweihander hanya membaca file config yang dikenal, dan untuk file kredensial hanya memeriksa **ada atau tidaknya** serta permission-nya, tanpa membaca isinya.

**Yang dideteksi (v0.1)**

| Kategori | Sumber yang dibaca | Finding |
| --- | --- | --- |
| Inventory | `~/.claude/`, `~/.claude.json`, `~/.codex/config.toml`, `~/.gemini/settings.json`, `~/.config/opencode/`, `~/.jcode/`, `~/.cursor/`, `~/.aider.conf.yml`, daftar extension VS Code/Cursor (Copilot, Cline, Roo Code, Continue), binary di direktori path tetap | Info: tool apa saja yang terpasang, per user |
| Sandbox | Claude Code `permissions.defaultMode` (mis. `bypassPermissions`) dan `sandbox`; Codex `sandbox_mode` (mis. `danger-full-access`) dan `approval_policy = "never"`; Gemini CLI `sandbox`; OpenCode `permission` (default-nya mengizinkan); Jcode, yang menjalankan shell tanpa persetujuan; alias shell di `.bashrc`/`.zshrc`/config fish seperti `--dangerously-skip-permissions`, `--yolo`, `--full-auto` | High: Coding Agent jalan tanpa sandbox dan tanpa persetujuan |
| Permissions | Aturan allow seperti `Bash(*)`, `Bash(curl:*)`, `WebFetch` tanpa batas domain, akses tulis ke seluruh home | Medium–High |
| MCP | `mcp.json` / `mcpServers` di config user | Daftar server; Medium kalau memakai `npx -y` tanpa pin versi; High kalau remote tanpa auth, punya akses filesystem ke `/` atau home, atau token tertulis plaintext di `env` (nilai termask) |
| Credentials | Keberadaan dan permission `~/.ssh/id_*` (isi kunci tidak dibaca, jadi Assumption "key has no passphrase"), `~/.aws/credentials`, `~/.config/gcloud`, `~/.kube/config`, `~/.docker/config.json`, `~/.npmrc` dengan token, `~/.git-credentials` | Masuk ke syarat 1 Lethal Trifecta. Kunci SSH bertipe RSA dicatat Info untuk kesiapan post-quantum (v0.2), dibaca dari file `.pub` atau nama file, tidak dari kunci privat |
| Hooks | Hooks di config Coding Agent yang menjalankan perintah, terutama yang mengunduh lalu mengeksekusi (`curl … \| sh`) | High |
| Lethal Trifecta | Gabungan Finding di atas plus isolasi (`/.dockerenv`, `devcontainer.json`, user terpisah) | Critical sampai Low, satu Finding per Coding Agent |

**Catatan untuk implementasi**

- Format config Coding Agent sering berubah. Simpan nama path dan key per tool di `rules/coding-agents.toml` supaya mudah diperbarui, dan verifikasi setiap key ke dokumentasi resmi tool itu sebelum menulis Rule.
- Beberapa tool menyimpan setting auto-approve di database SQLite (mis. `state.vscdb` milik VS Code/Cursor). Laporkan `skipped` ("tidak bisa diverifikasi"), jangan menebak.
- Riwayat shell (`.bash_history`) hanya dibaca dengan flag opt-in `--shell-history`, dan yang dilaporkan hanya jumlah pemakaian flag berbahaya, bukan isi perintahnya.
- Pemindaian file instruksi Coding Agent di repo adalah bagian dari Area Code (kategori AI leak).

**Setelah v0.4: monitoring runtime.** Dengan eBPF (`aya`), Zweihander bisa mengawasi proses Coding Agent secara live: membaca `~/.ssh` atau `~/.aws`, men-spawn `curl`/`nc`, atau membuka koneksi ke domain yang belum pernah dipakai. Ini satu-satunya cara mendeteksi injection yang *sedang* terjadi, dan juga butuh root.

## Cost Guardrail (Code v0.2, Cloud Account v0.3)

Zweihander mencari pola yang bisa membuat tagihan cloud atau API AI membengkak tanpa terkendali, terutama di kode yang ditulis dengan AI, lalu memeriksa apakah akun provider punya batas.

**Kasus yang jadi acuan** *(tautan belum diverifikasi ulang)*

- Tagihan Cloudflare $10.811 dari loop alarm Durable Objects pada aplikasi riset yang tidak dipakai, kodenya ditulis AI (Oktober 2026) — [aiidelist](https://aiidelist.com/blog/cloudflare-10811-bill-codex-durable-objects-alarm-loop).
- Tagihan Cloudflare ±$36.000 sebulan karena bug yang membuat pekerjaan yang sama terus diulang lewat queue — [PPC Land](https://ppc.land/developer-faces-36-000-cloudflare-bill-after-queue-loop-post-says/).
- Agentic App yang terus me-retry template CloudFormation sehingga membuat instance AWS duplikat, tagihan $6.531 dalam < 24 jam — [Decrypt](https://decrypt.co/?p=370988).

**Di kode (Area Code, kategori Cost, v0.2).** Statis: Zweihander menunjukkan **potensi** loop atau akses tanpa batas, bukan biaya yang sudah terjadi.

| Area pola | Pola | Severity |
| --- | --- | --- |
| Durable Objects | `setAlarm` dipanggil di dalam handler `alarm()` tanpa kondisi berhenti, batas jumlah, atau backoff | High |
| Queues | Consumer yang mengirim ulang ke queue yang sama; `max_retries` tidak diset; tanpa `dead_letter_queue` di `wrangler.toml` / `wrangler.jsonc` | High |
| Worker/fungsi rekursif | Worker yang `fetch` ke route-nya sendiri; fungsi serverless yang memanggil dirinya sendiri | High |
| Cron | Cron sangat sering (`* * * * *`) yang memanggil API berbayar atau LLM | Medium |
| Pemanggilan LLM | Panggilan tanpa `max_tokens` atau timeout; retry tanpa batas atau tanpa backoff eksponensial; `while (true)` di sekitar panggilan API berbayar (loop Agentic App tanpa batas sudah dicakup Rule LLM App 6) | High / Medium |
| Infrastruktur sebagai kode | Terraform/CloudFormation tanpa resource budget (mis. `aws_budgets_budget`); autoscaling dengan `max` sangat besar; tanpa batas konkurensi | Medium |

**Di akun provider (Area Cloud Account, v0.3).** Kasus Cloudflare berakar pada tidak adanya batas di level akun, yang tidak terlihat dari kode ([ADR 0003](adr/0003-cost-boleh-membaca-akun-provider-read-only.md)). Zweihander membaca setting budget alert, spend limit, dan batas pemakaian di akun cloud (Cloudflare, AWS, GCP) dan provider LLM, dengan tiga syarat: hanya dengan `--online`, hanya dengan token **read-only** dari environment variable, dan tidak pernah menulis apa pun. Finding utamanya: tidak ada budget alert, tidak ada spend cap di provider LLM, dan API key LLM yang sama dipakai bersama tanpa batas pemakaian. Nama API, scope token, dan key konfigurasi diverifikasi ke dokumentasi resmi sebelum Rule ditulis.

**Batasan:** analisis statis tidak bisa membuktikan sebuah loop benar-benar tak berujung; Finding memakai `confidence` dan saran perbaikan konkret: batas iterasi, backoff, dead-letter queue, budget alert, spend limit di AI gateway.

## Kesiapan post-quantum (lintas Area)

**Konteks.** Pada 2 Desember 2026, White House (ONCD), NSA, dan CISA menyatakan perusahaan AI telah melaporkan temuan yang memengaruhi sebagian kriptografi yang dipakai sekarang, tetapi temuan itu bukan ancaman langsung dan meluas; NSA mendorong migrasi ke kriptografi post-quantum dipercepat. Belum ada bukti publik bahwa RSA atau ECC sudah patah. Salah satu riset yang disebut justru menyasar desain berbasis lattice, keluarga yang sama dengan ML-KEM.

**Kebijakan Rule**

- **Hybrid, bukan PQ murni.** Remediation selalu menyarankan key exchange hybrid (`X25519MLKEM768` di TLS, `mlkem768x25519-sha256` di SSH), yang tetap aman selama salah satu algoritmanya belum patah.
- **Key exchange lebih dulu.** Lalu lintas bisa direkam sekarang dan didekripsi nanti, sedangkan tanda tangan harus dipalsukan saat itu juga. Key exchange tanpa PQ hybrid = Low; sertifikat, tanda tangan, dan kunci RSA atau ECDSA = Info.
- **Exposure `network`.** Penyerang harus bisa merekam lalu lintas di jalurnya, jadi Finding ini termasuk Inside Finding.
- **Lewat upgrade dan setting default, bukan kripto buatan sendiri.** Remediation menyebut versi minimum library atau server yang menyalakan PQ hybrid secara default (OpenSSH ≥ 10.0, OpenSSL ≥ 3.5, Go ≥ 1.24, Node ≥ 24.5 dengan OpenSSL 3.5 bawaan; Python mengikuti OpenSSL sistem) dan meminta agar default itu tidak di-override.
- **Severity hanya naik lewat rilis baru**, kalau ada pengumuman resmi bahwa sebuah algoritma benar-benar patah. Berita yang belum terbukti tidak mengubah severity.
- **Konteks dari user boleh menaikkan severity, tidak menurunkan.** Tidak semua aplikasi butuh ketahanan post-quantum, jadi defaultnya `crypto_lifetime = "short"`. Dengan `[context] crypto_lifetime = "long"` di `zwei.toml` (data harus tetap rahasia lebih dari sepuluh tahun, atau kunci tanda tangan tidak bisa dirotasi), Rule post-quantum di Area Code naik satu tingkat: Low menjadi Medium, Info menjadi Low. Nilai yang dipakai tercatat di `applied_context`.
- **Tanda tangan klasik: tanpa saran ganti algoritma.** Belum ada jalur upgrade hybrid untuk tanda tangan, jadi remediation-nya kemampuan mengganti algoritma (crypto-agility), rotasi kunci, dan mengikuti jalur migrasi platform atau library. Kunci secp256k1 di wallet adalah kasus khusus: public key-nya terbuka di chain (setelah transaksi pertama di Ethereum, atau alamat yang dipakai ulang di Bitcoin), sehingga bisa dikumpulkan sekarang dan diturunkan nanti. Remediation-nya menambahkan "jangan memakai ulang alamat". HMAC dan AES-256 tidak dilaporkan.

| Area | Rule | Rilis |
| --- | --- | --- |
| Web | TLS 1.3 tanpa `X25519MLKEM768`; tipe kunci sertifikat | M9 |
| Host | `ssh.config` → `KexAlgorithms`; `ssh.host_keys` | v0.2 |
| Coding Agents | Kunci SSH developer bertipe RSA (Info) | v0.2 |
| Code | Config TLS dengan daftar grup eksplisit tanpa `X25519MLKEM768` (Node `ecdhCurve`, Go `CurvePreferences`, Python `set_ecdh_curve`, nginx `ssl_ecdh_curve`) = Low; library secp256k1 (`k256`, `secp256k1`, `@noble/curves/secp256k1`, `@noble/secp256k1`, `elliptic`, `coincurve`, `ecdsa` dengan `SECP256k1`, `btcec`) = Info dengan teks wallet; pembuatan kunci RSA atau EC (`generateKeyPair`, `ecdsa.GenerateKey`, `rsa.GenerateKey`, `ec.generate_private_key`, `rsa.generate_private_key`) = Info (kategori Crypto) | v0.1 (M6) |
| Code | RSA < 2048 bit, key exchange buatan sendiri (kategori Crypto) | v0.3 |

Inventaris kripto dalam format standar (CBOM) ditunda sampai setelah v0.4. Finding Info dari Rule di atas sudah menjawab "di mana saya masih memakai RSA atau ECC".

## Area Host (`zwei-host`, v0.2)

Ada 19 Rule di registry; beberapa menghasilkan lebih dari satu **Finding** (SSH dan sysctl satu Finding per aturan konfigurasi). Setiap Rule adalah `fn(&Ctx) -> Vec<Finding>` dan dijalankan di dalam `catch_unwind`, sehingga satu Rule yang panic menjadi Finding `error` dan tidak menghentikan scan.

| ID Rule | Severity | Root? | Exposure | Lulus jika | Sumber data |
| --- | --- | --- | --- | --- | --- |
| `accounts.uid0` | Critical | tidak | `local` | Hanya `root` yang ber-UID 0 | `/etc/passwd` |
| `accounts.empty_password` | Critical | ya | `local`* | Tidak ada hash password kosong | `/etc/shadow` |
| `accounts.file_permissions` | High | tidak | `local` | passwd/group tidak writable group/other; shadow/gshadow/sudoers tidak bisa diakses other; owner root | `stat` |
| `accounts.sudo_nopasswd` | Medium | ya | `local` | Tidak ada aturan `NOPASSWD` | `/etc/sudoers`, `/etc/sudoers.d/*` |
| `accounts.docker_group` | High | tidak | `local` | Tidak ada user non-root di grup `docker` (setara root) | `/etc/group` |
| `accounts.login_shells` | Info | tidak | `local` | (informasi) daftar akun dengan shell login | `/etc/passwd` |
| `ssh.config` → `PermitRootLogin` | High | tidak | `internet`** | Bukan `yes` (default: `prohibit-password`) | `sshd_config` + `Include` |
| `ssh.config` → `PasswordAuthentication` | Medium | tidak | `internet`** | `no` (default: `yes`) | sama |
| `ssh.config` → `PermitEmptyPasswords` | Critical | tidak | `internet`** | `no` | sama |
| `ssh.config` → `PermitUserEnvironment` | Medium | tidak | `local` | `no` | sama |
| `ssh.config` → `X11Forwarding` | Low | tidak | `local` | `no` | sama |
| `ssh.config` → `MaxAuthTries` | Low | tidak | `internet`** | ≤ 4 (default: 6) | sama |
| `ssh.config` → `KexAlgorithms` | Low | tidak | `network` | Key exchange hybrid post-quantum (`mlkem768x25519-sha256` atau `sntrup761x25519-sha512`) tersedia: OpenSSH ≥ 9.0 dan algoritma itu tidak dibuang oleh `KexAlgorithms` | sama + versi OpenSSH |
| `ssh.host_keys` | Info | tidak | — | (informasi) tipe host key; RSA dan ECDSA dicatat untuk inventaris post-quantum | `HostKey` di sshd\_config, file `.pub` |
| `fs.suid_dangerous` | Critical | sebagian | `local` | Tidak ada SUID-root untuk shell/interpreter (daftar GTFOBins), dan tidak ada SUID/SGID di `/tmp`, `/var/tmp`, `/dev/shm` | walk `/usr`, `/opt`, `/home`, `/srv`, dir temp |
| `fs.suid_unknown` | Medium | sebagian | `local` | Semua SUID/SGID ada di allowlist (passwd, sudo, su, mount, ping, pkexec, …) | sama |
| `fs.world_writable_etc` | High | tidak | `local` | Tidak ada file world-writable di `/etc` | walk `/etc` |
| `fs.tmp_sticky` | Medium | tidak | `local` | `/tmp`, `/var/tmp`, `/dev/shm` punya sticky bit | `stat` |
| `network.listeners` | Info | sebagian | — | (informasi) semua socket listen + proses pemiliknya | `/proc/net/{tcp,tcp6,udp,udp6}`, `/proc/*/fd` |
| `network.exposed_services` | Medium / High / Critical*** | sebagian | `internet`** | Tidak ada layanan sensitif yang listen di port default-nya di alamat non-loopback: Docker API 2375, etcd 2379, Telnet 23, MySQL 3306, PostgreSQL 5432, Redis 6379, MongoDB 27017, Elasticsearch 9200, Memcached 11211, VNC 5900, Ollama 11434, dan panel admin (Coolify 8000, Portainer 9000/9443, pgAdmin, Adminer, phpMyAdmin), … | sama + `/proc/<pid>/{exe,cmdline}`, `/etc/docker/daemon.json` |
| `kernel.sysctl` (±14 aturan) | Low–High | tidak | `local` | Nilai sesuai baseline: `randomize_va_space = 2`, `kptr_restrict ≥ 1`, `dmesg_restrict = 1`, `yama.ptrace_scope ≥ 1`, `protected_symlinks/hardlinks = 1`, `suid_dumpable = 0`, `tcp_syncookies = 1`, `accept_redirects = 0`, `send_redirects = 0`, `accept_source_route = 0`, `rp_filter ≥ 1`, `ip_forward = 0`, `unprivileged_bpf_disabled ≥ 1` | `/proc/sys/*` |
| `firewall.active` | High | ya | `internet`** | Ada chain nftables dengan `hook input` yang berisi rule atau `policy drop`; fallback `iptables -S INPUT`, lalu `ufw status` | `nft -j list ruleset` |
| `firewall.docker_bypass` | High | ya | `internet`** | Tidak ada port container yang dipublish ke `0.0.0.0` lewat aturan NAT Docker, yang melewati UFW/firewalld | `nft -j list ruleset` (tabel nat), fallback `iptables -t nat -S DOCKER` |
| `deploy.app_root` | High | sebagian | `internet`** | Tidak ada proses aplikasi (Node, Python, Bun, Deno, Java, PHP-FPM) yang listen di port non-loopback dan jalan sebagai root (kecuali master proses web server yang dikenal) | `/proc/*/status`, `/proc/net/*` |
| `deploy.env_readable` | High | ya | `local` | File `.env*` dan secret di direktori aplikasi (`/var/www`, `/srv`, `/opt`, home user layanan) tidak bisa dibaca other | walk terbatas + `stat` |

\* Jadi `internet` kalau `PermitEmptyPasswords yes` dan sshd listen di non-loopback.
\*\* Dengan Assumption "no cloud firewall"; jadi `network` kalau `[context.host."<nama>"] cloud_firewall = true`.
\*\*\* Nomor port hanya petunjuk, bukan identitas layanan. High kalau proses pemilik socket memang layanan itu. Critical hanya untuk Docker API, kalau prosesnya `dockerd` dan flag serta `daemon.json`-nya membuktikan sertifikat client tidak diverifikasi. Kalau pemiliknya tidak diketahui (tanpa root, atau lewat `docker-proxy`): Medium dengan Assumption "service identified by its default port only" dan confidence Low. Kalau port itu dipakai program lain yang dikenal: bukan Finding, dan tetap terlihat di `network.listeners`.

**Trace (M7T, [ADR 0016](adr/0016-host-scanner-mencari-jejak-peretasan.md)).** Grup `traces` mencari tanda bahwa orang lain mungkin pernah masuk ke host dan bertahan di sana. Grup ini ikut di `zwei` dan `zwei host` tanpa perintah baru, dan menambah delapan Rule:

| ID Rule | Severity | Root? | Exposure | Menandai | CWE |
| --- | --- | --- | --- | --- | --- |
| `traces.process_temp` | High | ya | `local` | Proses yang programnya ada di `/tmp`, `/var/tmp`, atau `/dev/shm`, atau hanya di memori (`memfd`) | CWE-506 |
| `traces.autostart` | Critical | sebagian | `local` | Cron, service dan timer systemd, `rc.local`, atau `profile.d` yang mengunduh lalu menjalankan, mendekode base64 ke shell, membuka `/dev/tcp`, atau menjalankan file dari folder sementara | CWE-506 |
| `traces.shell_startup` | High | sebagian | `local` | Pola yang sama di file startup shell milik user | CWE-506 |
| `traces.ld_preload` | High; Critical kalau library-nya di folder sementara atau bisa ditulis selain root | tidak | `local` | `/etc/ld.so.preload` berisi library | CWE-506 |
| `traces.service_login` | High | ya | `local` | Akun layanan (`www-data`, `postgres`, dan sejenisnya) yang punya kunci di `authorized_keys` | CWE-912 |
| `traces.dev_files` | Medium | tidak | `local` | File biasa di `/dev`, di luar `/dev/shm` dan `/dev/mqueue` | CWE-912 |
| `traces.ssh_keys` | Info | ya | `local` | (inventaris) satu Finding per kunci di `authorized_keys`: user, tipe, dan sidik jari kunci | CWE-912 |
| `traces.unpackaged` | Info | sebagian | `local` | (inventaris) cron dan service yang tidak berasal dari paket | CWE-912 |

- **Petunjuk, bukan bukti.** Kalau tidak ada yang ditemukan, teksnya "tidak ada jejak yang dikenali di tempat yang diperiksa". Report tidak pernah menyebut host aman atau bersih.
- **Tidak menyalin isi.** Baris cron, service, dan file shell bisa memuat password. Evidence hanya berisi path, nomor baris, dan nama pola. Komentar kunci SSH tidak ditulis karena biasanya berisi email.
- **Penyaring paket.** `/var/lib/dpkg/info/*.list` dibaca sebagai teks, tanpa menjalankan perintah, dengan `/bin`, `/sbin`, dan `/lib` disamakan dengan pasangannya di `/usr`. Kalau daftarnya tidak ada atau tidak terbaca, `traces.unpackaged` berstatus `skipped` dengan alasannya, dan Rule lain tetap jalan.
- **Bukan Finding gagal:** program `(deleted)` di folder sistem (terjadi setelah paket diperbarui), `memfd` milik `runc`, AppImage di `/tmp/.mount_*`, hasil `go run` dan `cargo test`, `snap-*.mount` dari snapd, serta service buatan sendiri tanpa pola di atas. Proses yang dikecualikan karena nama foldernya tetap disebut di evidence, karena penyerang bisa meniru nama itu.
- **Lokasi kunci SSH** mengikuti `AuthorizedKeysFile` di `sshd_config`. File milik user lain dibaca lewat `safe_read`; symlink ditolak dan dicatat `skipped`.
- **Remediation** untuk setiap Trace yang gagal dimulai dengan urutan yang sama: jangan hapus dulu, simpan Report, putuskan host dari jaringan, ganti semua secret dari komputer lain, lalu pasang ulang host.
- Akun kedua ber-UID 0, SUID yang tidak dikenal, dan port yang terbuka tetap di `accounts.uid0`, `fs.suid_*`, dan `network.listeners`.

**Detail implementasi penting**

- **sshd\_config:** nilai pertama yang ditemukan yang menang (perilaku sshd). Ikuti `Include` (path relatif terhadap `/etc/ssh`, glob `*`/`?` di nama file, kedalaman maks 8). Berhenti membaca file saat bertemu blok `Match`. Kalau key tidak ada, pakai default sshd dan tulis "built-in default" di evidence.
- **Versi OpenSSH** (untuk `KexAlgorithms`): baca `Version` paket `openssh-server` dari `/var/lib/dpkg/status` tanpa menjalankan perintah. Kalau tidak ada (distro non-Debian), jalankan `/usr/sbin/sshd -V` (ada sejak OpenSSH 9.2), lalu `/usr/bin/ssh -V`, keduanya dengan path tetap dan `env_clear`. Kalau versi tetap tidak terbaca, Finding memakai Assumption "versi OpenSSH tidak diketahui" dan menganggap key exchange PQ tidak tersedia.
- **nftables:** dibaca sebagai JSON (`nft -j list ruleset`) dan di-parse dengan `serde_json`, bukan dari output teks.
- **/proc/net:** alamat IPv4 adalah hex dalam urutan byte native (`0100007F` = 127.0.0.1 di little-endian); IPv6 adalah 4 word 32-bit. Konversi alamat IPv4-mapped ke IPv4. State listen TCP = `0A`, UDP terikat = `07`.
- **Docker bypass:** kalau `userland-proxy` dimatikan, port yang dipublish tidak terlihat sebagai listener di `/proc/net`, jadi Rule ini harus membaca aturan NAT, bukan hanya listener.
- **ip\_forward / send\_redirects** wajar bernilai 1 di host Docker atau router; deskripsinya harus menyebut itu.
- **Tanpa root:** Rule yang tidak bisa membaca datanya mengembalikan `skipped` dengan alasan "needs root", bukan `fail`.
- **Coding Agents untuk semua user (v0.3):** Host Scanner memakai `zwei-coding-agent` dengan `safe_read`; key CLI `coding-agents`.

**CLI `zwei-host` dan format output**

Argumen di-parse manual (tanpa `clap`) supaya Host Scanner tetap kecil.

```text
zwei-host scan [--format text|json|jsonl] [--only accounts,ssh,fs,network,kernel,firewall,deploy,traces,coding-agents] [--shell-history] [-o FILE]
zwei-host list            # daftar Rule: id, kategori, nama
zwei-host --version | --help
```

| Format | Dipakai oleh | Isi |
| --- | --- | --- |
| `text` (default) | Manusia di terminal | Ringkasan per kategori, warna ANSI hanya jika stdout adalah TTY, progres `[3/19] …` ke stderr |
| `json` | File laporan, `zwei --report` | Satu objek `Report`, pretty-printed |
| `jsonl` | `zwei` | Satu `ScanEvent` per baris, di-flush setiap baris |

**Aturan output**

- Error penulisan (misalnya broken pipe saat TUI ditutup) menghentikan output dengan tenang, tanpa panic.
- Pesan diagnostik selalu ke stderr; stdout hanya berisi data.
- Exit code: `0` sukses, `2` argumen salah, `3` gagal menulis/membuka file.
- Jangan pakai `panic = "abort"` di profile release, karena `catch_unwind` per Rule membutuhkan unwinding.

## Area Web (`zwei-web`)

Zweihander Web menguji aplikasi yang sedang berjalan dari luar, lewat jaringan (DAST ringan). Area ini hanya berjalan terhadap **Verified Target** di **Scope**, tidak destruktif secara default, dan **tidak pernah dijalankan sebagai root**.

**Otorisasi dan Scope (wajib sebelum request pertama)**

- Scope ditulis di bagian `[scope]` di `zwei.toml`: URL, label `production` atau `staging`, batas kecepatan, kontak penanggung jawab, dan referensi izin tertulis. CIDR dan jendela waktu menyusul setelah M9.
- Domain publik harus menjadi **Verified Target**: file `/.well-known/zwei-verify.txt` berisi token dari `zwei web init`; DNS TXT `_zwei-verify.<domain>` menyusul setelah M9. Token diperiksa di awal setiap scan, dan permintaan ke file itu satu-satunya yang boleh terkirim sebelum terbukti. Tanpa verifikasi, scan ditolak dengan exit code 2. Pengecualian hanya untuk `localhost`, IP privat, dan `*.test`/`*.localhost` yang mengarah ke IP loopback atau privat.
- Alamat IP setiap host diambil satu kali dan dipakai sampai scan selesai. Nama publik yang mengarah ke IP loopback, link-local, atau privat ditolak. Pengalihan ke host di luar Scope dicatat dan tidak diikuti.
- Batas default sekaligus batas tertinggi di mode passive: 5 request/detik, konkurensi 4 (`zwei.toml` hanya bisa menurunkannya), `User-Agent: zweihander/<versi> (+kontak)`. Scan berhenti otomatis kalau menerima banyak `429` atau error 5xx melebihi 20%.
- Setiap request dicatat ke audit log JSONL di folder state user, tidak pernah di repo, sebagai bukti apa saja yang dilakukan: waktu, metode, URL tanpa query, dan status, tanpa isi jawaban. Kalau log tidak bisa ditulis, scan tidak dimulai.
- Jawaban dibaca paling banyak 1 MiB (bundle JS 5 MiB) dan 10 detik, dihitung setelah dekompresi.
- Isi file yang terekspos tidak pernah disimpan. Untuk `/.env` hanya nama key yang ditulis.
- Dua mode: `passive` (M9, default; hanya `GET` dan `HEAD` ke URL di Scope plus daftar path pendek) dan `active` (M15–M17, opt-in; adapter tool eksternal dan API auditor).
- Tidak ada eksploitasi, brute-force login, payload yang mengubah data, atau uji beban/DoS. Scan tanpa izin ke sistem orang lain bisa melanggar ketentuan akses ilegal di UU ITE, dan README harus menyatakan ini.

**Pemeriksaan pasif (M9, ditulis di Rust)**

| Kategori | Pemeriksaan | Severity |
| --- | --- | --- |
| Headers | HSTS (`max-age` ≥ 180 hari, `includeSubDomains`), CSP ada dan tanpa `unsafe-inline` / `*` di `script-src`, `X-Content-Type-Options: nosniff`, `frame-ancestors` atau `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`; header yang membocorkan versi (`Server`, `X-Powered-By`) | Medium / Low |
| Headers (cookie) | `Set-Cookie` mirip cookie session tanpa `Secure`, `HttpOnly`, atau `SameSite`; tidak memakai prefix `__Host-` | Medium |
| Headers (CORS) | Kirim `Origin: https://zwei-probe.invalid` dan `Origin: null`; Finding kalau origin dipantulkan bersama `Access-Control-Allow-Credentials: true` | High |
| TLS | Sertifikat kedaluwarsa atau < 21 hari lagi, hostname tidak cocok, chain tidak lengkap, HTTP tidak redirect ke HTTPS. Dukungan TLS 1.0/1.1 dicek lewat adapter testssl.sh (mode active), karena `rustls` tidak mendukung protokol lama | High / Medium |
| TLS (post-quantum) | Server tidak menerima key exchange hybrid `X25519MLKEM768` di TLS 1.3 (Low, Exposure `network`); tipe kunci sertifikat RSA/ECDSA dicatat sebagai Info (lihat Kesiapan post-quantum). Memakai rustls dengan provider `aws-lc-rs`. Masa berlaku dan hostname dinilai dari hasil verifikasi rustls pada waktu sekarang dan 21 hari ke depan | Low / Info |
| Exposed files | Daftar pendek ±30 path: `/.git/HEAD`, `/.env`, `/.env.production`, `/.svn/entries`, `/.DS_Store`, `/backup.zip`, `/db.sql`, `/phpinfo.php`, `/server-status`, `/actuator/env`, `/actuator/heapdump`, file `*.js.map` dari JS yang dimuat, serta config Coding Agent (`/.mcp.json`, `/.cursor/mcp.json`, `/.claude/settings.json`; harus berupa JSON dengan key yang dikenal, dan nilainya tidak disimpan). Isi divalidasi (mis. `/.git/HEAD` diawali `ref:`), dan path acak diminta lebih dulu untuk mengenali soft-404 | Critical / High |
| Exposed files (bundle) | Bundle JS yang dimuat halaman di Scope dipindai dengan Rule Secrets dan Client exposure (termask). Hanya JS dari host di Scope; JS dari host lain dicatat `skipped`. Bundle yang diminify tetap dipindai, tidak seperti di Area Code | Critical / High |
| Recon (setelah M9) | Resolve A/AAAA/CNAME untuk host di Scope; CNAME menggantung ke layanan cloud (risiko subdomain takeover); `/.well-known/security.txt`; fingerprint teknologi dari header, meta generator, dan nama cookie | High / Info |
| BaaS | Anon key dan URL project Supabase/Firebase yang ditemukan di bundle dicatat sebagai Info. **Tidak ada request ke project BaaS** tanpa bukti kepemilikan ([ADR 0005](adr/0005-tidak-ada-probe-ke-baas-tanpa-bukti-kepemilikan.md)) | Info |

Enumerasi subdomain hanya dari daftar yang diberikan user, atau dari log Certificate Transparency kalau memakai `--online`. Zweihander tidak melakukan brute-force DNS.

**Adapter tool eksternal (mode active, v0.4)**

- `nmap` (port dan service), `nuclei` (template kerentanan; tag `dos`, `intrusive`, dan `fuzz` dikecualikan secara default), `testssl.sh` (TLS mendalam), `ffuf` atau `feroxbuster` (directory discovery dengan wordlist kecil, opt-in terpisah).
- Binary dicari dengan path tetap. Argumen dibangun dari Scope, tidak pernah dari input mentah, dan dijalankan tanpa shell. Output JSON/XML dinormalkan menjadi `Finding` dengan CWE dan Exposure.
- Kalau tool tidak terpasang, Rule berstatus `skipped` beserta cara instalnya. Versi setiap tool dicatat di laporan.

**API auditor (v0.4, semi-otomatis)**

- Input: skema OpenAPI 3 atau koleksi Postman, plus dua akun test. Token A dan B dibaca dari environment variable (`ZWEI_TOKEN_A`, `ZWEI_TOKEN_B`), bukan argumen CLI, supaya tidak masuk riwayat shell.
- **Endpoint tanpa auth:** request tanpa token yang tetap mendapat 2xx.
- **BOLA/IDOR:** ID objek diambil dari respons akun A, lalu diakses dengan token B. Mendapat 2xx dengan isi yang sama berarti High.
- **BFLA:** endpoint admin yang bisa diakses token user biasa.
- **JWT dari respons login:** algoritma, `exp`, dan masa berlaku.
- **Skema:** endpoint tanpa definisi security; field sensitif di respons (`password`, `token`, `secret`).
- **Rate limit:** maksimal 30 request ke endpoint login/OTP dalam 60 detik. Finding kalau tidak ada `429` atau lockout. Hanya untuk target berlabel `staging`.
- Default hanya `GET`, `HEAD`, dan `OPTIONS`. `POST`/`PUT`/`PATCH`/`DELETE` butuh `--allow-write` dan hanya ke target `staging`.

## Desain TUI (`zwei`)

Satu layar utama dengan tiga panel, ditambah progress bar saat scan dan popup untuk detail serta bantuan. Dibangun dengan `ratatui` 0.30 (terakhir dicek: 0.30.2); crossterm dipakai lewat re-export `ratatui::crossterm` supaya versinya tidak bentrok. Label TUI dalam English.

```text
╭ ◆ ZWEIHANDER ─ ~/projects/toko · git a1b2c3d · agni · macOS ───────────────────────────╮
│ Outside ■1 crit ■3 high ■2 med     Inside ■1 high ■4 low     Coding Agents hardening 62 │
╰──────────────────────────────────────────────────────────────────────────────────────────╯
╭ Scanning ────────────────────────────────────────────────────────────────────────────────╮  ← hanya saat scan
│ ██████████████████████░░░░░░░░░  ⠋ 41/58 · secrets.github_pat · 3.4s                     │
╰──────────────────────────────────────────────────────────────────────────────────────────╯
╭ View ─────────────────╮╭ Findings 6/24 ──────────────────── Outside · sev≥LOW · conf≥LOW ╮
│▌1 All              24 ││   SEVERITY  EXPOSURE  AREA           TITLE                         │
│ 2 Outside           6 ││ ▶ CRITICAL  internet  Code           Supabase service_role in client│
│ 3 Inside            5 ││   HIGH      content   Coding Agents  Lethal Trifecta: Claude Code   │
│ ─ Area ────────────── ││   HIGH      content   Code           Python REPL tool on host       │
│   Code             17 ││   HIGH      repo      Code           Plaintext token in .mcp.json   │
│     Secrets         5 │╰──────────────────────────────────────────────────────────────────╯
│     LLM App         4 │╭ Detail ──────────────────────────────────────────────────────────╮
│     …                 ││ CRITICAL · internet · Code / Client exposure · confidence high    │
│   Coding Agents  7 62 ││ src/lib/supabase.ts:4  SUPABASE_SERVICE_ROLE_KEY ends up in bundle │
╰───────────────────────╯╰───────────────────────────────── Assumption: repo is public ─╯
 ↑↓ move  Enter detail  ← view  r rescan  e export  / search  f filter  ? help  q quit
```

**Panel dan perilakunya**

- **Header:** Target (path repo + commit + user + platform, atau hostname + OS + kernel + status privilese untuk `zwei host`), jumlah Finding gagal per severity untuk Outside dan Inside, dan Hardening Score per Area yang punya (oranye < 50, kuning < 80, warna teks biasa ≥ 80). Tidak ada gauge skor total. Untuk `zwei host` tanpa root, status privilese berbunyi `unprivileged — press R` (kuning).
- **Progress (saat scan):** `Gauge` dengan rasio Rule selesai, spinner, Rule yang sedang berjalan, dan waktu berlalu. Finding langsung masuk ke tabel selama scan berjalan.
- **View:** `All`, `Outside`, `Inside`, lalu daftar Area dengan kategori bertingkat (bisa dibuka-tutup). Setiap baris menampilkan jumlah Finding gagal; Area yang punya Hardening Score menampilkan skornya. Memilih baris langsung memfilter tabel.
- **Findings:** tabel severity (badge berwarna; Critical = teks gelap tebal di latar biru muda, juga di baris terpilih; di layar lebar cukup teks tanpa warna), Exposure, Area, judul. Ada scrollbar. Judul panel menampilkan filter aktif di kanan. Kalau kosong, tampilkan pesan yang menjelaskan sebabnya (menunggu hasil, belum ada laporan, atau semua tersaring beserta tombol untuk membukanya).
- **Detail:** severity, Exposure, Area/kategori, confidence, deskripsi, evidence, `file:line` dan snippet ±2 baris untuk Code (secret termask), request/response untuk Web, remediation, dan **Assumption** kalau ada. Bisa di-scroll.
- **Popup detail (Enter):** modal 80% × 85% di atas `Clear`, menampilkan evidence lengkap, scroll dengan ↑↓/PgUp/PgDn, `n`/`N` untuk Finding berikutnya/sebelumnya.
- **Toast:** kotak kecil di kanan bawah selama ±3 detik untuk info/sukses/error (misalnya "Saved ./zwei-toko-1764655260.md").
- **Konteks dan supresi:** kalau ada `applied_context` atau `suppressed`, header menampilkan penanda kecil, dan `?` menampilkan daftarnya.
- **Coverage:** kalau scan Code Partial, header menampilkan `partial`, dan `?` menampilkan jumlah dan daftar file yang terlewat. Teks dan Markdown selalu menampilkan Coverage.
- **Attack paths (M7P):** baris `4 Attack paths` di View. Panel Findings menampilkan daftar jalur, dan Detail menampilkan lima bagiannya sebagai rantai vertikal. `Enter` pada satu langkah membuka Finding pendukungnya.

**Keybindings**

| Tombol | Aksi |
| --- | --- |
| `↑` `↓` / `j` `k`, `PgUp` `PgDn`, `g` `G` | Pindah pilihan di View atau Findings; menggulir di Detail |
| `←` `→` / `h` `l`, `Tab` | Pindah panel: View, Findings, Detail. `Tab` berputar |
| `Enter` | Masuk lebih dalam. Di View: buka-tutup Area atau pindah ke Findings; di Findings dan Detail: popup detail |
| `Esc` | Kembali satu langkah: tutup popup, lalu hapus pencarian, lalu pindah ke panel di kirinya |
| `1` `2` `3` `4` | Langsung pilih All / Outside / Inside / Attack paths (`4` sejak M7P) |
| `/` | Mode cari live (rule id, judul, deskripsi, evidence); `Enter` terapkan, `Esc` hapus |
| `f` | Menu filter: severity minimum, confidence minimum, tampilkan Finding yang lulus (default: disembunyikan), urutan (severity atau Area), dan reset. `↑` `↓` pilih, `←` `→` ubah |
| `x` | Buka file Finding Code di `$EDITOR +line` (suspend TUI seperti alur sudo). Tanpa shell, dijalankan dari folder home supaya config editor di repo tidak ikut termuat, dan hanya untuk file biasa di dalam repo |
| `r` | Scan ulang dengan mode yang sama |
| `R` | Di `zwei host`, dan di `zwei` kalau Host ikut dipindai: scan ulang Host dengan sudo (suspend TUI → `sudo -v` → kembali) |
| `e` | Menu ekspor: Markdown atau JSON, di direktori kerja (file baru bermode 0600, tidak pernah menimpa; di Windows memakai izin foldernya) |
| `?` | Popup bantuan, konteks yang diterapkan, dan supresi |
| `q`, `Ctrl+C` | Keluar |

Baris tombol di bawah hanya menampilkan tombol yang berlaku di panel yang sedang fokus.

**Urutan default tabel:** Outside dulu, lalu Inside; di dalam tiap kelompok: status (Fail, Error, Skipped, Info, Pass), severity menurun, confidence menurun, Area, rule id.

**Mouse (bisa dimatikan dengan `--no-mouse`):** scroll wheel menggerakkan pilihan di panel yang ada di bawah kursor; klik memilih baris View atau Findings; klik pada baris yang sudah terpilih membuka popup detail. Simpan `Rect` setiap panel saat render untuk hit-test. Gunakan `HighlightSpacing::Always` supaya kolom tidak bergeser.

**Suspend (sudo, `$EDITOR`):** keluar dari raw mode dan alternate screen (serta mouse capture), jalankan perintahnya, lalu masuk lagi dan panggil `terminal.clear()`. Jangan memanggil `ratatui::init()` dua kali karena panic hook akan menumpuk.

**Warna:** truecolor dengan palet gelap "Steel": netral, supaya hanya severity dan fokus yang berwarna, tanpa merah. Teks `#DEDEDE`, muted `#AAAAAA`, border `#666666`, accent biru muda `#A6C7E8` (border panel yang fokus, judul di Detail), penanda baris `#090909` di latar `#719AC4`, baris terpilih `#232323`, baris kode yang cocok `#DEDEDE` di latar `#334F73`; judul panel yang fokus tetap netral. Critical teks `#090909` tebal di latar `#A6C7E8`, High `#F2935C`, Medium `#DCB957`, Low hijau `#5FCF9F`, Info muted. Hijau hanya untuk Low. Latar mengikuti terminal. Simpan di `theme.rs` supaya mudah diganti.

## CLI `zwei`

```text
zwei [--no-host]                        # semua Area di mesin ini: repo di folder ini + Coding Agents + Host → TUI
zwei code <PATH> [--history] [--rules FILE] [--online] [--allow-root]
zwei code update-db                     # unduh/refresh dump OSV (v0.3)
zwei coding-agents [--shell-history]    # Coding Agents user ini saja
zwei host [--ssh user@server] [--remote-path PATH] [--host-scanner PATH] [--only LIST] [--no-sudo]   # v0.2
zwei web init <URL> | verify            # tulis [scope] dan token / cek Verified Target (M9)
zwei web scan [--mode passive|active]   # M9 / active M15–M17
zwei web api --spec openapi.yaml [--allow-write]   # v0.4, token dari env
zwei paths FILE...                      # gabungkan Report JSON dan rangkai Attack Path (M7P)
zwei diff OLD NEW                       # Finding dan Attack Path: closed, open, new, unknown (M7P)
zwei attack [--active-probes]           # v0.4
zwei --report FILE                      # buka laporan tanpa scan
```

**Opsi umum:** `--format text|json|md|sarif|html` dan `-o FILE` (tanpa `--format`, `zwei` membuka TUI; kalau stdout bukan terminal, atau ada `-o`, `--fail-on`, atau `--baseline`, hasilnya teks), `--fail-on <severity>`, `--baseline FILE`, `--lang en|id` (default `en`), `--no-mouse`, `-h`, `-V`.

**Windows native:** `zwei coding-agents`, `zwei host`, dan `zwei web` berhenti dengan exit code 2 dan pesan yang menyarankan WSL. Folder home berasal dari `%USERPROFILE%`.

**Mode CI (setara TUI sejak v0.1)**

- `--format sarif` untuk upload ke GitHub Code Scanning. Fingerprint dimasukkan ke `partialFingerprints`, sebagai `"zweiFingerprint/v1"` dan sebagai `"primaryLocationLineHash"` (satu-satunya kunci yang dipakai GitHub), sehingga GitHub mengenali alert yang sama antar-commit. Exposure dan Assumption ikut sebagai `properties`.
- `--baseline FILE` menerima laporan JSON sebelumnya: hanya Finding dengan Fingerprint baru yang dilaporkan, dan `--fail-on` hanya berlaku untuk Finding baru itu.
- Exit code `zwei`: `0` sukses, `1` ada Finding baru setara atau di atas `--fail-on`, `2` argumen salah, `3` error saat scan atau gagal menulis/membuka file.

## Pelaporan: CWE, estimasi CVSS, HTML

Semua Area memakai satu format `Finding`. Jadi pelaporan dibangun sekali di `zwei-core` dan berlaku untuk semuanya.

- **CWE:** setiap Rule wajib punya minimal satu ID CWE (mis. `CWE-798` hardcoded credentials, `CWE-89` SQL injection, `CWE-639` IDOR, `CWE-614` cookie tanpa Secure, `CWE-942` CORS terlalu longgar, `CWE-327` kriptografi lemah, `CWE-400` konsumsi sumber daya tanpa batas, `CWE-94` eksekusi kode dari output LLM). Untuk Finding Code dan Web, sertakan juga kategori OWASP Top 10 / OWASP API Top 10 / OWASP Top 10 for LLM Applications.
- **CVSS:** setiap Rule boleh membawa vektor CVSS v3.1 *base* bawaan, dan skornya dihitung di `zwei-core` (v0.3). Di laporan selalu diberi label **"estimasi"**, karena skor yang akurat butuh konteks lingkungan yang tidak diketahui scanner. Severity dan Exposure tetap menjadi acuan utama untuk filter, urutan, dan `--fail-on`.
- **Evidence:** Host berupa nilai config dan path; Code berupa `file:line` dan snippet termask; Web berupa request/response terpotong; semua dengan timestamp. Tool eksternal: versi dan perintah yang dijalankan.
- **Format:** `json` (lengkap, bisa dibuka lagi dengan `zwei --report`), `md`, `sarif` (Code dan Web), dan `html` (v0.3; satu file mandiri dengan CSS inline, tanpa JavaScript eksternal, bisa dicetak ke PDF dari browser). Fingerprint hanya dimuat di `json` dan `sarif`.
- **Struktur laporan bergaya konsultan:** ringkasan eksekutif (Target, waktu, Hardening Score per Area, matriks Exposure × Severity, 5 Outside Finding teratas dalam bahasa non-teknis), lalu Finding per Area dengan dampak, bukti, CWE, estimasi CVSS, dan langkah perbaikan. Lampiran berisi Scope, audit log, versi tool, konteks yang diterapkan, dan supresi.
- **Bahasa:** teks Rule (pesan dan remediation) tersedia dalam English dan Bahasa Indonesia sejak v0.1; `--lang en|id`, default `en`.

**Posisi Zweihander.** Zweihander berperan seperti konsultan yang memeriksa kode, cara tim memakai AI, server, aplikasi yang berjalan, dan risiko biaya. Bedanya dengan konsultan manusia: Zweihander hanya menemukan pola yang bisa diperiksa dengan Rule. Keputusan arsitektur, logika bisnis, dan prioritas tetap butuh manusia.

## Jalur serangan dan mode sudut pandang penyerang

Ini sisi "menyerang" Zweihander. Finding dari semua Area dirangkai menjadi jalur serangan yang masuk akal: dari mana penyerang masuk, ke mana ia bisa berpindah, dan apa dampaknya. Setelah itu, celahnya bisa dibuktikan dengan cara aman. Eksploitasi sungguhan tetap di luar cakupan.

**1. Jalur serangan (tanpa jaringan; sebagian di M7P, sisanya v0.3)**

Versi pertama ([ADR 0013](adr/0013-jalur-serangan-tanpa-jaringan-lebih-dulu.md)) punya enam jenis **Attack Path**; M9 menambah satu:

| Attack Path | Finding pendukung | Muncul di |
| --- | --- | --- |
| `/.env` terbuka di web → isi database (M9) | file terekspos yang memuat key kredensial database + port database yang sama di Host atau Code | `zwei web`, `zwei paths` |
| Secret di repo → akun provider | Secrets untuk cloud, Git host, pembayaran, dan provider LLM | `zwei`, `zwei code` |
| Password database di repo → isi database | URL database di Secrets, `config.default_credentials`, atau `config.compose_auth_disabled` + `config.compose_db_port_public`, atau + database di `network.exposed_services` / `firewall.docker_bypass` | `zwei`, `zwei code`; `zwei paths` kalau repo dan server di mesin berbeda |
| Konten jahat → kredensial di mesin developer | `coding_agents.lethal_trifecta` dengan severity High ke atas, diperkuat `ai_leak.instruction_*` | `zwei`, `zwei coding-agents` |
| Repo yang menjalankan perintah saat dibuka → mesin developer | `ai_leak.repo_open_network`, `ai_leak.repo_open_download_run` | `zwei`, `zwei code` |
| Layanan server terbuka → root di server | Docker API tanpa verifikasi TLS (Critical) di `network.exposed_services` | `zwei`, `zwei host` |
| Kontributor luar → secret di CI | `supply_chain.workflow_untrusted_checkout`, `supply_chain.workflow_script_injection` dengan severity High | `zwei`, `zwei code` |

- Hanya Finding berstatus gagal yang dipakai. Finding yang disupresi, dilewati, atau lulus tidak pernah membentuk Attack Path.
- Password database hanya dirangkai dengan port layanan yang sama (`Finding.service`), misalnya URL `postgres://` dengan PostgreSQL yang terbuka.
- Hubungan antara repo dan host tidak bisa dipastikan, jadi jalurnya membawa Assumption "this repo runs on this host" dan confidence turun satu tingkat. `runs_this_repo = true` menghapus Assumption itu, `false` menghapus jalurnya. Keduanya tercatat di `applied_context`.
- Setiap jalur selalu punya lima bagian: penyerang, langkah, kontrol yang hilang, dampak, dan "putus di sini".
- Laporan memuat daftar **"Pertanyaan untuk pemilik"**: setiap Assumption dari Finding gagal dan Attack Path ditulis satu kali, dengan jumlah Finding yang bergantung padanya dan setelan `zwei.toml` yang menjawabnya kalau ada.
- Confidence jalur adalah yang terendah di antara langkahnya. Kalau satu langkah didukung beberapa Finding, yang dipakai adalah yang tertinggi. Skor = dampak (1–10) × kemudahan (1–10), dan kedua angkanya ditulis di aturan.
- Dengan `--baseline`, jalur dirangkai dulu dari semua Finding gagal, lalu hanya ditampilkan kalau minimal satu pendukungnya tidak ada di baseline.
- Attack Path tidak mengubah severity Finding, exit code, `--fail-on`, atau SARIF. Markdown memuat 5 jalur teratas tanpa Fingerprint.

**Membandingkan dua Report (`zwei diff`).** Finding dicocokkan lewat Fingerprint, dan hasilnya salah satu dari empat:

- **closed**: gagal di Report lama dan tidak ada atau lulus di Report baru, dan scan baru memeriksa bagian itu.
- **open**: gagal di keduanya.
- **new**: gagal hanya di Report baru. Rename file menghasilkan satu closed dan satu new, karena Fingerprint memuat path.
- **unknown**: tidak ada di Report baru, tetapi tidak bisa dipastikan tertutup: Area-nya tidak dipindai, file-nya termasuk yang terlewat di Coverage (atau daftar file terlewat tidak lengkap), Rule-nya `skipped` atau `error`, Finding-nya disupresi, Report baru dibuat dengan `--baseline`, atau versi `zwei` kedua Report berbeda. Alasannya selalu ditampilkan.

**Inventaris (M7T).** `zwei diff` juga membandingkan Finding `info` dari `traces.ssh_keys` dan `traces.unpackaged`, di bagian terpisah "berubah sejak scan lama": kunci SSH, cron, atau service yang muncul atau hilang. Kalau Rule itu `skipped` di salah satu Report, hasilnya unknown dengan alasannya. Report dari sebelum M7T tidak punya inventaris, dan itu disebutkan.

Untuk secret, closed berarti nilainya tidak ada lagi di file, bukan bahwa secret-nya sudah aman: nilainya bisa masih ada di riwayat git. Karena itu closed untuk Secrets selalu disertai pengingat untuk merotasi.

Attack Path disebut closed hanya kalau minimal satu Finding pendukungnya closed dan jalurnya tidak terbentuk lagi. Report untuk host, user, atau akun yang berbeda, atau tanpa satu pun jenis Target yang sama, ditolak dengan exit code 2. Path repo yang berbeda hanya diberi catatan, karena repo yang sama bisa berada di folder lain di CI. Exit code `zwei diff` adalah 0 walaupun ada Finding baru.

Rancangan lengkapnya:

- **Model graf.** Node adalah kemampuan atau aset (mis. "bisa membaca `/.env`", "punya kredensial DB", "shell sebagai user X", "akses baca DB produksi"). Edge adalah Finding yang memungkinkan perpindahan dari satu node ke node lain. Jalur berawal di Exposure Outside (`internet`, `repo`, `content`) dan berakhir di aset bernilai (database, kunci cloud, wallet, data pelanggan).
- **Aturan korelasi eksplisit** di `rules/attack-paths.toml`: Finding X memberi kemampuan Y, dengan syarat tertentu. Kunci korelasi: secret yang sama di beberapa tempat (dibandingkan lewat hash, bukan nilainya, dan hanya untuk secret berentropi tinggi), host/port yang sama, user yang sama. Langkah merujuk Finding lewat Fingerprint. Tidak ada jalur tanpa aturan yang mendasarinya, jadi tidak ada korelasi karangan.
- **MITRE ATT&CK** untuk setiap langkah (mis. T1552.001 Credentials In Files, T1078 Valid Accounts, T1021 Remote Services).
- **Skor jalur** = kemudahan (jumlah langkah, butuh autentikasi atau tidak) × dampak aset akhir. Confidence jalur = confidence terendah di antara langkahnya. 5 jalur teratas masuk ringkasan eksekutif.
- **"Putus di sini":** setiap jalur menyebut langkah termurah untuk memutusnya (mis. rotasi kredensial dan tutup port), supaya perbaikan bisa diprioritaskan.
- **TUI:** tab "Attack paths". Enter menampilkan langkah sebagai rantai vertikal, dan setiap langkah bisa dibuka ke Finding pendukungnya.

Contoh jalur: `/.env` bisa diakses publik (Web) → berisi password DB yang sama dengan di riwayat git (Code) → PostgreSQL terbuka ke internet (Host) → seluruh database terbaca. Contoh lain: Coding Agent tanpa sandbox dengan auto-approve (Coding Agents) → kunci SSH tanpa passphrase dan profil AWS admin di home yang sama → `AGENTS.md` bisa diubah kontributor luar (Code) → instruksi tersembunyi membuat Coding Agent mengirim kredensial keluar.

**2. Verifikasi aman (v0.4, hanya Verified Target)**

Tujuannya membuktikan sebuah celah memang terbuka, tanpa membaca atau mengubah data. Finding yang terbukti naik confidence-nya menjadi `Confirmed`.

- `/.git/` bisa diunduh: hanya mengambil `HEAD` dan `config`, bukan objek repo.
- `.env` terekspos: hanya mencatat nama key yang mirip secret; nilainya tidak disimpan.
- Redis, Memcached, atau Elasticsearch tanpa auth: hanya `PING`, `INFO server`, atau banner, tanpa membaca key atau indeks.
- Bucket atau objek storage publik: hanya mengecek apakah listing diizinkan, tanpa mengunduh objek.
- **BaaS** ([ADR 0005](adr/0005-tidak-ada-probe-ke-baas-tanpa-bukti-kepemilikan.md)): hanya setelah pemilik menaruh token verifikasi di dalam project (mis. tabel `zwei_verify` di Supabase, path `/zwei_verify` di Firebase). Probe hanya meminta jumlah baris yang bisa dibaca dengan anon key, tidak pernah isinya.

**3. Mode sudut pandang penyerang (v0.4, hanya target `staging`)**

`zwei attack` menjalankan urutan seperti penyerang: recon ringan → pemeriksaan web pasif → verifikasi aman → Probe aktif non-destruktif → API auditor → menyusun jalur serangan. Probe aktif butuh opt-in `--active-probes`:

- **XSS:** input berisi penanda unik yang tidak bisa dieksekusi, untuk melihat apakah dipantulkan tanpa encoding.
- **SQL injection:** karakter pemicu error dan perbandingan respons boolean sederhana; berhenti di deteksi, tidak mengambil data.
- **Bypass auth:** akses endpoint terlindung tanpa token, dengan token kedaluwarsa, dan dengan JWT `alg: none` buatan sendiri.
- **Open redirect dan path traversal:** dideteksi dengan membandingkan respons, tanpa menampilkan isi file.
- **LLM App dinamis:** prompt injection yang tidak berbahaya ke endpoint chat aplikasi, misalnya meminta aplikasi menyebutkan token unik, untuk membuktikan bahwa instruksi dari luar mengubah perilakunya. Tidak ada instruksi yang memicu tool tulis, pengiriman data, atau eksekusi kode.

**Batas tegas:** tidak ada reverse shell, payload eksekusi kode, cracking password, pengambilan data, persistence, atau DoS. Jalur yang butuh pembuktian lebih jauh diberi tanda **"perlu pentest manual"**, sehingga laporan Zweihander menjadi peta awal untuk pentester.

## Struktur repo, dependency, dan build

```text
zweihander/
├─ Cargo.toml                  # workspace, resolver 2, workspace.dependencies
├─ README.md                   # English, dengan bagian Bahasa Indonesia
├─ AGENTS.md                   # aturan kerja untuk setiap Coding Agent
├─ CLAUDE.md                   # hanya `@AGENTS.md`, supaya Claude Code membaca aturan yang sama
├─ GLOSSARY.md                 # istilah
├─ LICENSE, NOTICE            # all rights reserved; atribusi pihak ketiga
├─ docs/
│  ├─ SPEC.md                  # dokumen ini
│  └─ adr/                     # keputusan arsitektur
├─ .github/workflows/ci.yml    # fmt, clippy -D warnings, test, cargo audit, cargo deny, zwei code . --fail-on high
├─ web/                        # M6W: TypeScript polos + tsc, CSP ketat, GitHub Pages
└─ crates/
   ├─ zwei-core/src/
   │  ├─ lib.rs                # tipe, builder, counts, format_utc, HostInfo
   │  ├─ exposure.rs           # Exposure, Outside/Inside, Assumption
   │  ├─ fingerprint.rs        # zwei-fp-v1
   │  ├─ score.rs              # Hardening Score
   │  ├─ safe_read.rs          # lstat → open → fstat
   │  ├─ cvss.rs               # kalkulator CVSS v3.1 base (v0.3)
   │  └─ report/{markdown,html,sarif}.rs
   ├─ zwei-code/
   │  ├─ rules/*.toml          # secrets (+ NOTICE-gitleaks), client, config, ai-leak, llm-app, cost, auth, crypto, injection, supply-chain
   │  ├─ tests/fixtures/       # repo contoh yang rentan + yang aman, per Rule
   │  └─ src/
   │     ├─ lib.rs             # scan_codebase(path, opts, emit) -> Report
   │     ├─ walk.rs            # crate ignore, filter biner/minified/ukuran
   │     ├─ rules.rs           # load TOML, kompilasi regex, supresi
   │     ├─ secrets.rs         # regex + entropi + masking
   │     ├─ history.rs         # scan blob git via gix (fitur "history")
   │     ├─ lockfiles.rs       # parser lockfile per ekosistem (v0.3)
   │     └─ osv.rs             # DB offline + API batch (fitur "online", v0.3)
   ├─ zwei-wasm/src/lib.rs     # M6W: jembatan wasm-bindgen ke scan_files
   ├─ zwei-coding-agent/
   │  ├─ rules/coding-agents.toml   # path dan key per tool, diverifikasi ke dokumentasi resmi
   │  └─ src/{lib,inventory,sandbox,permissions,mcp,hooks,credentials,trifecta}.rs
   ├─ zwei-host/src/
   │  ├─ main.rs               # CLI: scan, list, --version
   │  ├─ lib.rs                # run_scan(only, emit) -> Report
   │  ├─ util.rs               # find_bin, run, walk
   │  └─ rules/{mod,accounts,ssh,filesystem,network,kernel,firewall,deploy,traces}.rs
   ├─ zwei-web/
   │  ├─ tests/lab/            # server uji di 127.0.0.1, rentan dan aman (ADR 0015)
   │  ├─ src/main.rs           # CLI: init, verify, scan; JSON Lines ke stdout
   │  ├─ src/lib.rs            # scan_web(scope, mode, emit) -> Report
   │  ├─ src/scope.rs          # [scope] di zwei.toml, Verified Target, label staging/production
   │  ├─ src/client.rs         # ureq + rate limiter + audit log + circuit breaker
   │  ├─ src/checks/{headers,tls,exposed_files,bundle,recon,baas}.rs
   │  ├─ src/adapters/{nmap,nuclei,testssl,ffuf}.rs      # v0.4
   │  └─ src/api/{import,auth,bola,bfla,jwt,ratelimit}.rs # v0.4
   ├─ zwei-cloud/src/          # v0.3: provider read-only
   └─ zwei-tui/src/
      ├─ main.rs               # args, subcommand, terminal setup, event loop, suspend
      ├─ app.rs                # state, key/mouse handling, filter, sort, export
      ├─ scan.rs               # jalankan library di thread / spawn zwei-host, mpsc
      ├─ host.rs               # cek path dan kepemilikan zwei-host, sudo, relay prompt SSH
      ├─ context.rs            # zwei.toml [context], supresi, baseline
      ├─ ui.rs                 # semua fungsi draw_*
      └─ theme.rs              # warna, badge severity/status/Exposure
```

| Crate | Dependency |
| --- | --- |
| `zwei-core` | `serde = { version = "1", features = ["derive"] }`, `serde_json`, `sha2` |
| `zwei-code` | `zwei-core`, `serde_json`, `regex`, `ignore`, `toml`; opsional `gix` (fitur `history`), `ureq` (fitur `online`) |
| `zwei-wasm` (M6W) | `zwei-core`, `zwei-code` (tanpa fitur `fs`), `serde`, `serde_json`, `wasm-bindgen`, `miniz_oxide` (inflate untuk `.zip`) |
| `zwei-coding-agent` | `zwei-core`, `serde_json`, `toml` |
| `zwei-host` | `zwei-core`, `zwei-coding-agent`, `serde_json`, `toml` |
| `zwei-web` | `zwei-core`, `zwei-code` (tanpa fitur `fs`, untuk Rule Secrets), `serde`, `serde_json`, `toml`, `ureq` 3 dan `rustls` dengan provider `aws-lc-rs` (menyediakan `X25519MLKEM768`; di Linux butuh compiler C), ditambah sumber sertifikat root yang dipilih di M9.1. Mode active nanti menambah `quick-xml` (output nmap) dan `serde_yaml` atau `openapiv3` (skema API) |
| `zwei-cloud` | `zwei-core`, `serde_json`, `ureq` |
| `zwei-tui` | `zwei-core`, `zwei-code`, `zwei-coding-agent`, `serde_json`, `toml`, `ratatui = "0.30"` (crossterm lewat `ratatui::crossterm`) |

**Profile release:** `lto = true`, `codegen-units = 1`, `strip = true`. Jangan set `panic = "abort"`.

**Perintah build**

```bash
cargo build --release                       # target/release/zwei dan zwei-host
./target/release/zwei                       # repo di folder ini + Coding Agents user ini

# Host Scanner lokal (v0.2): pasang dulu supaya lolos pengecekan kepemilikan
sudo install -o root -g root -m 0755 target/release/zwei-host /usr/local/bin/
./target/release/zwei host

# binary statis untuk server
rustup target add x86_64-unknown-linux-musl
cargo build --release -p zwei-host --target x86_64-unknown-linux-musl
./target/release/zwei host --ssh user@server     # zwei-host harus sudah terpasang di server

# Windows (PowerShell, toolchain MSVC): CRT statis, supaya tidak butuh Visual C++ Redistributable
$env:RUSTFLAGS = "-C target-feature=+crt-static"; cargo build --release --locked -p zwei-tui
```

**Catatan WSL:** Host Scanner bisa jalan di WSL2, tetapi hasil SSH, firewall, dan sysctl di sana tidak mewakili server sungguhan. Uji di VM atau VPS Linux.

## Rilis dan milestone

Kerjakan secara berurutan; setiap milestone harus lolos `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, dan `cargo test` sebelum lanjut.

| Rilis | Tema | Milestone |
| --- | --- | --- |
| **v0.1** | Dari dalam: repo dan mesin developer. Tanpa root, jaringan, atau verifikasi domain | M1–M6 |
| v0.2 | Dari luar: server dan domain sendiri, plus biaya di kode | M7–M10 |
| v0.3 | Kode lebih dalam, semua user, akun provider, jalur serangan | M11–M14 |
| v0.4 | Menyerang secara aktif ke Verified Target | M15–M17 |

**Batas v0.1:** *"Cek apakah repo kamu membocorkan sesuatu, dan apakah Coding Agent serta LLM App kamu aman."* v0.1 dianggap selesai kalau sudah dijalankan di repo dan mesin sendiri serta di 3–5 repo atau mesin developer lain (dengan izin mereka), lalu Finding yang paling sering muncul dan false positive-nya dicatat sebagai bahan v0.2. Jangan mulai milestone v0.2 sebelum itu.

**Jalur portofolio (aktif, [ADR 0010](adr/0010-jalur-portofolio-v01-ramping-lalu-m7.md)).** Yang dikerjakan hanya M1–M6 dengan pemangkasan di tabel ini, lalu versi web M6W ([ADR 0011](adr/0011-versi-web-berjalan-di-browser-tanpa-upload.md)), lalu M7, lalu versi Windows M7W ([ADR 0012](adr/0012-windows-native-hanya-area-code.md)), lalu satu perintah untuk semua Area (M7A), lalu Rule offline M7B ([ADR 0014](adr/0014-rule-offline-dulu-llm-setelah-sisi-menyerang.md)), lalu jalur serangan M7P ([ADR 0013](adr/0013-jalur-serangan-tanpa-jaringan-lebih-dulu.md)), lalu web pasif M9 ([ADR 0015](adr/0015-web-scanner-program-terpisah.md)), lalu jejak peretasan M7T ([ADR 0016](adr/0016-host-scanner-mencari-jejak-peretasan.md)). Item di kolom "Ditunda" tidak termasuk acceptance criteria selama jalur ini berlaku, walaupun masih tertulis di checklist milestone. M8 dan M10–M17 tidak dikerjakan, kecuali bagian M11 yang ditarik ke M7B dan bagian M14 yang ditarik ke M7P.

| Milestone | Dikerjakan | Ditunda |
| --- | --- | --- |
| M2 | Sekitar 40 Rule Secrets dari gitleaks untuk provider LLM, cloud (AWS, GCP, Cloudflare), Git host, pembayaran, Supabase/Firebase, private key, URL database, dan pola generik dengan entropi. Daftar dan alasan pemilihannya dicatat di file Rule | Sisa Rule gitleaks; `--history` |
| M3 | Rule LLM App untuk OpenAI SDK (termasuk Agents SDK), Claude Agent SDK, LangChain, dan Vercel AI SDK | LlamaIndex, AutoGen, CrewAI, smolagents |
| M4 | Claude Code, Codex CLI, Gemini CLI, OpenCode, dan Jcode | Cursor, extension VS Code/Cursor, Aider; setting yang tersimpan di SQLite |
| M6 | Binary rilis Linux musl x86\_64 dan aarch64. macOS memakai `cargo install` dan diuji di CI. Rule Crypto post-quantum di Area Code ditarik dari v0.3 | Binary rilis macOS |
| M6W | Semua item | URL repo GitHub sebagai input |
| M7 | Semua item. `zwei host` hanya untuk host lokal. Binary `zwei-host` ikut di archive rilis Linux musl | `--ssh` (M8) |
| M7W | Semua item | Coding Agents di Windows native, binary arm64, tanda tangan digital |
| M7A | Semua item | — |
| M7B | Semua item | Sisa M11: AST, OSV, dan Rule bertanda v0.3 di tabel Kategori |
| M7P | Semua item: enam jenis Attack Path, `zwei paths`, `zwei diff` | Sisa M14 (Web, laporan HTML, CVSS), Attack Path di versi web |
| M9 | Pemeriksaan pasif, bukti kepemilikan lewat file, satu Attack Path dari web, di Linux dan macOS | DNS (TXT, Recon), CIDR dan jendela waktu di Scope, Windows, mode active |
| M7T | Delapan Rule `traces`, inventaris di `zwei diff`, penyaring paket untuk Debian dan Ubuntu | Riwayat login, isi file milik paket, modul PAM, rootkit kernel, distro lain |

### v0.1

**M1 — Workspace dan `zwei-core`**

- [ ] Workspace ter-build dengan `zwei-core`, `zwei-code`, `zwei-coding-agent`, dan `zwei-tui`; crate v0.2+ boleh belum ada.
- [ ] Round-trip serde untuk `Report` (termasuk beberapa Target) dan setiap varian `ScanEvent`.
- [ ] Test Hardening Score: semua lulus = 100, campuran dengan bobot benar, hanya info/skipped = `None`.
- [ ] Test Fingerprint: tetap sama saat nomor baris berubah; berubah saat file di-rename atau secret berganti; secret berentropi rendah memakai versi termask; vektor uji hex tetap supaya tidak berubah antar versi.
- [ ] Test Exposure: `is_outside()`; confidence turun satu tingkat kalau ada Assumption.
- [ ] Test `safe_read`: menolak symlink, menolak file yang ditukar setelah `lstat` (`(dev, ino)` berbeda), menolak owner yang salah.
- [ ] Test `format_utc` untuk 0 dan satu tanggal di tahun kabisat.

**M2 — Code: mesin Rule, Secrets, Client exposure, Config**

- [ ] `zwei code <PATH> --format text|json` jalan sebagai user biasa dan menolak root kecuali ada `--allow-root`.
- [ ] Mesin Rule TOML dengan semua field di bagian Mesin Rule; test gagal kalau ada Rule tanpa CWE, Exposure, atau teks dua bahasa.
- [ ] Rule Secrets di-port dari gitleaks dengan `NOTICE-gitleaks`; Rule yang tidak kompatibel dengan crate `regex` dicatat.
- [ ] Rule Client exposure (termasuk Supabase RLS dan rules Firebase) dan Config aktif; setiap Rule punya fixture rentan (harus terdeteksi) dan fixture aman (tidak boleh terdeteksi).
- [ ] Secret selalu termask di evidence, snippet, JSON, Markdown, dan SARIF (test khusus memastikan nilai penuh tidak pernah muncul).
- [ ] Supresi `zwei-ignore` dan `.zweiignore`, serta `[context] repo_visibility`, bekerja dan tercatat di `Report`.
- [ ] `--history` menemukan secret yang sudah dihapus dari HEAD, tanpa memanggil binary `git`.
- [ ] Repo 10.000 file (tanpa `node_modules`) selesai < 15 detik.

**M3 — Code: AI leak dan LLM App**

- [ ] Semua Rule di tabel AI leak, dengan fixture.
- [ ] Enam Rule LLM App untuk Python dan JS/TS; nama class/opsi framework diverifikasi ke dokumentasi resmi dan dicatat sumbernya di file Rule.
- [ ] Remediation Rule LLM App 1 menyebut alternatif sandbox konkret.
- [ ] Fixture per framework yang didukung, rentan dan aman.

**M4 — Coding Agents**

- [ ] `zwei coding-agents` menginventaris Claude Code, Codex CLI, Gemini CLI, OpenCode, Jcode, Cursor, dan extension VS Code untuk user saat ini; setiap key config diverifikasi ke dokumentasi resmi dan disimpan di `rules/coding-agents.toml`.
- [ ] Rule Sandbox, Permissions, MCP, Hooks, dan Credentials aktif, dengan fixture home palsu.
- [ ] Lethal Trifecta per Coding Agent: tiga syarat dengan sandbox dan persetujuan terbukti mati = Critical; yang tidak diketahui paling tinggi High; setiap syarat yang hilang dan isolasi menurunkan satu tingkat (fixture).
- [ ] Isi file kredensial tidak pernah dibaca (test membuktikannya); setting di SQLite dilaporkan `skipped`.
- [ ] Jalan di Linux, macOS, dan WSL; di WSL, config sisi Windows dilaporkan `skipped` dengan alasannya.
- [ ] `--shell-history` hanya melaporkan jumlah, bukan isi perintah.

**M5 — TUI dan CLI**

- [x] `zwei` tanpa argumen menjalankan Code (folder saat ini) dan Coding Agents, lalu menampilkan progress live dan tabel yang terisi selama scan; di folder yang bukan repo hanya Coding Agents yang diperiksa.
- [x] Layout sesuai bagian Desain TUI; semua keybinding bekerja; resize terminal tidak merusak layout (minimal 100×30).
- [x] Cari, menu filter (severity, confidence, passed), dan pilihan View bisa dikombinasikan; pilihan baris tetap valid (di-clamp) setelah filter berubah.
- [x] `--format text|json|md|sarif`, `-o`, `--fail-on`, `--baseline`, `--lang`, dan exit code sesuai bagian CLI.
- [ ] SARIF lolos validasi, bisa di-upload ke GitHub Code Scanning, dan berisi `partialFingerprints`. Upload ke GitHub diuji di M6.
- [x] `--baseline` hanya melaporkan Fingerprint baru; `--fail-on` hanya berlaku untuk Finding baru.
- [x] Markdown punya ringkasan eksekutif: matriks Exposure × Severity, 5 Outside Finding teratas, Hardening Score per Area, konteks yang diterapkan, dan supresi; Markdown tidak memuat Fingerprint (test).
- [x] Menu ekspor (`e`) menulis file; JSON bisa dibuka lagi dengan `zwei --report`. `x` membuka `$EDITOR`.
- [x] Panic di TUI memulihkan terminal (panic hook dari `ratatui::init`).

**M6 — Rilis v0.1**

- [ ] Workflow CI di GitHub Actions: fmt, clippy, test, `cargo audit`, `cargo deny`, dan `zwei code . --fail-on high` terhadap repo ini sendiri.
- [ ] Release berisi binary `zwei` untuk Linux musl x86\_64 dan aarch64 serta macOS x86\_64 dan aarch64; `cargo install` bekerja.
- [ ] README (English, dengan bagian Bahasa Indonesia): screenshot/GIF TUI, cara instal, daftar Rule, batasan analisis statis, pernyataan tanpa telemetri dan tanpa LLM.
- [ ] `LICENSE` (all rights reserved), dan `NOTICE` dengan atribusi gitleaks dan ThreatDefence/agentic-attack-detections.
- [ ] `zwei code .` terhadap repo ini sendiri tidak menghasilkan Finding High atau Critical yang gagal; fixture dan test disupresi lewat `.zweiignore`, dan `.gitignore` repo ini lolos Rule AI leak.
- [ ] Laporan SARIF dari CI ter-upload ke code scanning GitHub.
- [ ] Dua Rule AI leak baru (file Coding Agent di folder web, repo menjalankan perintah saat dibuka) dan Rule Crypto post-quantum, masing-masing dengan fixture rentan dan aman. Test membuktikan `crypto_lifetime = "long"` menaikkan severity satu tingkat dan tercatat di `applied_context`.

**M6W — Versi web di browser ([ADR 0011](adr/0011-versi-web-berjalan-di-browser-tanpa-upload.md))**

Demo Area Code yang berjalan 100% di tab browser. Tidak ada upload, backend, akun, atau analytics.

- [ ] `zwei-code` punya `scan_files` (murni, tanpa filesystem); walk, baca `.git`, dan cek root berada di belakang fitur Cargo `fs` (default aktif). `zwei-wasm` (`wasm-bindgen`) memanggil `scan_files` dan ter-build untuk `wasm32-unknown-unknown`.
- [ ] `web/`: TypeScript polos yang dikompilasi `tsc`, tanpa framework UI dan tanpa bundler; satu-satunya devDependency adalah `typescript`. Scan berjalan di Web Worker.
- [ ] Input: pilih folder, drag-and-drop folder, dan file `.zip`. Aturan walk sama dengan CLI (`.gitignore`, `node_modules`, biner, > 1 MiB, minified), ditambah batas total 20.000 file atau 200 MB, dihitung setelah aturan walk, dengan pesan "gunakan CLI". File `.zip` dibongkar di `zwei-wasm` dengan batas yang sama, dan zip bomb ditolak.
- [ ] Laporan: matriks Exposure × Severity, 5 Outside Finding teratas, tabel Finding yang bisa difilter, serta unduh JSON dan Markdown (generator yang sama dengan CLI). Tanpa SARIF.
- [ ] Tiga alat kecil: Tempel & cek (Rule Secrets pada teks yang ditempel), JWT inspector (decode lokal; peringatan untuk `role: service_role`, `alg: none`, dan tanpa `exp`), serta Cek Supabase/Firebase (Rule Client exposure pada migration SQL atau rules yang ditempel).
- [ ] Content-Security-Policy lewat tag meta tanpa domain luar (`default-src 'self'; connect-src 'self'; script-src 'self' 'wasm-unsafe-eval'`). Test CI gagal kalau hasil build memuat URL ke domain lain atau memuat analytics.
- [ ] Halaman English dengan toggle Bahasa Indonesia. Area drop langsung tampil; di bawahnya penjelasan "berjalan di perangkatmu, cek sendiri di tab Network", batasan analisis statis, dan tautan ke CLI untuk Coding Agents dan Host.
- [ ] Deploy statis ke GitHub Pages hanya dari `main` saat Release.

### v0.2

**M7 — Host Scanner**

- [ ] Semua Rule di tabel Area Host terimplementasi di `zwei-host`.
- [ ] Unit test parser: `/etc/passwd`, `/etc/group`, sshd\_config (first-wins, `Include` dengan glob, berhenti di `Match`, `Key=value`), `/proc/net/tcp` dan `tcp6` (termasuk IPv4-mapped), output nftables (termasuk tabel nat Docker).
- [ ] `sudo zwei-host scan` di VM Ubuntu/Debian selesai < 10 detik dan tidak ada Finding `error`.
- [ ] Tanpa sudo: Rule yang butuh root berstatus `skipped`, bukan `fail` atau `error`.
- [ ] `zwei-host scan --format jsonl | head -1` tidak panic (broken pipe ditangani).
- [ ] `zwei host` menolak binary Host Scanner yang bukan milik root atau bisa ditulis group/other, termasuk direktori induknya (test); tidak ada pencarian lewat `$PATH`.
- [ ] `R` dari mode tanpa root berhasil scan ulang dengan sudo dan kembali ke TUI tanpa artefak di layar.
- [ ] `firewall.docker_bypass` terdeteksi di testbed dengan UFW aktif dan container yang mem-publish port.
- [ ] `ssh.config` → `KexAlgorithms` dan `ssh.host_keys` diuji dengan contoh: OpenSSH < 9.0, `KexAlgorithms` tanpa algoritma PQ, dan default OpenSSH ≥ 10.0.

**M7W — `zwei code` di Windows native ([ADR 0012](adr/0012-windows-native-hanya-area-code.md))**

- [ ] Untuk repo yang sama, `zwei code` di Windows memberi Finding, Fingerprint, supresi, dan Coverage yang sama dengan Linux (test di CI Windows terhadap hasil yang tersimpan); baseline dari satu platform berlaku di platform lain.
- [ ] Symlink, junction, dan link buatan WSL tidak pernah diikuti, juga kalau ditukar di antara pengecekan dan pembukaan file (test).
- [ ] File yang isinya hanya ada di cloud tidak dibaca dan tercatat di Coverage.
- [ ] TUI, ekspor, `x`, `--report`, `--baseline`, `-o`, dan `--fail-on` bekerja; `zwei coding-agents` dan `zwei host` berhenti dengan exit code 2 dan pesan yang jelas.
- [ ] CI menjalankan test `zwei-core`, `zwei-code`, dan `zwei-tui` di Windows pada setiap push ke `dev` dan `main`.
- [ ] Release berisi `zwei-<tag>-x86_64-pc-windows-msvc.zip` yang jalan tanpa Visual C++ Redistributable, tercantum di `SHA256SUMS`, dan punya attestation. README menyebut cakupan Windows dan peringatan SmartScreen.

**M7A — Satu perintah untuk semua Area**

Dirilis sebagai v0.2.7. Tanpa jaringan dan tanpa Rule baru.

- [ ] `zwei` memindai Code, Coding Agents, dan Host sesuai "Host di dalam `zwei`", dengan satu progress dan satu Report. Di macOS, WSL, dan Windows hasilnya sama dengan v0.2.6.
- [ ] `sudo` tidak pernah dipanggil tanpa `R` (test dengan `sudo` palsu); `--no-host` mengeluarkan Host.
- [ ] Host Scanner yang belum terpasang, ditolak, atau gagal ditangani seperti di poin 4, tanpa menghilangkan hasil Area lain (test).
- [ ] `install.sh` menerima `--host`: `zwei-host` dari arsip yang sama dipasang ke `/usr/local/bin` milik root, dan sudo hanya dipakai untuk langkah itu, setelah hash cocok. Tanpa `--host`, sudo tidak pernah dipanggil.
- [ ] README dan CHANGELOG menyebut bahwa `zwei --fail-on` ikut menghitung Finding Host kalau `zwei-host` terpasang. `zwei code` tidak berubah.
- [ ] Diuji di VM Ubuntu dengan `zwei-host` terpasang: `zwei`, lalu `R`.

**M7B — Rule offline ([ADR 0014](adr/0014-rule-offline-dulu-llm-setelah-sisi-menyerang.md))**

Dirilis sebagai v0.2.8. Tanpa jaringan, tanpa crate baru, dan tanpa perubahan format Report.

- [ ] `.gitignore` hanya diperiksa di root repo git, dan riwayat Coding Agent hanya gagal kalau ada jejaknya. Folder tanpa git tidak mendapat Finding ini (test).
- [ ] Semua Rule di tabel Supply chain, dan Rule bertanda M7B di tabel Kategori, dengan fixture rentan dan aman, CWE, Exposure, serta teks en dan id.
- [ ] Semua Rule jalan di `zwei`, `zwei code`, dan versi web, dengan hasil yang sama di Windows.
- [ ] Workflow `ci.yml`, `release.yml`, dan `pages.yml` di repo ini sendiri tidak menghasilkan Finding High (test).
- [ ] Uji lapangan: proyek nyata milik sendiri dipindai sebelum dan sesudah. Setiap Finding baru dengan severity Medium ke atas dinilai benar atau salah, dan yang salah diperbaiki. Hasilnya ditulis di PR rilis tanpa nama proyek.

**M7P — Jalur serangan dan perbandingan Report ([ADR 0013](adr/0013-jalur-serangan-tanpa-jaringan-lebih-dulu.md))**

Dirilis sebagai v0.3.0. Tanpa jaringan. Dua Rule Config susulan M7B, `config.default_credentials` dan `config.compose_auth_disabled`, ikut di rilis ini.

- [ ] Syarat sebelum kode: uji lapangan M7B selesai, dan Finding yang salah sudah diperbaiki.
- [ ] Enam jenis Attack Path di `rules/attack-paths.toml`, masing-masing dengan lima bagian yang tetap, fixture yang harus dan yang tidak boleh memicu, teks en dan id, serta teknik MITRE ATT&CK yang diverifikasi ke sumber resmi.
- [ ] `zwei`, `zwei code`, `zwei coding-agents`, dan `zwei host` menampilkan Attack Path dari Area yang mereka pindai; `zwei paths` menggabungkan beberapa Report JSON.
- [ ] Hubungan repo dan host membawa Assumption dan menurunkan confidence; `runs_this_repo` mengoreksinya dan tercatat di `applied_context` (test).
- [ ] Severity, exit code, `--fail-on`, dan SARIF sama dengan dan tanpa Attack Path (test).
- [ ] `zwei diff` membedakan closed, open, new, dan unknown; setiap penyebab unknown punya fixture.
- [ ] `REPORT_VERSION` 3 mencatat pemakaian `--baseline` dan Assumption pada Attack Path. Laporan versi 1 dan 2 tetap bisa dibuka, dan `zwei diff` memberi tahu kalau Report lama tidak mencatat pemakaian `--baseline`.
- [ ] "Pertanyaan untuk pemilik" di teks, Markdown, dan TUI.
- [ ] Baris "Attack paths" di TUI, dan 5 jalur teratas di Markdown tanpa Fingerprint.
- [ ] Demo: satu repo contoh dengan secret palsu, dari jalur yang terbentuk sampai `zwei diff` menyatakannya closed.

**M8 — Mode SSH**

- [ ] `zwei host --ssh user@server` menjalankan Host Scanner yang sudah terpasang lewat `/usr/bin/ssh`, dengan Finding tampil live.
- [ ] Prompt password sudo diteruskan sebelum TUI masuk alternate screen; `--no-sudo` jalan tanpa root.
- [ ] Tidak ada file yang ditulis ke server (tidak ada `scp`/`sftp`/upload di kode).
- [ ] Host Scanner belum terpasang → pesan jelas dengan cara memasangnya.
- [ ] `[context.host."<nama>"] cloud_firewall` mengubah Exposure dan tercatat di laporan.

**M9 — Web pasif ([ADR 0015](adr/0015-web-scanner-program-terpisah.md))**

Dirilis sebagai v0.4.0 untuk Linux dan macOS.

- [ ] `zwei-web` ter-build statis untuk Linux x86\_64 dan aarch64, lisensi crate-nya lolos `cargo deny`, dan `zwei` terbukti tanpa crate jaringan (test).
- [ ] `zwei web init` dan `verify`; domain publik tanpa token yang benar hanya menerima permintaan ke file token (test dari catatan server uji).
- [ ] Rate limit, berhenti otomatis saat 429/5xx, audit log JSONL, IP tetap, dan batas ukuran berfungsi, dan tidak ada opsi untuk mematikannya.
- [ ] Semua pemeriksaan pasif bertanda M9 di tabel Area Web, masing-masing dengan server uji rentan dan aman di `127.0.0.1`, termasuk soft-404 dan bundle JS yang diminify.
- [ ] Tidak ada request ke project BaaS (test).
- [ ] Pemeriksaan `X25519MLKEM768` diuji terhadap server yang mendukung dan yang tidak.
- [ ] Isi secret tidak muncul di Report, audit log, atau pesan error (test).
- [ ] `zwei web` menampilkan hasilnya di TUI, teks, Markdown, dan JSON; `zwei paths` dan `zwei diff` menerimanya, dan `zwei diff` tidak menyebut Closed untuk path yang tidak sempat diperiksa.
- [ ] `install.sh` memasang `zwei` dan `zwei-web` bersama. `zwei` tanpa subcommand memberi hasil yang sama dengan v0.3.1.
- [ ] README menyatakan bahwa memindai sistem orang lain tanpa izin bisa melanggar hukum.
- [ ] Uji lapangan ke satu aplikasi milik sendiri sebelum rilis.

**M7T — Jejak peretasan di host ([ADR 0016](adr/0016-host-scanner-mencari-jejak-peretasan.md))**

Dikerjakan setelah M9 dan dirilis sebagai v0.5.0.

- [ ] Delapan Rule `traces`, masing-masing dengan fixture rentan dan aman, dan satu fixture aman untuk setiap hal di daftar "Bukan Finding gagal".
- [ ] `REPORT_VERSION` 4 dengan kategori Traces. Laporan versi 1–3 tetap bisa dibuka.
- [ ] Hardening Score host yang sama tidak berubah dengan dan tanpa grup `traces` (test).
- [ ] Password FAKE di baris cron, service, dan file shell tidak muncul di format laporan mana pun (test).
- [ ] Daftar paket yang hilang atau rusak menghasilkan `skipped`, bukan Finding (test).
- [ ] Tidak ada file yang ditulis dan tidak ada perintah eksternal baru (test).
- [ ] `zwei diff` menampilkan kunci SSH dan service yang ditambahkan di antara dua scan, dan unknown kalau salah satu scan tidak bisa membacanya.
- [ ] Teks Report tidak pernah menyatakan host aman atau bersih, dalam English maupun Indonesian (test).
- [ ] Diuji di VM Ubuntu yang baru dipasang: tidak ada Finding gagal dari grup `traces`. Setelah jejak contoh yang tidak berbahaya ditanam, semuanya terdeteksi.

**M10 — Cost di kode dan Coding Agents sisi Windows**

- [ ] Rule kategori Cost untuk Durable Objects, Queues, Worker rekursif, cron, pemanggilan LLM, dan IaC, masing-masing dengan fixture rentan dan aman (termasuk contoh yang meniru kasus loop alarm dan loop queue).
- [ ] Key konfigurasi `wrangler.toml`/`wrangler.jsonc` dan Terraform diverifikasi ke dokumentasi resmi.
- [ ] Di WSL, config Coding Agent sisi Windows (`/mnt/c/Users/*/`) diperiksa dengan `safe_read`.
- [ ] Kunci SSH RSA milik developer dilaporkan Info dari file `.pub` atau nama file, tanpa membaca kunci privat (test).

### v0.3

**M11 — Code lanjutan**

- [ ] Sisa Rule Auth & session, Crypto, Injection, dan Supply chain yang belum masuk M7B aktif, dengan fixture untuk Express, Next.js, SvelteKit, dan minimal satu backend Python atau Go.
- [ ] Parser lockfile npm, pnpm, yarn, Cargo; dump OSV offline per ekosistem dengan update bertahap; `--online` opsional.
- [ ] Analisis AST lewat `tree-sitter` untuk JS/TS dan Python menggantikan regex di Rule yang paling banyak false positive.
- [ ] Rule kesiapan post-quantum di kategori Crypto, dengan fixture config TLS untuk Go, Node, dan Python.

**M12 — Semua user dan Lethal Trifecta Agentic App**

- [ ] Host Scanner sebagai root memeriksa Coding Agents semua user (`--only coding-agents`) dengan `safe_read`.
- [ ] Lethal Trifecta untuk Agentic App berbasis AST, dengan fixture yang harus dan tidak boleh memicu.

**M13 — Cloud Account**

- [ ] Pemeriksaan budget alert dan spend limit untuk minimal Cloudflare, AWS, dan satu provider LLM, hanya dengan `--online` dan token read-only dari environment variable.
- [ ] Test membuktikan tidak ada request tulis; token tidak pernah masuk laporan.

**M14 — Jalur serangan lanjutan dan laporan HTML**

Sebagian sudah dikerjakan di M7P. Yang tersisa di sini: korelasi dengan Web, korelasi secret lewat hash, dan laporan HTML.

- [ ] `rules/attack-paths.toml` dengan aturan korelasi Code + Coding Agents + Host + Web; korelasi secret lewat hash, bukan nilai, dan hanya untuk secret berentropi tinggi.
- [ ] `zwei paths` menggabungkan beberapa laporan JSON dan menghasilkan `AttackPath` dengan MITRE ATT&CK, skor, confidence, dan "putus di sini".
- [ ] Fixture: kombinasi Finding yang harus membentuk jalur, dan kombinasi yang tidak boleh.
- [ ] Tab "Attack paths" di TUI dan 5 jalur teratas di ringkasan eksekutif.
- [ ] Kalkulator CVSS v3.1 base dengan unit test terhadap contoh dari spesifikasi FIRST; ekspor HTML satu file tanpa resource eksternal.

### v0.4

**M15 — Web aktif dan API auditor**

- [ ] Adapter nmap, nuclei (tanpa tag `dos`/`intrusive`/`fuzz`), dan testssl.sh menghasilkan `Finding` dengan CWE; tool tidak terpasang = `skipped`.
- [ ] Import OpenAPI 3 dan Postman; token dari environment variable.
- [ ] Pemeriksaan tanpa auth, BOLA/IDOR, BFLA, JWT, dan field sensitif terhadap API test lokal yang sengaja rentan.
- [ ] Metode tulis dan uji rate limit hanya jalan ke target `staging` dengan `--allow-write` (test membuktikan penolakannya).

**M16 — Verifikasi aman, BaaS, dan LLM App dinamis**

- [ ] Verifikasi aman untuk `.git`, `.env`, Redis/Memcached/Elasticsearch, dan storage publik; test membuktikan tidak ada data yang dibaca atau disimpan.
- [ ] Probe BaaS hanya setelah token verifikasi ditemukan di dalam project, dan hanya menghitung baris (test).
- [ ] Prompt injection tidak berbahaya ke LLM App di server uji lokal, hanya ke target `staging`.

**M17 — `zwei attack` dan Probe aktif**

- [ ] `zwei attack` menjalankan urutan lengkap hanya ke target `staging`; Probe aktif hanya dengan `--active-probes` (test membuktikan penolakannya).
- [ ] Probe XSS, SQL injection, bypass auth, open redirect, dan path traversal diuji terhadap server uji lokal, berhenti di deteksi.
- [ ] Jalur yang belum bisa dibuktikan dengan aman ditandai "perlu pentest manual".

**Setelah v0.4 (ide lanjutan):** monitoring live per proses dengan eBPF (`aya`), file integrity monitor dengan fanotify, Rule paket yang perlu diupdate, profil CIS Benchmark, web dashboard yang menerima laporan JSON dari banyak server, inventaris kripto dalam format CBOM, dan fitur penjelasan opsional dengan LLM milik user ([ADR 0008](adr/0008-tidak-ada-llm-di-dalam-zweihander.md)).

## Perlu diverifikasi

Tidak ada pertanyaan desain yang masih terbuka. Fakta berikut harus dicek ke sumber resmi sebelum Rule terkait ditulis: tautan insiden Oktober–November 2026; nama class dan opsi framework LLM App; key config Coding Agent; ID teknik MITRE ATT&CK untuk Attack Path; key `wrangler.toml`/`wrangler.jsonc` dan Terraform; API dan scope token read-only provider untuk Cloud Account; perilaku hitung baris PostgREST untuk Probe BaaS; versi minimum OpenSSL, Go, dan Node yang menyalakan `X25519MLKEM768` secara default.

## Tips sesi Claude Code

Aturan kerja ada di `AGENTS.md`, dan `CLAUDE.md` mengimpornya. Mulai sesi dengan prompt seperti: *"Baca docs/SPEC.md, GLOSSARY.md, dan docs/adr/, lalu kerjakan M1."*

- Minta Claude Code membuat test parser dulu dari contoh nyata: file config Coding Agent milikmu (dengan secret diganti), lalu untuk v0.2 output `cat /proc/net/tcp`, `sshd -T`, dan `nft -j list ruleset` dari VPS.
- Untuk M5, minta ia memverifikasi API `ratatui` 0.30 di docs.rs. Beberapa nama berubah antar versi (misalnya `row_highlight_style` di `Table`).
- Uji Host Scanner sebagai root di VM atau container sekali pakai, jangan langsung di server production.
