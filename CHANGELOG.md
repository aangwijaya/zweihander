# Changelog

Satu bagian per merge ke `main`: versi, tanggal, lalu poin singkat. Yang terbaru di atas.

## Unreleased
- AI leak: `ai_leak.gitignore_env` dan `ai_leak.gitignore_agent_history` hanya berjalan di root repo git; folder tanpa `.git` dan subfolder repo tidak lagi mendapat Finding. Riwayat Coding Agent berstatus `info` kalau repo tidak punya jejak aider atau SpecStory, dan gagal Medium kalau ada. Di web, root dengan `.git` atau `.gitignore` dianggap repo
- Supply chain: workflow GitHub Actions di `.github/workflows/*.yml` dan `*.yaml` kini diperiksa tanpa crate YAML. Tiga Rule baru: `supply_chain.workflow_untrusted_checkout` (High) untuk checkout kode PR di workflow dengan `pull_request_target`, `workflow_run`, atau `issue_comment`, `supply_chain.workflow_script_injection` (High, Medium untuk `pull_request`/`push` saja) untuk teks bebas di `${{ }}` dalam `run:` atau `script:`, dan `supply_chain.action_not_pinned` (Low, satu Finding per repo) untuk action pihak ketiga yang tidak dipatok ke SHA penuh. Nilai lewat `env:` tetap aman, dan hasil CRLF sama dengan LF
- Supply chain: `supply_chain.dependency_from_url` (Medium, CWE-829) menandai dependency dari URL git atau tarball tanpa SHA commit penuh di `package.json` dan `requirements*.txt`, dan `supply_chain.lockfile_missing` (Low, CWE-1357) menandai `package.json` ber-dependency tanpa lockfile di folder itu atau di atasnya. Lockfile yang dilewati walk tetap dihitung hadir, walk yang kena limit tidak melaporkan lockfile hilang, dan token di URL disamarkan dari evidence

## 0.2.7
2026-12-26
- `zwei` kini juga memindai Host kalau `zwei-host` terpasang (Linux, bukan WSL), dalam satu Report dan satu progres dengan Code dan Coding Agents. Tanpa root dan tanpa pernah memanggil `sudo`; di TUI, `R` memindai ulang dengan root. `--no-host` mengeluarkan Host
- CI: `zwei --fail-on` ikut menghitung Finding Host kalau `zwei-host` terpasang, jadi exit code bisa berubah; pakai `--no-host` untuk hasil seperti sebelumnya. `zwei code` tidak berubah
- `zwei-host` yang belum terpasang hanya memberi satu baris cara memasangnya. Kalau ditolak atau gagal, Area lain tetap dilaporkan, alasannya ditampilkan, dan exit code-nya 3
- `install.sh --host` ikut memasang Host Scanner sebagai `/usr/local/bin/zwei-host` milik `root:root` dengan mode 0755. `sudo` hanya dipakai untuk langkah itu setelah hash cocok dan `zwei` terpasang; tanpa `--host` tidak pernah dipanggil, dan kalau `sudo` tidak ada atau ditolak, `zwei` tetap terpasang dan perintah untuk mengulangnya ditampilkan

## 0.2.6
2026-12-25
- Instalasi satu baris: `install.sh` untuk Linux (x86\_64 dan aarch64) dan `install.ps1` untuk Windows ada di setiap Release. Tanpa sudo atau admin, hash dicek sebelum dipasang, dan `zwei-host` tidak ikut dipasang

## 0.2.5
2026-12-25
- Windows: `zwei.exe` untuk x86\_64 di halaman Release, tanpa instalasi dan tanpa Visual C++ Runtime. Cakupannya `zwei code`, TUI, semua format laporan, `--report`, `--baseline`, dan `--fail-on`; `zwei coding-agents` dan `zwei host` tetap lewat WSL. Finding dan Fingerprint sama dengan di Linux, jadi satu baseline berlaku di keduanya. `zwei.exe` belum bertanda tangan digital, jadi SmartScreen bisa memberi peringatan
- `zwei code` dan web: file dengan akhir baris CRLF kini memberi hasil yang sama dengan LF. Sebelumnya sebagian Finding terlewat, misalnya port database di `docker-compose.yml`
- Baseline: Fingerprint untuk isi lebih dari satu baris (private key, `USER` yang disambung di Dockerfile) di file CRLF berubah satu kali, jadi baseline untuk file seperti itu perlu dibuat ulang
- Host: di Ubuntu 24.04, `firewall.docker_bypass` kini menampilkan alamat dan port tujuan container, dan menyebut layanan yang biasa memakai port itu
- TUI: progres scan Host dihitung untuk Host, bukan untuk Coding Agents

## 0.2.4
2026-12-24
- Report: setiap scan kode kini mencatat Coverage (`complete`, `partial`, atau `unknown`) dengan jumlah file yang dilewati per alasan dan paling banyak 20 nama file; tampil di teks, JSON, Markdown, TUI, dan web. File teks di atas 1 MiB, tidak terbaca, atau bukan UTF-8 membuat scan `partial`; exit code tidak berubah
- Report versi 2: laporan lama tetap bisa dibuka dan dipakai sebagai baseline, tetapi `zwei` 0.2.3 ke bawah menolak laporan baru
- Coding Agents: Lethal Trifecta menjadi Critical hanya kalau sandbox dan persetujuan terbukti mati; kalau salah satunya tidak diketahui (misalnya config rusak), paling tinggi High dengan confidence Low, jadi `--fail-on critical` tidak lagi gagal karenanya
- Host: layanan yang terbuka dinilai dari proses pemilik port, bukan nomor port saja. Critical hanya untuk Docker API tanpa verifikasi TLS, layanan lain yang dikenali High, port tanpa pemilik yang diketahui Medium, dan program lain di port itu tidak dilaporkan; `firewall.docker_bypass` selalu High
- Host: tabel socket yang rusak atau hilang dilaporkan sebagai dilewati, bukan lulus
- Host: password kosong yang bisa dipakai lewat SSH tidak lagi dinilai lokal kalau `ListenAddress`, file `Include`, atau tabel socket tidak bisa dipastikan
- `zwei code`: setiap nama hard link diperiksa sebagai file sendiri, jadi nama kedua tidak lagi menyembunyikan Finding
- Web: `[context]` di `zwei.toml` kini diterapkan dan ditampilkan; file yang salah atau tidak terbaca menghentikan scan dengan pesan, seperti di CLI
- Web: folder dan `.zip` kini melaporkan perintah yang jalan saat repo dibuka walaupun filenya di-gitignore, dan repo git bersarang tidak ikut dipindai
- Web: satu file yang tidak bisa dibaca tidak lagi menghentikan scan folder

## 0.2.3
2026-12-23
- Keamanan laporan: cuplikan kode di JSON dan Markdown kini menyamarkan nilai di bawah key sensitif (`API_TOKEN`, `POSTGRES_PASSWORD`), juga kalau nilainya terpisah dari key, misalnya setelah `--password`, di baris berikutnya, atau di pasangan `name`/`value`
- Client exposure: variabel publik bernama rahasia dan `service_role` Supabase menjadi Critical hanya kalau ada nilai kredensial; rujukan tanpa nilai kini Low lewat dua Rule baru (`client_exposure.public_env_secret_reference`, `client_exposure.supabase_service_role_reference`), dan penyebutan di teks tidak dilaporkan
- Client exposure: RLS Supabase dinilai per tabel dari status akhir semua migration, termasuk di monorepo; tabel yang berakhir tanpa RLS High, status yang tidak bisa dipastikan Medium, dan jeda antar-migration Info (`client_exposure.supabase_rls_enabled_later`)
- Client exposure: aturan Firebase di dalam komentar tidak lagi dilaporkan
- AI leak: metadata seperti `TOKEN_TYPE` tidak lagi dianggap token di config MCP, dan token yang diawali simbol kini terdeteksi
- AI leak: file kredensial Coding Agent di folder web menjadi Critical hanya kalau berisi token; selain itu High (`ai_leak.agent_credentials_file_in_web_root`)
- AI leak: pesan log biasa seperti `console.log("Authorization failed")` tidak lagi dilaporkan
- Secrets: nilai placeholder dibuang di empat Rule (kunci Cloudflare, private key, contoh env, dan header curl)
- Config: `USER root` di Dockerfile dinilai dari `USER` terakhir di stage terakhir
- `zwei code`: repo git bersarang tidak ikut dipindai dan dicatat sebagai dilewati
- Baseline: Finding RLS mendapat Fingerprint baru, dan sebagian Finding client pindah ke Rule baru, jadi baseline lama perlu dibuat ulang

## 0.2.2
2026-12-19
- TUI: tabel Findings dan panel Detail mengikuti demo web, dengan ringkasan severity monokrom dan peringatan hak akses tetap berwarna.
- TUI: tab pada cuplikan kode tidak lagi menyebabkan crash saat teks panjang dibungkus ke baris berikutnya.
- TUI: View, Findings, dan Detail tampil sejajar mulai 120 kolom, dengan nomor baris, penanda merah, dan pintasan sesuai fokus.
- Brand: logo di README memakai wordmark baru dengan aksen merah, dan rekaman demo TUI diperbarui.

## 0.2.1
2026-12-18
- Secrets: URL database ke host loopback (`localhost`, `127.x`, `[::1]`, `0.0.0.0`, `host.docker.internal`) kini Rule baru `secrets.database_url_password_local` dengan severity Low, juga di `.env.sample` dan file test; host lain tetap Critical
- Secrets: `go.sum` tidak lagi diperiksa Rule secret, dan kunci Supabase `sb_publishable_` tidak lagi dilaporkan (`sb_secret_` tetap)
- Client exposure: policy Supabase `for select to authenticated using (true)` menjadi Medium; policy tanpa klausa `TO` (berarti PUBLIC) kini terdeteksi sebagai High
- Fingerprint `secrets.database_url_password` kini dihitung dari URL lengkap, jadi entri baseline v0.2.0 untuk Rule ini perlu dibuat ulang

## 0.2.0
2026-12-18
- Host Scanner `zwei-host` (binary statis, read-only, tanpa jaringan): Rule untuk akun, SSH (termasuk key exchange post-quantum), file setuid, listener jaringan, sysctl, firewall dan bypass port Docker, serta file secret yang bisa dibaca user lain
- `zwei host`: menjalankan Host Scanner lokal hanya dari path milik root, dengan sudo; `R` (Shift+R) scan ulang sebagai root
- `zwei-host` ikut di archive rilis Linux musl x86\_64 dan aarch64; diuji di VM Ubuntu 24.04 (scan 0,98 detik)
- `firewall.docker_bypass` membaca aturan DNAT Docker dari `nft -j`, termasuk format iptables-nft di Ubuntu 24.04
- CI: cache, cargo-deny/cargo-audit prebuilt, dan job paralel (sekitar 6 menit, dari 14,5)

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
