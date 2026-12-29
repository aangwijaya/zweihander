# Changelog

Satu bagian per merge ke `main`: versi, tanggal, lalu poin singkat. Yang terbaru di atas.

## 0.3.1
2026-12-29
- TUI memakai palet Steel (biru baja) menggantikan merah: penunjuk baris, panel yang fokus, label Critical, dan baris kode yang cocok di Detail. Tata letak, tombol, dan isi laporan tidak berubah
- Label Critical memakai huruf gelap tebal di latar biru muda, juga di baris yang dipilih. Sebelumnya latarnya hilang saat barisnya dipilih
- Hardening Score di bawah 50 kini oranye, bukan merah
- Rule, severity, Fingerprint, dan format Report sama dengan 0.3.0, jadi baseline lama tetap berlaku

## 0.3.0
2026-12-28
- Attack Path: Finding yang saling menyambung kini dirangkai menjadi jalur serangan, tanpa jaringan dan tanpa LLM. Enam jenisnya: secret di repo ke akun provider, password database ke isi database, konten yang dibaca Coding Agent ke kredensial, repo yang dibuka ke mesin, Docker API ke root, dan kontributor luar ke secret CI. Setiap jalur menyebut penyerang, langkah dengan teknik MITRE ATT&CK, kontrol yang hilang, dampak, dan langkah termurah untuk memutusnya
- Jalur tampil di `zwei`, `zwei code`, `zwei coding-agents`, dan `zwei host`, dalam teks, Markdown, JSON, dan TUI (baris `4 Attack paths`). Severity, exit code, `--fail-on`, dan SARIF tidak dipengaruhi jalur
- "Pertanyaan untuk pemilik": setiap Assumption ditulis satu kali beserta jumlah Finding yang bergantung padanya; di TUI ada di `?`. Kaitan repo dan server dijawab lewat `[context.host."<hostname>"] runs_this_repo` di `zwei.toml`
- `zwei paths FILE...` menggabungkan beberapa Report JSON, misalnya dari laptop dan server, dan merangkai jalurnya lagi
- `zwei diff OLD NEW` membandingkan dua Report JSON dan menandai Finding serta Attack Path sebagai `new`, `open`, `unknown`, atau `closed`. `closed` hanya kalau scan baru memeriksa bagian itu; selain itu `unknown` beserta alasannya
- CI: ada dua Rule Config baru dengan severity High, jadi `zwei --fail-on high` bisa gagal di repo yang sebelumnya lulus: password default atau contoh dokumentasi untuk database, antrean, penyimpanan objek, dan dashboard, serta autentikasi yang dimatikan (`trust` di PostgreSQL, password kosong di MySQL dan MariaDB, `xpack.security.enabled=false` di Elasticsearch). Nilai default di `${VAR:-...}` ikut dibaca
- Report JSON kini versi 3. Report versi 1 dan 2 tetap bisa dibuka, dan Fingerprint tidak berubah, jadi baseline lama tetap berlaku. `zwei` 0.2.8 ke bawah menolak Report versi 3, termasuk dari `zwei-host` 0.3.0, jadi perbarui `zwei` sebelum atau bersama `zwei-host`

## 0.2.8
2026-12-27
- CI: ada 24 Rule baru untuk kode, dan yang High bisa membuat `zwei --fail-on high` gagal di repo yang sebelumnya lulus. Fingerprint Finding lama tidak berubah, jadi baseline lama tetap berlaku
- Supply chain, GitHub Actions: checkout kode PR di workflow yang memegang secret (High), teks bebas dari PR atau issue di dalam `run:` atau `script:` (High, Medium kalau hanya `pull_request` atau `push`), dan action pihak ketiga yang tidak dipatok ke SHA penuh (Low, satu Finding per repo)
- Supply chain, dependency: sumber dari URL git atau tarball tanpa SHA penuh di `package.json` dan `requirements*.txt` (Medium), `package.json` tanpa lockfile (Low), serta `npm install`, `yarn install`, dan sejenisnya tanpa lockfile beku di CI dan Dockerfile (Low)
- Auth: JWT dengan algoritma `none`, CORS semua origin bersama cookie, serta secret `express-session` dan Django `SECRET_KEY` di kode (High); pemeriksaan JWT yang dimatikan, serta cookie session atau token dengan `httpOnly` yang dimatikan (Medium)
- Injection: perintah shell dan query SQL yang disusun dari string dengan variabel (High)
- Crypto: verifikasi TLS yang dimatikan, serta `Math.random()` atau `random` untuk token, OTP, atau ID (Medium)
- Config: docker-compose dengan `privileged`, socket Docker, atau capability berbahaya di `cap_add`, dan Spring Actuator yang terbuka (High); debugger Flask (Medium); `ALLOWED_HOSTS` Django untuk semua host (Low). Mode debug di dalam folder `settings/` kini ditemukan di folder mana pun
- AI lokal: port Ollama 11434 yang dipublikasikan ke semua interface dan `WEBUI_AUTH` yang dimatikan di Open WebUI (High). Host Scanner kini mengenali Ollama yang listen di alamat non-loopback
- AI leak: `.gitignore` hanya diperiksa di root repo git, dan riwayat Coding Agent hanya gagal kalau repo punya jejaknya; selain itu statusnya `info`
- Keamanan laporan: password di URL (`scheme://user:password@host`), token di URL dependency, nilai cookie session yang ditulis di kode, dan password setelah flag pendek perintah yang dikenal (`mysql -p`, `curl -u`) kini disamarkan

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
