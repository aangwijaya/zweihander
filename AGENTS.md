# AGENTS.md — Zweihander

Aturan kerja untuk setiap Coding Agent di repo ini. OpenCode membaca file ini langsung, dan Claude Code membacanya lewat `CLAUDE.md` yang mengimpornya. Jadi hanya ada satu sumber aturan.

Spesifikasi lengkap: docs/SPEC.md. Itu sumber kebenaran; tanyakan dulu sebelum menyimpang.
Sebelum bekerja, baca GLOSSARY.md (istilah) dan docs/adr/ (keputusan dan alasannya). Pakai istilah dari GLOSSARY.md persis di kode, komentar, dan dokumen. Jangan pakai kata "agent" tanpa keterangan: yang ada hanya Coding Agent, Agentic App, Host Scanner, dan Web Scanner.

## Aturan
- Kerjakan per milestone sesuai bagian "Rilis dan milestone" di SPEC. Selesaikan acceptance criteria-nya sebelum lanjut. Jangan mulai v0.2 sebelum v0.1 dipakai di lingkungan nyata.
- Jalur portofolio sedang aktif (ADR 0010, ADR 0011, ADR 0012, ADR 0013, ADR 0014, ADR 0015, ADR 0016): kerjakan hanya M1–M6, M6W (versi web), M7, M7W (Windows native, hanya Area Code), M7A (satu perintah `zwei` untuk semua Area), M7B (Rule offline), M7P (jalur serangan tanpa jaringan), M9 (web pasif), lalu M7T (jejak peretasan di host), dengan pemangkasan di tabel "Jalur portofolio" di SPEC. Jangan kerjakan item di kolom Ditunda, M8, atau M10–M17 tanpa persetujuan user.
- Setiap milestone: cargo fmt --check, cargo clippy --all-targets -- -D warnings, cargo test.
- #![forbid(unsafe_code)] di semua crate (dicek oleh `workspace_policy.rs`).
- Tidak ada jaringan kecuali diminta user: tanpa telemetri, tanpa cek update (ADR 0007).
- Tidak ada LLM di dalam Zweihander (ADR 0008).
- Read-only terhadap semua Target; tidak pernah menulis ke server yang diaudit (ADR 0006).
- Perintah eksternal: path tetap, env_clear, argumen dari data terstruktur, tanpa shell.
- Test yang membuktikan acceptance criteria ditulis sebagai integration test di crates/<crate>/tests/<nama>.rs, lewat API publik crate, dengan input di crates/<crate>/tests/fixtures/. Unit test di dalam src/ boleh sebagai tambahan, tetapi tidak dihitung sebagai bukti (lihat "Cara kerja").
- Parser (passwd, sshd_config, /proc/net, nft, config Coding Agent, lockfile, output nmap/nuclei) wajib punya test dengan input contoh di tests/fixtures. Ekspos parser lewat modul publik supaya bisa diuji dari crates/<crate>/tests/.
- Jangan pernah menaruh hash password, isi kunci, atau secret utuh di evidence/laporan; selalu mask.
- Setiap Rule wajib punya CWE, Exposure default, dan teks en + id. CVSS selalu berlabel estimasi.
- Exposure yang tidak pasti memakai kemungkinan paling terbuka + Assumption, dan confidence turun satu tingkat.
- Setiap Rule baru = satu fixture rentan + satu fixture aman di crates/<crate>/tests/fixtures. Nilai berbentuk secret di fixture wajib memuat EXAMPLE atau FAKE (mis. ghp_EXAMPLE...); nilai lain ditolak Gate, dan kunci asli tidak pernah boleh masuk.
- Perubahan format Report/ScanEvent = naikkan REPORT_VERSION. Perubahan cara menghitung Fingerprint = naikkan versinya (zwei-fp-v1).
- Fingerprint secret berentropi rendah memakai versi termask + panjang; Markdown/HTML tidak memuat Fingerprint (ADR 0009).
- Rule post-quantum: remediation selalu hybrid (X25519MLKEM768 / mlkem768x25519-sha256) lewat upgrade atau default library, tidak pernah PQ murni atau kripto buatan sendiri. Key exchange non-PQ = Low; sertifikat/kunci RSA atau ECDSA = Info.

## Host Scanner (zwei-host)
- Read-only dan tanpa jaringan.
- Dependency hanya zwei-core, zwei-coding-agent, serde, serde_json, toml. Crate baru harus disetujui (dicek oleh `workspace_policy.rs` terhadap `policy/dependencies.toml`).
- zwei menjalankan zwei-host lewat sudo hanya dari path tetap yang dimiliki root dan tidak writable group/other, termasuk semua direktori induknya. Tidak ada $PATH lookup dan tidak ada flag/env untuk melewatinya. Untuk development: sudo install -o root -m 0755 target/release/zwei-host /usr/local/bin/.
- Baca file milik user lain sebagai root hanya lewat safe_read (lstat → open → fstat, bandingkan (dev, ino), cek owner).
- Jangan ikuti symlink saat walk; tetap di device yang sama; batasi jumlah entri.
- Trace (grup `traces`) adalah petunjuk: teks tidak pernah menyebut host aman atau bersih. Baris perintah dari cron, service, dan file shell serta komentar kunci SSH tidak pernah masuk evidence; tulis path, nomor baris, dan nama polanya saja (ADR 0016).

## Code (zwei-code)
- Repo yang dipindai = tidak tepercaya. Jangan eksekusi script, hooks, build, atau binary git di dalamnya; baca git lewat gix.
- Jalan sebagai user biasa; tolak root kecuali --allow-root.
- Rule secret di-port dari gitleaks (MIT) dengan atribusi di rules/NOTICE-gitleaks (ADR 0004).
- Nama class/opsi framework LLM App diverifikasi ke dokumentasi resmi sebelum Rule ditulis; catat sumbernya di file Rule.
- Jaringan hanya untuk OSV dan hanya dengan --online atau update-db.

## Coding Agents (zwei-coding-agent)
- Hanya baca file config yang dikenal (rules/coding-agents.toml, setiap key diverifikasi ke dokumentasi resmi tool).
- File kredensial hanya dicek ada/tidaknya dan permission-nya; isinya tidak pernah dibaca.
- Setting yang tersimpan di SQLite = skipped, jangan ditebak.

## Web Scanner (zwei-web)
- Program terpisah: crate jaringan hanya boleh ada di zwei-web, tidak pernah di zwei (ADR 0015, dicek oleh `workspace_policy.rs`). `zwei web` hanya menjalankan zwei-web di folder yang sama dan dengan versi yang sama.
- Tidak ada request ke Target sebelum Scope dimuat dan domain publik menjadi Verified Target, kecuali ke file token `/.well-known/zwei-verify.txt`.
- Rate limit, circuit breaker, dan audit log tidak boleh bisa dimatikan.
- Tidak ada request ke project BaaS tanpa token verifikasi di dalam project itu (ADR 0005).
- Test hanya terhadap server uji Rust di 127.0.0.1 (crates/zwei-web/tests/lab/), tidak pernah ke situs publik.
- Tanpa eksploitasi, brute-force login, atau DoS. Metode tulis hanya ke target staging dengan --allow-write.
- Token API dari environment variable, tidak pernah dari argumen CLI atau ditulis ke laporan.
- Jalur serangan hanya dari aturan di rules/attack-paths.toml. Probe aktif hanya ke target staging dengan --active-probes; tanpa reverse shell, eksekusi kode, cracking, atau pengambilan data.

## Cara kerja
- Pekerjaan dipecah menjadi Node (issue GitHub dengan fence, blocked_by, dan checks) dan dijalankan oleh control plane `aangwijaya/zweihander-ops` (lihat WORKFLOW.md di sana). Worker default-nya OpenCode. Node yang kritis (Tier 3) dikerjakan Claude Code. Coding Agent yang tidak menulis Node itu yang me-review dan memverifikasinya.
- Gate meletakkan file di crates/*/tests/*.rs dan crates/*/tests/fixtures/ di atas commit base, lalu menjalankan checks Node. Test itu harus gagal di base dan lulus setelah perubahan.
- Pesan commit dalam bahasa Inggris dan singkat:
  - Baris judul maksimal sekitar 60 karakter (dicek CI: judul kosong atau lebih dari 72 karakter gagal), berisi apa yang berubah, dengan awalan milestone (mis. `M2.9: refuse symlinked or FIFO zwei.toml`).
  - Isi opsional, 0–2 baris yang menjelaskan alasannya.
  - Jangan tulis daftar test, file, atau hasil sabotase di commit; semuanya sudah terlihat di diff. Hasil verifikasi ditulis di komentar PR.
- CHANGELOG.md: setiap Release (merge ke `main`) mendapat satu bagian di paling atas, berupa baris versi, baris tanggal (YYYY-MM-DD), lalu poin singkat satu baris per fitur atau fix. Perubahan yang belum dirilis dikumpulkan di bagian `## Unreleased`. Saat Release, judul itu diganti dengan versi, dan tanggal ditambahkan di bawahnya.
- Aturan untuk penulis issue: pattern yang ditulis di issue diuji dulu terhadap contoh berformat asli (termasuk baris kosong di awal, variasi huruf, dan nilai seperti URL) sebelum issue dibuat. Setiap filter Rule baru (`entropy`, `allow`, `not_pattern`, `keywords`) butuh fixture yang hanya dibuang oleh filter itu (dicek oleh `secrets_entropy.rs` dan `rule_filters.rs`). Setiap test di `checks` yang mungkin perlu diubah Node harus ada di fence; perubahan yang hanya bermakna setelah Node lain merge masuk ke Node itu, bukan gap terpisah.
- Ubah hanya path di dalam fence. File ini, CLAUDE.md, docs/SPEC.md, docs/adr/, GLOSSARY.md, semua Cargo.toml, dan rules/coding-agents.toml adalah Tier 3: perubahannya menunggu user.

## Perintah
- Build: cargo build --release
- Default: ./target/release/zwei   (repo di folder ini + Coding Agents user ini; sejak M7A juga Host)
- CI:      ./target/release/zwei code . --format sarif --fail-on high
- Host:    ./target/release/zwei host   (setelah zwei-host dipasang ke /usr/local/bin)
- Statis:  cargo build --release -p zwei-host --target x86_64-unknown-linux-musl
