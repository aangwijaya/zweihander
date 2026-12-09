# LESSONS — Zweihander

Catatan pelajaran untuk Coding Agent (learning loop). Entri baru ditambahkan **di paling atas** setelah sebuah Node selesai atau terblokir, tetapi hanya kalau ada pelajaran nyata: kejutan, kesalahan yang hampir terulang, keputusan teknis, atau perintah yang perilakunya tidak sesuai dugaan.

Aturan:
- Baca file ini sebelum mulai Node baru. Prompt Worker di control plane sudah memintanya.
- Kalau **pelajaran yang sama muncul 2×**, jadikan pemeriksaan mesin (test, lint, atau cek CI di Gate). Kalau tidak bisa, buka PR yang mengubah `AGENTS.md` (Tier 3). Isi kolom "Tindak lanjut" di kedua entri dengan nomor PR itu.
- Utamakan **test atau cek CI** daripada teks. Lihat `crates/zwei-tui/tests/workspace_policy.rs` dan `crates/zwei-code/tests/secrets_entropy.rs` sebagai contoh.
- Jangan pernah menulis secret, token, URL berkredensial, atau isi kunci di sini. Contoh nilai wajib memuat `FAKE` atau `EXAMPLE`.
- Human me-merge PR yang mengubah `AGENTS.md`.

## Templat entri

```markdown
### YYYY-MM-DD — #<issue> <judul singkat>
- **Konteks:** apa yang sedang dikerjakan
- **Masalah:** apa yang salah atau mengejutkan
- **Penyebab:** akar masalahnya
- **Pelajaran:** aturan yang bisa dipakai ulang (1 kalimat)
- **Tindak lanjut:** tidak ada | test/cek CI di PR #… | PR AGENTS.md #…
- **Terulang?:** pertama kali | sama dengan entri YYYY-MM-DD
```

## Entri

### 2026-12-09 — #47 `checks` menjalankan test yang filenya di luar fence
- **Konteks:** #47 menambah Rule `secrets.env_example_value`. Bagian `checks` di issue menjalankan `secrets_entropy`.
- **Masalah:** `secrets_entropy.rs` hanya memindai `src/config.ts` dan `.env`, jadi Rule baru gagal di test itu. File test-nya di luar fence, sehingga Worker berhenti dan membuat gap #66.
- **Penyebab:** lead agent memasukkan test ke `checks` tanpa memasukkan file-nya ke fence. Gap terpisah juga tidak bisa lolos Gate, karena di `dev` test itu sudah lulus tanpa perubahan (pola yang sama dengan #60).
- **Pelajaran:** setiap test di `checks` yang mungkin perlu diubah oleh Node harus ada di fence. Perubahan yang hanya bermakna setelah Node lain merge diperlakukan sebagai bagian dari Node itu (lebarkan fence), bukan sebagai gap terpisah.
- **Tindak lanjut:** fence #47 dilebarkan dan #66 ditutup. Aturan fence masuk `AGENTS.md` di PR node #61 (zweihander#61). Cek otomatis "file test di `checks` ada di fence" belum dibuat.
- **Terulang?:** pola gap-yang-gagal-di-base sama dengan #60 (2×). Kesalahan issue oleh lead agent sudah 4× (#47 `allow`, #48, #51, #47 fence). Baris `AGENTS.md` dari #61 mencakup pengujian pattern dan aturan fence ini.

### 2026-12-09 — #46 Re-arm memakai branch lama, lalu membuat gap duplikat
- **Konteks:** #46 di-re-arm setelah gap #55 (`scan.rs`) di-merge lewat PR #57.
- **Masalah:** Worker menemui error test yang sudah diperbaiki, lalu membuat gap #59 yang isinya sama dengan #55.
- **Penyebab:** saat re-arm, control plane memakai ulang worktree dan clone lama, yang tertinggal 8 commit dari `dev`.
- **Pelajaran:** sebelum menjalankan ulang Node yang menunggu gap, pastikan branch-nya sudah memuat `dev` (`git merge-base --is-ancestor origin/dev HEAD`).
- **Tindak lanjut:** perbaikan di control plane (re-arm menarik `dev`) belum dikerjakan. Untuk #46, `dev` di-merge manual.
- **Terulang?:** pertama kali

### 2026-12-09 — #48 Pattern di issue tidak diuji terhadap format file asli
- **Konteks:** Rule `ai_leak.agent_history_file` memakai pattern dari issue, `\A[^\n]{0,60}`.
- **Masalah:**
  - File riwayat aider selalu diawali baris kosong, jadi match-nya kosong, dibuang matcher, dan file asli tidak pernah terdeteksi.
  - Evidence dipotong 60 karakter, sehingga potongan secret di baris pertama tampil tanpa mask.
- **Penyebab:** pattern ditulis lead agent tanpa dicoba pada contoh file dengan format asli.
- **Pelajaran:** setiap pattern di issue diuji dulu pada contoh berformat asli (termasuk baris kosong di awal, huruf kecil, dan nilai URL), dan evidence Rule non-secret tidak memuat isi file di luar match.
- **Tindak lanjut:** fixture `vulnerable_aider.md` dan `vulnerable_secret_first_line.md` di PR #53. Aturan penulis issue di `AGENTS.md`: PR node #61 (zweihander#61).
- **Terulang?:** sama dengan 2026-12-08 #47 (`allow` dengan awalan `fake` akan membuang fixture rentan yang diawali `FAKE`). Sudah 2×: cara kerja lead agent perlu ditambahkan ke `AGENTS.md`.

### 2026-12-08 — #45/#46/#48 Kuota habis terlihat seperti agen yang diam
- **Konteks:** tiga Node OpenCode dijalankan bersamaan.
- **Masalah:** ketiganya dihentikan dengan alasan "no output for 10 min" dengan biaya $0, dan re-arm juga macet.
- **Penyebab:** kuota mingguan OpenCode Go habis. Model tidak menjawab sama sekali, dan control plane tidak mengenalinya sebagai kuota habis.
- **Pelajaran:** kalau beberapa Node macet dengan biaya $0, uji penyedia dulu dengan satu prompt pendek (`opencode run … "Reply with: pong"`) sebelum re-arm.
- **Tindak lanjut:** mode `claude_only` di control plane. Deteksi kuota yang diam belum dikerjakan.
- **Terulang?:** pertama kali

### 2026-12-08 — #21/#22/#45/#50 Fixture aman tidak menguji filter yang dimaksud
- **Konteks:** Verifier menyabotase `entropy`, `allow`, `keywords`, `not_pattern`, dan urutan escape/mask.
- **Masalah:** sabotase lolos tanpa test yang gagal. Contohnya:
  - `safe.txt` sudah gagal di regex karena terlalu pendek, sehingga `entropy` tidak pernah diuji (#21, #22).
  - Fixture tanpa kata `mcp` tidak ada (#50).
  - Secret yang *mengandung* karakter tersembunyi tidak dites (#45).
- **Penyebab:** fixture aman ditulis untuk "tidak terdeteksi", bukan untuk "dibuang oleh filter X".
- **Pelajaran:** untuk setiap filter pada Rule (`entropy`, `allow`, `keywords`, `not_pattern`, `files`), buat satu fixture yang cocok dengan pattern dan **hanya** dibuang oleh filter itu, lalu pastikan menghapus filter itu membuat test gagal.
- **Tindak lanjut:**
  - `secrets_entropy.rs` dan `low_entropy.txt` (PR #40) mewajibkan ini untuk `entropy`.
  - `rule_filters.rs` dan `fixtures/rule_filters/manifest.toml` mewajibkan ini untuk `allow`, `not_pattern`, dan `keywords` (non-`secrets`): PR node #61 (zweihander#61). `files` belum dicek mesin.
- **Terulang?:** 4×. Calon pemeriksaan generik seperti `secrets_entropy.rs` untuk `allow`, `keywords`, dan `not_pattern`.

### 2026-12-07 — #19/#23/#48 Secret bocor lewat snippet atau evidence Rule lain
- **Konteks:** masking di matcher.
- **Masalah:**
  - Snippet Finding A memuat secret tetangga dari Finding B (PR #29).
  - Rule `client_exposure` mencetak nilai `sb_secret_…` utuh karena hanya kategori `secrets` yang dimask (PR #33).
  - Evidence yang dipotong menampilkan sebagian secret (PR #53).
- **Penyebab:** masking hanya mengenali nilai milik Rule itu sendiri dan dalam bentuk utuh.
- **Pelajaran:** nilai yang bisa berupa secret ditangkap dengan `secret_group` (di kategori apa pun), dan evidence Rule non-secret tidak memuat isi file di luar match yang sudah dimask.
- **Tindak lanjut:** masking dua langkah (PR #29), `secret_group` di kategori apa pun (gap #35, PR #37), dan test masking per kategori.
- **Terulang?:** 3×. Sudah dijaga test di `matcher.rs`, `client.rs`, dan `ai_leak.rs`.

### 2026-12-08 — #27 File dari repo yang dipindai dibaca dengan `read_to_string`
- **Konteks:** CLI membaca `zwei.toml` untuk `[context]`.
- **Masalah:** `zwei.toml` berupa symlink ke luar repo tetap diterapkan, dan FIFO membuat CLI menggantung.
- **Penyebab:** file dari repo yang tidak tepercaya dibaca di luar walk tanpa `safe_read`.
- **Pelajaran:** setiap file dari repo yang dipindai yang dibaca di luar walk harus lewat `zwei_core::safe_read` (tanpa symlink, hanya file biasa, cek owner, batas ukuran).
- **Tindak lanjut:** test symlink dan FIFO di `crates/zwei-tui/tests/cli_code.rs` (PR #42).
- **Terulang?:** pertama kali

### 2026-12-07 — #20 Contoh pihak ketiga yang disalin apa adanya diblokir GitHub
- **Konteks:** port Rule gitleaks.
- **Masalah:**
  - Allowlist GCP berisi 16 kunci asli yang ikut tersalin ke body issue.
  - Push diblokir push protection, juga karena fixture yang berbentuk secret.
- **Penyebab:** data contoh dari proyek lain dianggap aman tanpa diperiksa.
- **Pelajaran:** jangan menyalin allowlist atau contoh nilai dari proyek lain apa adanya ke issue atau fixture. Setiap nilai berbentuk secret wajib memuat `FAKE` atau `EXAMPLE`.
- **Tindak lanjut:** `.github/secret_scanning.yml` mengecualikan folder fixture, dan Gate menolak nilai berbentuk secret tanpa `FAKE`/`EXAMPLE`.
- **Terulang?:** pertama kali

### 2026-12-07 — #20 State control plane diubah saat service berjalan
- **Konteks:** membersihkan clone agen #20 setelah squash.
- **Masalah:** clone dihapus tepat saat service menjalankan ulang Node, sehingga run itu kehilangan clone-nya.
- **Penyebab:** service tidak dihentikan dulu.
- **Pelajaran:** hentikan dispatch (`ops/stop --now`) sebelum mengubah worktree, clone, atau state Node, lalu buka lagi dengan `ops/stop --resume`.
- **Tindak lanjut:** tidak ada
- **Terulang?:** pertama kali

### 2026-12-08 — M3 Nama di dokumentasi framework sudah berubah
- **Konteks:** verifikasi nama untuk Rule LLM App.
- **Masalah:**
  - Vercel AI SDK sekarang memakai `isStepCount` dan `instructions`, bukan `stepCountIs` dan `system`.
  - MCP Python v2 memakai `MCPServer`, bukan `FastMCP`.
  - Tool eksekusi kode LangChain tidak ada lagi di dokumentasi resmi.
  - Dokumentasi Cursor dialihkan ke host lain.
- **Penyebab:** nama dari ingatan sudah usang.
- **Pelajaran:** nama class dan opsi selalu dicek ke dokumentasi resmi saat issue ditulis, dan nama yang tidak bisa diverifikasi tidak dijadikan Rule. Alasannya dicatat di file Rule.
- **Tindak lanjut:** tidak ada (aturan ini sudah ada di `AGENTS.md`)
- **Terulang?:** pertama kali
