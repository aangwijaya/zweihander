# Zweihander

Auditor keamanan untuk developer yang membangun aplikasi dengan bantuan AI. Ia menunjukkan bagian mana yang bisa ditembus dari luar, mulai dari kode dan mesin developer sampai server dan aplikasi yang berjalan.

## Komponen

**Host Scanner**:
Bagian Zweihander yang memeriksa satu host Linux dari dalam, tanpa mengubah apa pun.
_Avoid_: agent, host agent, zwei-agent

**Web Scanner**:
Bagian Zweihander yang memeriksa aplikasi yang sedang berjalan dari luar, lewat jaringan. Hanya bagian ini yang mengirim **Probe**.
_Avoid_: versi web (itu Zweihander di browser), crawler, web agent

**Rule**:
Satu logika deteksi bernama yang menghasilkan **Finding**, dengan kategori, severity, dan CWE-nya sendiri.
_Avoid_: check, aturan, detector

**Probe**:
Request yang dikirim Zweihander ke **Target** yang sedang berjalan untuk memeriksa sebuah celah.
_Avoid_: check, test, scan request

**Area**:
Jenis hal yang diperiksa Zweihander: Code (repo), Coding Agents (mesin developer), Host (server), Web (aplikasi yang berjalan), atau Cloud Account (akun provider). Satu Area berisi beberapa kategori **Rule**.
_Avoid_: module, scanner, domain

## AI

**Coding Agent**:
Tool AI yang dipakai developer untuk menulis kode di mesinnya, seperti Claude Code, Cursor, atau Codex.
_Avoid_: agent, AI agent, AI tool

**LLM App**:
Aplikasi buatan developer yang memanggil LLM.
_Avoid_: AI app, chatbot

**Agentic App**:
**LLM App** yang membiarkan LLM memilih dan memanggil tool (shell, eksekusi kode, HTTP, database, MCP).
_Avoid_: agent, AI agent

**Lethal Trifecta**:
Kondisi ketika sebuah **Coding Agent** atau **Agentic App** sekaligus bisa membaca data sensitif, terpapar konten tak tepercaya, dan bisa mengirim data keluar.
_Avoid_: tiga syarat, model tiga syarat

## Target dan izin

**Target**:
Sesuatu yang dipindai: host, codebase, atau aplikasi yang sedang berjalan.

**Verified Target**:
**Target** yang kepemilikannya sudah dibuktikan user dengan menaruh token dari Zweihander di tempat yang hanya bisa diubah pemiliknya, seperti DNS, `.well-known`, atau di dalam project BaaS.
_Avoid_: owned target, authorized target

**Scope**:
Daftar **Target** yang boleh dikirimi **Probe**, beserta label `staging` atau `production` dan batasnya. Target publik di Scope harus berupa **Verified Target**.
_Avoid_: allowlist, target list

## Temuan

**Report**:
Catatan hasil satu atau beberapa scan, berisi **Target** yang dicakup dan semua **Finding**-nya.

**Coverage**:
Catatan di **Report** tentang file mana yang diperiksa dan mana yang terlewat dalam satu scan Code: Complete, Partial, atau Unknown.
_Avoid_: completeness, kelengkapan

**Finding**:
Hasil satu **Rule** di satu tempat pada satu **Target**, yang bisa lulus atau gagal.
_Avoid_: issue, alert, vulnerability (tidak semua Finding adalah kerentanan)

**Fingerprint**:
Identitas satu **Finding** yang tetap sama antar-scan selama **Rule**, tempat, dan isi yang cocok tidak berubah. Nomor baris tidak ikut dihitung.
_Avoid_: finding id (itu id **Rule**, yang dipakai bersama oleh banyak Finding)

**Exposure**:
Posisi yang harus dimiliki penyerang untuk memanfaatkan sebuah **Finding**: `internet` (siapa saja), `network` (jaringan yang sama atau di jalur lalu lintasnya), `local` (akun di host), `repo` (bisa mengubah repo atau dependency), atau `content` (bisa menaruh konten yang dibaca **Coding Agent** atau **LLM App**). Satu Finding punya satu Exposure, yaitu kemungkinan yang paling terbuka.
_Avoid_: reachability, attack vector (istilah CVSS, tidak punya `repo` dan `content`)

**Outside Finding**:
**Finding** yang bisa dimanfaatkan orang tanpa pijakan di infrastruktur, yaitu yang **Exposure**-nya `internet`, `repo`, atau `content`.
_Avoid_: external finding, temuan eksternal

**Inside Finding**:
**Finding** yang baru bisa dimanfaatkan dari dalam jaringan, dari jalur lalu lintasnya, atau dari akun di host, yaitu yang **Exposure**-nya `network` atau `local`.
_Avoid_: internal finding

**Assumption**:
Hal tentang **Target** yang dianggap benar oleh Zweihander karena tidak bisa memeriksanya sendiri, misalnya bahwa repo-nya publik. User bisa mengoreksinya.
_Avoid_: guess, default

**Confirmed**:
Tingkat keyakinan tertinggi, untuk **Finding** yang celahnya sudah dibuktikan dengan **Probe** aman terhadap **Target** sungguhan, bukan hanya disimpulkan.
_Avoid_: verified (dipakai untuk **Verified Target**), terbukti

**Attack Path**:
Rangkaian **Finding** gagal yang membawa penyerang dari satu **Exposure** ke satu aset bernilai, seperti isi database atau akun cloud, beserta langkah termurah untuk memutusnya. Attack Path adalah kesimpulan dari Finding, bukan bukti bahwa serangannya berhasil.
_Avoid_: kill chain, attack chain, attack scenario

**Closed**:
Status **Finding** atau **Attack Path** yang ada di **Report** lama dan tidak ada lagi di Report baru, padahal scan baru memeriksa bagian yang sama. Kalau bagian itu tidak diperiksa, statusnya tidak diketahui, bukan Closed.
_Avoid_: fixed, resolved, selesai

**Trace** (jejak):
Tanda di host bahwa orang lain mungkin pernah masuk dan bertahan di sana. Trace adalah petunjuk, bukan bukti, dan tidak adanya Trace tidak berarti host itu bersih.
_Avoid_: IOC, malware, bukti peretasan

**Hardening Score**:
Nilai 0–100 dari bobot **Rule** yang lulus dalam satu **Area**, hanya untuk Area yang punya Rule lulus/gagal seperti Host dan Coding Agents. Nilai ini tidak mengukur seberapa mudah **Target** ditembus dari luar.
_Avoid_: security score, skor total

## Biaya

**Cost Guardrail**:
Batas yang mencegah biaya tumbuh tanpa kendali, baik di kode (batas iterasi, backoff, dead-letter queue) maupun di akun provider (budget alert, spend cap).
