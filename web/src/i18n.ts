import type { Lang } from "./protocol.js";

export interface UiText {
  en: string;
  id: string;
}

export const LANG_KEY = "zwei.lang";

export const TEXT: Record<string, UiText> = {
  "app.pageTitle": { en: "Zweihander — code check in your browser", id: "Zweihander — pemeriksaan kode di browser" },
  "app.title": { en: "Zweihander", id: "Zweihander" },
  "app.tagline": { en: "Check a codebase for leaked secrets and exposed client rules in your browser.", id: "Periksa basis kode dari secret yang bocor dan aturan client yang terbuka di browser Anda." },
  "lang.toggle": { en: "Bahasa Indonesia", id: "English" },
  "lang.toggleLabel": { en: "Switch language to Bahasa Indonesia", id: "Ganti bahasa ke English" },
  "scan.title": { en: "Pick a codebase", id: "Pilih basis kode" },
  "scan.drop": { en: "Drop a folder or a .zip file here", id: "Seret folder atau berkas .zip ke sini" },
  "scan.chooseFolder": { en: "Choose folder", id: "Pilih folder" },
  "scan.chooseZip": { en: "Choose .zip", id: "Pilih .zip" },
  "scan.selected": { en: "{name} — {detail}", id: "{name} — {detail}" },
  "scan.done": { en: "✓ {name} scanned", id: "✓ {name} selesai dipindai" },
  "scan.error": { en: "✗ {name} not scanned", id: "✗ {name} tidak dipindai" },
  "page.local": { en: "Runs on your device. Check the Network tab yourself: no code, pasted text or result is sent anywhere.", id: "Berjalan di perangkat Anda. Periksa sendiri tab Network: tidak ada kode, teks tempelan, atau hasil yang dikirim ke mana pun." },
  "page.limitsTitle": { en: "Static analysis limits", id: "Batasan analisis statis" },
  "page.limit.lead": { en: "A Finding is a lead, not proof. Patterns can miss a secret built at runtime, and can flag something harmless. Confidence says how sure a Rule is; zwei-ignore and .zweiignore record what you decided to accept.", id: "Finding adalah petunjuk, bukan bukti. Pola bisa melewatkan secret yang disusun saat program berjalan, dan bisa menandai hal yang tidak berbahaya. Confidence menunjukkan seberapa yakin sebuah Rule; zwei-ignore dan .zweiignore mencatat apa yang Anda terima." },
  "page.limit.exposure": { en: "Exposure is a best guess. Without your infrastructure, Zweihander assumes the most open case (a public repo, a served folder, no cloud firewall), writes that Assumption next to the Finding, and lowers its confidence. zwei.toml [context] tells it what is actually true.", id: "Exposure adalah dugaan terbaik. Tanpa infrastruktur Anda, Zweihander menganggap kasus paling terbuka (repo publik, folder yang disajikan, tanpa firewall cloud), menulis Assumption itu di samping Finding, dan menurunkan confidence-nya. [context] di zwei.toml memberi tahu keadaan yang sebenarnya." },
  "page.limit.disk": { en: "Only what is on disk. Settings that live only in a dashboard (Supabase, Firebase) are out of sight, and Coding Agent settings kept in SQLite are reported as skipped, not guessed.", id: "Hanya yang ada di disk. Pengaturan yang hanya ada di dashboard (Supabase, Firebase) tidak terlihat, dan pengaturan Coding Agent yang tersimpan di SQLite dilaporkan sebagai skipped, bukan ditebak." },
  "page.limit.clean": { en: "A clean report is not a security audit. It means none of these Rules matched.", id: "Laporan yang bersih bukan audit keamanan. Artinya tidak ada Rule ini yang cocok." },
  "page.cliOnly": { en: "Coding Agents and Host are CLI only.", id: "Coding Agents dan Host hanya tersedia di CLI." },
  "page.cliLink": { en: "Install the CLI", id: "Pasang CLI" },
  "cli.title": { en: "Use the CLI", id: "Gunakan CLI" },
  "cli.detail": { en: "This selection is too large for the browser. Use the CLI for larger repositories.", id: "Pilihan ini terlalu besar untuk browser. Gunakan CLI untuk repositori yang lebih besar." },
  "cli.files": { en: "{count} files", id: "{count} berkas" },
  "unit.bytes": { en: "{value} bytes", id: "{value} byte" },
  "unit.kb": { en: "{value} KB", id: "{value} KB" },
  "unit.mb": { en: "{value} MB", id: "{value} MB" },
  "cli.limit": { en: " Limit: {limits}.", id: " Batas: {limits}." },
  "cli.or": { en: " or ", id: " atau " },
  "cli.nextFolder": { en: "Use the CLI instead.", id: "Gunakan CLI sebagai gantinya." },
  "cli.nextZip": { en: "Unzip it and choose the folder, or use the CLI.", id: "Ekstrak lalu pilih foldernya, atau gunakan CLI." },
  "cli.tooLarge": { en: "This selection is too large for the browser{size}.{limit} {next}", id: "Pilihan ini terlalu besar untuk browser{size}.{limit} {next}" },
  "cli.tooLargeShort": { en: "Too large for the browser. Use the CLI.", id: "Terlalu besar untuk browser. Gunakan CLI." },
  "cli.zipTooLarge": { en: "The .zip is too large to open in the browser.", id: "Berkas .zip terlalu besar untuk dibuka di browser." },
  "tools.title": { en: "Small tools", id: "Alat kecil" },
  "tools.tab.paste": { en: "Paste & check", id: "Tempel & cek" },
  "tools.tab.jwt": { en: "JWT inspector", id: "Pemeriksa JWT" },
  "tools.tab.baas": { en: "Supabase/Firebase check", id: "Cek Supabase/Firebase" },
  "paste.label": { en: "Text to check", id: "Teks yang diperiksa" },
  "paste.placeholder": { en: "Paste any text to scan for secrets", id: "Tempel teks apa saja untuk memindai secret" },
  "paste.button": { en: "Check text", id: "Periksa teks" },
  "paste.empty": { en: "Paste some text to check.", id: "Tempel teks yang akan diperiksa." },
  "jwt.label": { en: "JWT", id: "JWT" },
  "jwt.placeholder": { en: "Paste a JWT to decode locally", id: "Tempel JWT untuk didekode secara lokal" },
  "jwt.button": { en: "Inspect token", id: "Periksa token" },
  "jwt.empty": { en: "Paste a JWT first.", id: "Tempel JWT terlebih dahulu." },
  "jwt.header": { en: "Header", id: "Header" },
  "jwt.payload": { en: "Payload", id: "Payload" },
  "jwt.signature": { en: "Signature", id: "Tanda tangan" },
  "jwt.issuer": { en: "Issuer", id: "Penerbit" },
  "jwt.warnings": { en: "Warnings", id: "Peringatan" },
  "jwt.noWarnings": { en: "No warnings.", id: "Tidak ada peringatan." },
  "jwt.signatureLength": { en: "{len} bytes (value not shown)", id: "{len} byte (nilainya tidak ditampilkan)" },
  "jwt.warning.algNone": { en: "The header sets alg to none: anyone can change the token without a signature.", id: "Header memakai alg none: siapa pun bisa mengubah token tanpa tanda tangan." },
  "jwt.warning.serviceRole": { en: "The payload has role service_role: this token bypasses row level security.", id: "Payload memakai role service_role: token ini melewati row level security." },
  "jwt.warning.noExp": { en: "The payload has no exp: the token does not expire.", id: "Payload tidak memiliki exp: token tidak kedaluwarsa." },
  "jwt.warning.expired": { en: "The token is expired.", id: "Token sudah kedaluwarsa." },
  "jwt.error": { en: "Could not inspect token: {message}", id: "Tidak bisa memeriksa token: {message}" },
  "baas.kindLabel": { en: "Rules kind", id: "Jenis aturan" },
  "baas.kind.supabaseSql": { en: "Supabase SQL migration", id: "Migrasi SQL Supabase" },
  "baas.kind.firestoreRules": { en: "Firestore rules", id: "Aturan Firestore" },
  "baas.kind.rtdbJson": { en: "Realtime Database rules (JSON)", id: "Aturan Realtime Database (JSON)" },
  "baas.label": { en: "Rules text", id: "Teks aturan" },
  "baas.placeholder": { en: "Paste a SQL migration or rules file", id: "Tempel migrasi SQL atau berkas aturan" },
  "baas.button": { en: "Check rules", id: "Periksa aturan" },
  "baas.empty": { en: "Paste rules to check.", id: "Tempel aturan yang akan diperiksa." },
  "tool.checking": { en: "Checking pasted text…", id: "Memeriksa teks tempelan…" },
  "tool.done": { en: "Check complete.", id: "Pemeriksaan selesai." },
  "tool.error": { en: "Could not check the pasted text: {message}", id: "Tidak bisa memeriksa teks tempelan: {message}" },
  "report.title": { en: "Report", id: "Laporan" },
  "report.titleWithSource": { en: "{title} — {source}", id: "{title} — {source}" },
  "report.source.pasted": { en: "pasted text", id: "teks tempelan" },
  "report.source.supabaseSql": { en: "Supabase SQL migration", id: "Migrasi SQL Supabase" },
  "report.source.firestoreRules": { en: "Firestore rules", id: "Aturan Firestore" },
  "report.source.rtdbJson": { en: "Realtime Database rules (JSON)", id: "Aturan Realtime Database (JSON)" },
  "report.matrix": { en: "Exposure × Severity", id: "Exposure × Severity" },
  "report.topOutside": { en: "Top 5 Outside Findings", id: "5 Outside Finding teratas" },
  "report.findings": { en: "Findings", id: "Finding" },
  "report.matrixExposure": { en: "Exposure", id: "Exposure" },
  "report.matrixTotal": { en: "Total", id: "Total" },
  "report.noOutside": { en: "No Outside Findings.", id: "Tidak ada Outside Finding." },
  "report.complete": { en: "Scan complete.", id: "Pemindaian selesai." },
  "report.appliedContext": { en: "Applied context", id: "Konteks yang diterapkan" },
  "report.suppressedCount": { en: "Suppressed Findings: {count}", id: "Finding yang disupresi: {count}" },
  "report.coverage": { en: "Coverage: {text}", id: "Coverage: {text}" },
  "report.notChecked": { en: "Not checked", id: "Tidak diperiksa" },
  "filter.severity": { en: "Severity", id: "Severity" },
  "filter.allSeverities": { en: "All severities", id: "Semua severity" },
  "filter.category": { en: "Category", id: "Kategori" },
  "filter.allCategories": { en: "All categories", id: "Semua kategori" },
  "filter.text": { en: "Text", id: "Teks" },
  "filter.textPlaceholder": { en: "Filter findings", id: "Saring finding" },
  "filter.noMatch": { en: "No Findings match the filter.", id: "Tidak ada Finding yang cocok dengan filter." },
  "filter.showing": { en: "Showing {shown} of {total}", id: "Menampilkan {shown} dari {total}" },
  "table.severity": { en: "Severity", id: "Severity" },
  "table.category": { en: "Category", id: "Kategori" },
  "table.finding": { en: "Finding", id: "Finding" },
  "table.location": { en: "Location", id: "Lokasi" },
  "table.status": { en: "Status", id: "Status" },
  "table.exposure": { en: "Exposure", id: "Exposure" },
  "action.downloadJson": { en: "Download JSON", id: "Unduh JSON" },
  "action.downloadMarkdown": { en: "Download Markdown", id: "Unduh Markdown" },
  "meta.failing": { en: "{count} failing", id: "{count} gagal" },
  "meta.passing": { en: "{count} passing", id: "{count} lulus" },
  "meta.outside": { en: "{count} outside", id: "{count} Outside" },
  "meta.inside": { en: "{count} inside", id: "{count} Inside" },
  "severity.critical": { en: "Critical", id: "Kritis" },
  "severity.high": { en: "High", id: "Tinggi" },
  "severity.medium": { en: "Medium", id: "Sedang" },
  "severity.low": { en: "Low", id: "Rendah" },
  "severity.info": { en: "Info", id: "Info" },
  "finding.status.pass": { en: "Pass", id: "Lulus" },
  "finding.status.fail": { en: "Fail", id: "Gagal" },
  "finding.status.info": { en: "Info", id: "Info" },
  "finding.status.skipped": { en: "Skipped", id: "Dilewati" },
  "finding.status.error": { en: "Error", id: "Kesalahan" },
  "exposure.internet": { en: "Internet", id: "Internet" },
  "exposure.repo": { en: "Repo", id: "Repo" },
  "exposure.content": { en: "Content", id: "Content" },
  "exposure.network": { en: "Network", id: "Network" },
  "exposure.local": { en: "Local", id: "Lokal" },
  "category.secrets": { en: "Secrets", id: "Secret" },
  "category.client_exposure": { en: "Client exposure", id: "Client exposure" },
  "category.config": { en: "Config", id: "Konfigurasi" },
  "category.ai_leak": { en: "AI leak", id: "Kebocoran AI" },
  "category.llm_app": { en: "LLM App", id: "LLM App" },
  "category.cost": { en: "Cost", id: "Biaya" },
  "category.auth": { en: "Auth", id: "Autentikasi" },
  "category.crypto": { en: "Crypto", id: "Kripto" },
  "category.injection": { en: "Injection", id: "Injeksi" },
  "category.dependencies": { en: "Dependencies", id: "Dependensi" },
  "category.supply_chain": { en: "Supply chain", id: "Rantai pasok" },
  "status.scanningFiles": { en: "Scanning {done} / {total} files…", id: "Memindai {done} / {total} berkas…" },
  "status.scanning": { en: "Scanning…", id: "Memindai…" },
  "status.finishing": { en: "Building report…", id: "Menyusun laporan…" },
  "status.zip": { en: "Unpacking archive…", id: "Membongkar arsip…" },
  "status.loading": { en: "Loading…", id: "Memuat…" },
  "status.noFiles": { en: "No files found in the selection.", id: "Tidak ada berkas dalam pilihan." },
  "status.readingIgnores": { en: "Reading ignore files…", id: "Membaca berkas ignore…" },
  "status.noScannable": { en: "No scannable files found.", id: "Tidak ada berkas yang bisa dipindai." },
  "status.scanningCount": { en: "Scanning {count} files…", id: "Memindai {count} berkas…" },
  "status.readingZip": { en: "Reading .zip…", id: "Membaca .zip…" },
  "status.dropPrompt": { en: "Drop a folder or a .zip file.", id: "Seret folder atau berkas .zip ke sini." },
  "status.dropError": { en: "Could not read the dropped folder: {message}", id: "Tidak bisa membaca folder yang diseret: {message}" },
  "status.workerError": { en: "Worker error", id: "Kesalahan worker" },
  "status.scanCancelled": { en: "Scan cancelled", id: "Pemindaian dibatalkan" },
  "status.error": { en: "Error: {message}", id: "Kesalahan: {message}" },
};

export function translate(
  lang: Lang,
  key: string,
  vars?: Record<string, string>,
): string {
  const entry = TEXT[key];
  if (entry === undefined) {
    return key;
  }
  let text = entry[lang];
  if (vars !== undefined) {
    for (const [name, value] of Object.entries(vars)) {
      // A replacer function: a folder or zip name may hold `$&` and friends.
      text = text.replaceAll(`{${name}}`, () => value);
    }
  }
  return text;
}

export function loadLang(): Lang {
  try {
    const stored = window.localStorage.getItem(LANG_KEY);
    return stored === "id" ? "id" : "en";
  } catch {
    return "en";
  }
}

export function saveLang(lang: Lang): void {
  try {
    window.localStorage.setItem(LANG_KEY, lang);
  } catch {
    // Storage can be blocked; the toggle still works for this page view.
  }
}
