import type {
  ApiErrorBody,
  FindingSummary,
  IgnoreFile,
  ListingEntry,
  MainToWorker,
  ProgressMessage,
  Report,
  Skipped,
  Summary,
  WorkerToMain,
} from "./protocol.js";

interface PickedFile {
  path: string;
  file: File;
}

interface ReportState {
  reportJson: string;
  markdown: string;
  findings: FindingSummary[];
}

type ReportMessage = Extract<WorkerToMain, { type: "report" }>;
type SelectedMessage = Extract<WorkerToMain, { type: "selected" }>;

interface Waiter {
  types: string[];
  resolve: (message: WorkerToMain) => void;
  reject: (error: ApiErrorBody) => void;
}

class Session {
  private readonly worker: Worker;
  private readonly queue: WorkerToMain[] = [];
  private readonly waiters: Waiter[] = [];
  private failure: ApiErrorBody | null = null;
  onProgress: ((update: ProgressMessage) => void) | null = null;

  constructor() {
    this.worker = new Worker(new URL("./worker.js", import.meta.url), {
      type: "module",
    });
    this.worker.onmessage = (event: MessageEvent<WorkerToMain>) => {
      this.receive(event.data);
    };
    this.worker.onerror = (event: ErrorEvent) => {
      this.fail({ error: "scan", message: event.message || "worker error" });
    };
  }

  send(message: MainToWorker, transfer?: Transferable[]): void {
    if (transfer !== undefined && transfer.length > 0) {
      this.worker.postMessage(message, transfer);
    } else {
      this.worker.postMessage(message);
    }
  }

  wait<T extends WorkerToMain["type"]>(
    type: T,
  ): Promise<Extract<WorkerToMain, { type: T }>> {
    if (this.failure !== null) {
      return Promise.reject(this.failure);
    }
    const index = this.queue.findIndex((message) => message.type === type);
    if (index >= 0) {
      const [message] = this.queue.splice(index, 1);
      return Promise.resolve(message as Extract<WorkerToMain, { type: T }>);
    }
    return new Promise<Extract<WorkerToMain, { type: T }>>((resolve, reject) => {
      this.waiters.push({
        types: [type],
        resolve: (message) =>
          resolve(message as Extract<WorkerToMain, { type: T }>),
        reject,
      });
    });
  }

  terminate(): void {
    this.worker.terminate();
    this.fail({ error: "scan", message: "scan cancelled" });
  }

  private receive(message: WorkerToMain): void {
    if (message.type === "progress") {
      this.onProgress?.(message);
      return;
    }
    if (message.type === "error") {
      this.fail(message.error);
      return;
    }
    if (this.failure !== null) {
      return;
    }
    const index = this.waiters.findIndex((waiter) =>
      waiter.types.includes(message.type),
    );
    if (index >= 0) {
      const [waiter] = this.waiters.splice(index, 1);
      waiter.resolve(message);
    } else {
      this.queue.push(message);
    }
  }

  private fail(error: ApiErrorBody): void {
    this.failure = error;
    this.queue.length = 0;
    const pending = this.waiters.splice(0, this.waiters.length);
    for (const waiter of pending) {
      waiter.reject(error);
    }
  }
}

function byId<T extends HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (element === null) {
    throw new Error(`missing element #${id}`);
  }
  return element as T;
}

const dropZone = byId<HTMLDivElement>("drop-zone");
const folderInput = byId<HTMLInputElement>("folder-input");
const zipInput = byId<HTMLInputElement>("zip-input");
const statusLine = byId<HTMLParagraphElement>("status");
const progressBar = byId<HTMLProgressElement>("progress");
const useCliSection = byId<HTMLElement>("use-cli");
const useCliDetail = byId<HTMLParagraphElement>("use-cli-detail");
const reportSection = byId<HTMLElement>("report");
const reportMeta = byId<HTMLParagraphElement>("report-meta");
const matrixTable = byId<HTMLTableElement>("matrix");
const topOutsideList = byId<HTMLOListElement>("top-outside");
const severityFilter = byId<HTMLSelectElement>("filter-severity");
const categoryFilter = byId<HTMLSelectElement>("filter-category");
const textFilter = byId<HTMLInputElement>("filter-text");
const findingsCount = byId<HTMLSpanElement>("findings-count");
const findingsBody = byId<HTMLTableSectionElement>("findings-body");
const downloadJsonButton = byId<HTMLButtonElement>("download-json");
const downloadMarkdownButton = byId<HTMLButtonElement>("download-markdown");

let busy = false;
let current: ReportState | null = null;

function formatNumber(value: number): string {
  return value.toLocaleString("en-US");
}

function formatBytes(value: number): string {
  if (value >= 1024 * 1024) {
    return `${(value / (1024 * 1024)).toFixed(1)} MB`;
  }
  if (value >= 1024) {
    return `${(value / 1024).toFixed(1)} KB`;
  }
  return `${formatNumber(value)} bytes`;
}

function humanize(value: string): string {
  const spaced = value.replace(/_/g, " ");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

function normalizePath(path: string): string {
  return path.replace(/\\/g, "/").replace(/^\/+/, "");
}

function stripRootSegment(path: string): string {
  const clean = normalizePath(path);
  const slash = clean.indexOf("/");
  return slash === -1 ? clean : clean.slice(slash + 1);
}

/**
 * Directories the CLI walk never enters. Must equal
 * `zwei_code::select::PRUNED_DIRS` (checked by `web_policy.rs`).
 */
const PRUNED_DIRS = [".git", "node_modules", "vendor", "dist", "build"];
/**
 * Largest `.zip` read into memory. The archive is copied into the Worker's
 * wasm memory, so a bigger one could crash the tab before `add_zip` can
 * apply the 20,000-file / 200 MB cap.
 */
const MAX_ZIP_BYTES = 512 * 1024 * 1024;
/** Largest file the walk reads, ignore files included: 1 MiB. */
const MAX_FILE_BYTES = 1024 * 1024;

function isPrunedDir(name: string): boolean {
  return PRUNED_DIRS.includes(name);
}

/**
 * True when the walk would never read this ignore file: a directory above
 * it (the repository, for `.git/info/exclude`) is pruned.
 */
function ignoreUnderPrunedDir(path: string): boolean {
  const base = path.endsWith(".git/info/exclude")
    ? path.slice(0, -".git/info/exclude".length)
    : path;
  const slash = base.lastIndexOf("/");
  const dir = slash === -1 ? "" : base.slice(0, slash);
  return dir.split("/").some(isPrunedDir);
}

function addSkipped(a: Skipped, b: Skipped): Skipped {
  const sum = { ...a };
  for (const key of Object.keys(b) as (keyof Skipped)[]) {
    sum[key] = (a[key] ?? 0) + (b[key] ?? 0);
  }
  return sum;
}

function ignoreDir(path: string): string | null {
  if (path === ".gitignore") {
    return "";
  }
  if (path === ".git/info/exclude") {
    return ".git/info";
  }
  if (path.endsWith("/.gitignore")) {
    return path.slice(0, -"/.gitignore".length);
  }
  if (path.endsWith("/.git/info/exclude")) {
    return `${path.slice(0, -"/.git/info/exclude".length)}/.git/info`;
  }
  return null;
}

function toApiError(error: unknown): ApiErrorBody {
  if (
    error !== null &&
    typeof error === "object" &&
    "error" in error &&
    "message" in error
  ) {
    const record = error as { error?: unknown; message?: unknown };
    if (typeof record.error === "string" && typeof record.message === "string") {
      return error as ApiErrorBody;
    }
  }
  if (error instanceof Error) {
    return { error: "scan", message: error.message };
  }
  return { error: "scan", message: String(error) };
}

function resetView(): void {
  current = null;
  reportSection.hidden = true;
  useCliSection.hidden = true;
  progressBar.hidden = true;
  progressBar.removeAttribute("value");
  progressBar.value = 0;
  statusLine.textContent = "";
}

function setBusy(value: boolean): void {
  busy = value;
  folderInput.disabled = value;
  zipInput.disabled = value;
  dropZone.classList.toggle("busy", value);
}

function handleProgress(update: ProgressMessage): void {
  progressBar.hidden = false;
  if (update.total > 0) {
    progressBar.max = 100;
    progressBar.value = Math.min(
      100,
      Math.round((update.done / update.total) * 100),
    );
  } else {
    progressBar.removeAttribute("value");
  }
  if (update.phase === "scanning" && update.total > 0) {
    statusLine.textContent = `Scanning ${formatNumber(update.done)} / ${formatNumber(update.total)} files…`;
  } else if (update.message !== undefined) {
    statusLine.textContent = update.message;
  } else if (update.phase === "scanning") {
    statusLine.textContent = "Scanning…";
  } else if (update.phase === "finishing") {
    statusLine.textContent = "Building report…";
  } else if (update.phase === "zip") {
    statusLine.textContent = "Unpacking archive…";
  } else {
    statusLine.textContent = "Loading…";
  }
}

function cliErrorDetail(error: ApiErrorBody): string {
  const parts: string[] = [];
  if (typeof error.files === "number") {
    parts.push(`${formatNumber(error.files)} files`);
  }
  if (typeof error.bytes === "number") {
    parts.push(formatBytes(error.bytes));
  }
  const limits: string[] = [];
  if (typeof error.max_files === "number") {
    limits.push(`${formatNumber(error.max_files)} files`);
  }
  if (typeof error.max_bytes === "number") {
    limits.push(formatBytes(error.max_bytes));
  }
  const size = parts.length > 0 ? ` (${parts.join(", ")})` : "";
  const limit = limits.length > 0 ? ` Limit: ${limits.join(" or ")}.` : "";
  // Only the .zip size check leaves out a file count: unzipping helps there,
  // because the folder walk never reads pruned directories.
  const next =
    typeof error.files === "number"
      ? "Use the CLI instead."
      : "Unzip it and choose the folder, or use the CLI.";
  return `This selection is too large for the browser${size}.${limit} ${next}`;
}

function showError(error: ApiErrorBody): void {
  reportSection.hidden = true;
  progressBar.hidden = true;
  if (error.error === "use_cli") {
    useCliSection.hidden = false;
    useCliDetail.textContent = cliErrorDetail(error);
    statusLine.textContent = "Too large for the browser. Use the CLI.";
  } else {
    useCliSection.hidden = true;
    statusLine.textContent = error.message;
  }
}

async function runWithSession(
  task: (session: Session) => Promise<void>,
): Promise<void> {
  if (busy) {
    return;
  }
  setBusy(true);
  resetView();
  const session = new Session();
  session.onProgress = handleProgress;
  try {
    await task(session);
  } catch (error) {
    showError(toApiError(error));
  } finally {
    session.terminate();
    setBusy(false);
  }
}

async function readIgnores(picked: PickedFile[]): Promise<IgnoreFile[]> {
  const found = picked
    .map((item) => ({ item, dir: ignoreDir(item.path) }))
    .filter(
      (entry): entry is { item: PickedFile; dir: string } =>
        entry.dir !== null &&
        entry.item.file.size <= MAX_FILE_BYTES &&
        !ignoreUnderPrunedDir(entry.item.path),
    )
    .sort((a, b) => a.item.path.localeCompare(b.item.path));
  const ignores: IgnoreFile[] = [];
  for (const entry of found) {
    try {
      ignores.push({ dir: entry.dir, text: await entry.item.file.text() });
    } catch {
      // An unreadable ignore file does not stop the scan.
    }
  }
  return ignores;
}

function startFolderScan(picked: PickedFile[]): Promise<void> {
  return runWithSession(async (session) => {
    if (picked.length === 0) {
      statusLine.textContent = "No files found in the selection.";
      return;
    }
    statusLine.textContent = "Reading ignore files…";
    const ignores = await readIgnores(picked);
    const listing: ListingEntry[] = picked.map((item) => ({
      path: item.path,
      size: item.file.size,
    }));
    session.send({ type: "select", listing, ignores });
    const selected: SelectedMessage = await session.wait("selected");
    if (selected.files.length === 0) {
      statusLine.textContent = "No scannable files found.";
    }
    const byPath = new Map<string, File>();
    for (const item of picked) {
      byPath.set(item.path, item.file);
    }
    const chosen: PickedFile[] = [];
    for (const path of selected.files) {
      const file = byPath.get(path);
      if (file !== undefined) {
        chosen.push({ path, file });
      }
    }
    statusLine.textContent = `Scanning ${formatNumber(chosen.length)} files…`;
    progressBar.hidden = false;
    progressBar.max = 100;
    progressBar.value = 0;
    session.send({ type: "scan-begin", lang: "en", total: chosen.length });
    const batchSize = 25;
    for (let offset = 0; offset < chosen.length; offset += batchSize) {
      const batch = chosen.slice(offset, offset + batchSize);
      const files = await Promise.all(
        batch.map(async (item) => ({
          path: item.path,
          buffer: await item.file.arrayBuffer(),
        })),
      );
      session.send(
        { type: "scan-add", files },
        files.map((file) => file.buffer),
      );
      await session.wait("added");
    }
    session.send({ type: "scan-finish" });
    const report: ReportMessage = await session.wait("report");
    // Files `select` left out count too, as `add_zip` counts them.
    renderReport({
      ...report,
      skipped: addSkipped(report.skipped, selected.skipped),
    });
  });
}

function startZipScan(file: File): Promise<void> {
  return runWithSession(async (session) => {
    if (file.size > MAX_ZIP_BYTES) {
      throw {
        error: "use_cli",
        message: "The .zip is too large to open in the browser.",
        bytes: file.size,
        max_bytes: MAX_ZIP_BYTES,
      } satisfies ApiErrorBody;
    }
    statusLine.textContent = "Reading .zip…";
    progressBar.hidden = false;
    progressBar.removeAttribute("value");
    const bytes = await file.arrayBuffer();
    session.send({ type: "scan-zip", lang: "en", bytes }, [bytes]);
    const report: ReportMessage = await session.wait("report");
    renderReport(report);
  });
}

function isZip(name: string): boolean {
  return name.toLowerCase().endsWith(".zip");
}

function readAllEntries(
  directory: FileSystemDirectoryEntry,
): Promise<FileSystemEntry[]> {
  const reader = directory.createReader();
  return new Promise((resolve, reject) => {
    const all: FileSystemEntry[] = [];
    const next = (): void => {
      reader.readEntries((batch) => {
        if (batch.length === 0) {
          resolve(all);
          return;
        }
        all.push(...batch);
        next();
      }, reject);
    };
    next();
  });
}

function excludeFile(git: FileSystemDirectoryEntry): Promise<File | null> {
  return new Promise((resolve) => {
    git.getFile(
      "info/exclude",
      {},
      (entry) => {
        entryFile(entry as FileSystemFileEntry).then(resolve, () => resolve(null));
      },
      () => resolve(null),
    );
  });
}

function entryFile(entry: FileSystemFileEntry): Promise<File> {
  return new Promise((resolve, reject) => entry.file(resolve, reject));
}

async function walkEntry(
  entry: FileSystemEntry,
  parent: string,
  out: PickedFile[],
): Promise<void> {
  const path = normalizePath(parent === "" ? entry.name : `${parent}/${entry.name}`);
  if (entry.isFile) {
    out.push({ path, file: await entryFile(entry as FileSystemFileEntry) });
  } else if (entry.isDirectory && isPrunedDir(entry.name)) {
    // Like the CLI walk: never enter it, but `.git/info/exclude` still
    // applies to the files around it.
    if (entry.name === ".git") {
      const exclude = await excludeFile(entry as FileSystemDirectoryEntry);
      if (exclude !== null) {
        out.push({ path: `${path}/info/exclude`, file: exclude });
      }
    }
  } else if (entry.isDirectory) {
    const children = await readAllEntries(entry as FileSystemDirectoryEntry);
    for (const child of children) {
      await walkEntry(child, path, out);
    }
  }
}

async function handleDrop(transfer: DataTransfer): Promise<void> {
  const items = Array.from(transfer.items ?? []);
  const entries: FileSystemEntry[] = [];
  for (const item of items) {
    if (typeof item.webkitGetAsEntry === "function") {
      const entry = item.webkitGetAsEntry();
      if (entry !== null) {
        entries.push(entry);
      }
    }
  }
  if (entries.length === 0) {
    const files = Array.from(transfer.files ?? []);
    if (files.length === 1 && isZip(files[0].name)) {
      await startZipScan(files[0]);
      return;
    }
    if (files.length > 0) {
      const picked: PickedFile[] = files.map((file) => ({
        path: file.name,
        file,
      }));
      await startFolderScan(picked);
      return;
    }
    statusLine.textContent = "Drop a folder or a .zip file.";
    return;
  }
  if (entries.length === 1 && entries[0].isFile && isZip(entries[0].name)) {
    const file = await entryFile(entries[0] as FileSystemFileEntry);
    await startZipScan(file);
    return;
  }
  const picked: PickedFile[] = [];
  try {
    for (const entry of entries) {
      if (entry.isDirectory) {
        const children = await readAllEntries(
          entry as FileSystemDirectoryEntry,
        );
        for (const child of children) {
          await walkEntry(child, "", picked);
        }
      } else if (entry.isFile) {
        const file = await entryFile(entry as FileSystemFileEntry);
        picked.push({ path: entry.name, file });
      }
    }
  } catch (error) {
    showError({
      error: "bad_input",
      message: `could not read dropped folder: ${String(error)}`,
    });
    return;
  }
  if (picked.length === 0) {
    statusLine.textContent = "Drop a folder or a .zip file.";
    return;
  }
  await startFolderScan(picked);
}

function makeElement<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const element = document.createElement(tag);
  if (className !== undefined) {
    element.className = className;
  }
  if (text !== undefined) {
    element.textContent = text;
  }
  return element;
}

function locationText(finding: FindingSummary): string {
  if (finding.location === null) {
    return "";
  }
  return `${finding.location.file}:${finding.location.line}`;
}

function severityBadge(severity: string): HTMLElement {
  return makeElement("span", `badge severity-${severity}`, severity);
}

function renderMeta(summary: Summary, skipped: Skipped): void {
  const counts = summary.counts;
  const parts = [
    `${formatNumber(counts.fail)} failing`,
    `${formatNumber(counts.pass)} passing`,
    `${formatNumber(counts.outside)} outside`,
    `${formatNumber(counts.inside)} inside`,
  ];
  if (skipped.total > 0) {
    parts.push(`${formatNumber(skipped.total)} skipped`);
  }
  reportMeta.textContent = parts.join(" · ");
}

function renderMatrix(summary: Summary): void {
  matrixTable.replaceChildren();
  const thead = makeElement("thead");
  const headRow = makeElement("tr");
  headRow.append(makeElement("th", undefined, "Exposure"));
  for (const severity of summary.severities) {
    headRow.append(
      makeElement("th", `severity-${severity}`, humanize(severity)),
    );
  }
  headRow.append(makeElement("th", undefined, "Total"));
  thead.append(headRow);
  matrixTable.append(thead);

  const tbody = makeElement("tbody");
  summary.exposures.forEach((exposure, rowIndex) => {
    const row = makeElement("tr");
    row.append(makeElement("th", undefined, humanize(exposure)));
    let total = 0;
    summary.severities.forEach((severity, columnIndex) => {
      const count = summary.matrix[rowIndex]?.[columnIndex] ?? 0;
      total += count;
      const className =
        count > 0 ? `count-nonzero severity-${severity}` : undefined;
      row.append(makeElement("td", className, String(count)));
    });
    row.append(
      makeElement("td", total > 0 ? "count-nonzero" : undefined, String(total)),
    );
    tbody.append(row);
  });
  matrixTable.append(tbody);
}

function renderTopOutside(summary: Summary): void {
  topOutsideList.replaceChildren();
  if (summary.top_outside.length === 0) {
    topOutsideList.append(
      makeElement("li", "status", "No Outside Findings."),
    );
    return;
  }
  for (const finding of summary.top_outside) {
    const item = makeElement("li");
    const head = makeElement("div");
    head.append(
      severityBadge(finding.severity),
      document.createTextNode(` ${finding.title}`),
    );
    const meta = makeElement("div", "meta");
    const bits = [
      finding.rule_id,
      humanize(finding.category),
      locationText(finding),
    ].filter((part) => part !== "");
    meta.textContent = bits.join(" · ");
    item.append(head, meta);
    topOutsideList.append(item);
  }
}

function populateCategories(findings: FindingSummary[]): void {
  const categories = Array.from(
    new Set(findings.map((finding) => finding.category)),
  ).sort();
  categoryFilter.replaceChildren();
  const all = makeElement("option", undefined, "All categories");
  all.value = "";
  categoryFilter.append(all);
  for (const category of categories) {
    const option = makeElement("option", undefined, humanize(category));
    option.value = category;
    categoryFilter.append(option);
  }
}

function findingText(finding: FindingSummary): string {
  return [
    finding.title,
    finding.description,
    finding.rule_id,
    finding.category,
    finding.severity,
    finding.status,
    finding.exposure,
    finding.confidence,
    finding.evidence.join(" "),
    finding.remediation,
    finding.cwe.join(" "),
    finding.assumptions.join(" "),
    locationText(finding),
  ]
    .join(" ")
    .toLowerCase();
}

function findingRow(finding: FindingSummary): HTMLTableRowElement {
  const row = makeElement("tr");
  const severityCell = makeElement("td");
  severityCell.append(severityBadge(finding.severity));
  const categoryCell = makeElement("td", undefined, humanize(finding.category));
  const findingCell = makeElement("td");
  findingCell.append(makeElement("div", "finding-title", finding.title));
  if (finding.description !== "") {
    findingCell.append(
      makeElement("div", "finding-description", finding.description),
    );
  }
  const metaBits = [finding.rule_id, finding.cwe.join(", ")].filter(
    (part) => part !== "",
  );
  if (metaBits.length > 0) {
    findingCell.append(
      makeElement("div", "finding-meta", metaBits.join(" · ")),
    );
  }
  const locationCell = makeElement("td", undefined, locationText(finding));
  const statusCell = makeElement("td", undefined, finding.status);
  const exposureCell = makeElement("td", undefined, finding.exposure);
  row.append(
    severityCell,
    categoryCell,
    findingCell,
    locationCell,
    statusCell,
    exposureCell,
  );
  return row;
}

function applyFilters(): void {
  if (current === null) {
    return;
  }
  const severity = severityFilter.value;
  const category = categoryFilter.value;
  const query = textFilter.value.trim().toLowerCase();
  const filtered = current.findings.filter((finding) => {
    if (severity !== "" && finding.severity !== severity) {
      return false;
    }
    if (category !== "" && finding.category !== category) {
      return false;
    }
    if (query !== "" && !findingText(finding).includes(query)) {
      return false;
    }
    return true;
  });
  findingsBody.replaceChildren();
  if (filtered.length === 0) {
    const row = makeElement("tr");
    const cell = makeElement(
      "td",
      "status",
      "No Findings match the filter.",
    );
    cell.colSpan = 6;
    row.append(cell);
    findingsBody.append(row);
  } else {
    for (const finding of filtered) {
      findingsBody.append(findingRow(finding));
    }
  }
  findingsCount.textContent = `Showing ${formatNumber(filtered.length)} of ${formatNumber(current.findings.length)}`;
}

function renderReport(message: ReportMessage): void {
  const report = JSON.parse(message.report) as Report;
  const summary = JSON.parse(message.summary) as Summary;
  current = {
    reportJson: message.report,
    markdown: message.markdown,
    findings: report.findings,
  };
  reportSection.hidden = false;
  useCliSection.hidden = true;
  progressBar.hidden = true;
  progressBar.value = 100;
  statusLine.textContent = "Scan complete.";
  renderMeta(summary, message.skipped);
  renderMatrix(summary);
  renderTopOutside(summary);
  populateCategories(report.findings);
  severityFilter.value = "";
  categoryFilter.value = "";
  textFilter.value = "";
  applyFilters();
}

function download(filename: string, content: string, type: string): void {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}

folderInput.addEventListener("change", () => {
  const list = folderInput.files;
  if (list === null || list.length === 0) {
    return;
  }
  const picked: PickedFile[] = [];
  for (const file of Array.from(list)) {
    const raw =
      file.webkitRelativePath !== "" ? file.webkitRelativePath : file.name;
    const path = stripRootSegment(raw);
    if (path !== "") {
      picked.push({ path, file });
    }
  }
  folderInput.value = "";
  void startFolderScan(picked);
});

zipInput.addEventListener("change", () => {
  const file = zipInput.files?.[0];
  zipInput.value = "";
  if (file !== undefined) {
    void startZipScan(file);
  }
});

dropZone.addEventListener("dragover", (event) => {
  event.preventDefault();
  dropZone.classList.add("dragging");
});

dropZone.addEventListener("dragleave", () => {
  dropZone.classList.remove("dragging");
});

dropZone.addEventListener("drop", (event) => {
  event.preventDefault();
  event.stopPropagation();
  dropZone.classList.remove("dragging");
  const transfer = event.dataTransfer;
  if (transfer !== null) {
    void handleDrop(transfer);
  }
});

window.addEventListener("dragover", (event) => {
  event.preventDefault();
});

window.addEventListener("drop", (event) => {
  event.preventDefault();
});

severityFilter.addEventListener("change", applyFilters);
categoryFilter.addEventListener("change", applyFilters);
textFilter.addEventListener("input", applyFilters);

downloadJsonButton.addEventListener("click", () => {
  if (current === null) {
    return;
  }
  download("zwei-report.json", current.reportJson, "application/json");
});

downloadMarkdownButton.addEventListener("click", () => {
  if (current === null) {
    return;
  }
  download("zwei-report.md", current.markdown, "text/markdown");
});
