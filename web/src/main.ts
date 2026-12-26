import init, {
  coverage as reportCoverage,
  jwt_inspect,
  markdown as reportMarkdown,
  paste,
  relabel,
  summary as reportSummary,
} from "./zwei_wasm.js";
import { loadLang, saveLang, translate } from "./i18n.js";
import type {
  ApiErrorBody,
  CoverageInfo,
  FindingSummary,
  IgnoreFile,
  Lang,
  LeftOutScanFile,
  ListingEntry,
  MainToWorker,
  ProgressMessage,
  Report,
  ScanFile,
  Summary,
  WorkerToMain,
} from "./protocol.js";

interface PickedFile {
  path: string;
  file: File | null;
}

type ReportSource =
  | { kind: "folder"; name: string }
  | { kind: "zip"; name: string }
  | { kind: "paste" }
  | { kind: "baas"; value: string };

interface ReportState {
  reportJson: string;
  markdown: string;
  findings: FindingSummary[];
  source: ReportSource;
}

interface JwtInspection {
  header: unknown;
  payload: unknown;
  signature_len: number;
  warnings: string[];
  iss: unknown;
}

type ReportMessage = Extract<WorkerToMain, { type: "report" }>;
type SelectedMessage = Extract<WorkerToMain, { type: "selected" }>;

interface Waiter {
  types: string[];
  resolve: (message: WorkerToMain) => void;
  reject: (error: ApiErrorBody) => void;
}

let currentLang: Lang = loadLang();

function t(key: string, vars?: Record<string, string>): string {
  return translate(currentLang, key, vars);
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
      this.fail({
        error: "scan",
        message: event.message || t("status.workerError"),
      });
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
    this.fail({ error: "scan", message: t("status.scanCancelled") });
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

const langToggle = byId<HTMLButtonElement>("lang-toggle");
const dropZone = byId<HTMLDivElement>("drop-zone");
const dropStateText = byId<HTMLSpanElement>("drop-state-text");
const folderInput = byId<HTMLInputElement>("folder-input");
const zipInput = byId<HTMLInputElement>("zip-input");
const statusLine = byId<HTMLParagraphElement>("status");
const progressBar = byId<HTMLProgressElement>("progress");
const useCliSection = byId<HTMLElement>("use-cli");
const useCliDetail = byId<HTMLParagraphElement>("use-cli-detail");
const toolStatus = byId<HTMLParagraphElement>("tool-status");
const tabButtons = [
  byId<HTMLButtonElement>("tab-paste"),
  byId<HTMLButtonElement>("tab-jwt"),
  byId<HTMLButtonElement>("tab-baas"),
];
const tabPanels = [
  byId<HTMLElement>("panel-paste"),
  byId<HTMLElement>("panel-jwt"),
  byId<HTMLElement>("panel-baas"),
];
const pasteText = byId<HTMLTextAreaElement>("paste-text");
const pasteCheckButton = byId<HTMLButtonElement>("paste-check");
const jwtText = byId<HTMLTextAreaElement>("jwt-text");
const jwtCheckButton = byId<HTMLButtonElement>("jwt-check");
const jwtResult = byId<HTMLDivElement>("jwt-result");
const baasKind = byId<HTMLSelectElement>("baas-kind");
const baasText = byId<HTMLTextAreaElement>("baas-text");
const baasCheckButton = byId<HTMLButtonElement>("baas-check");
const reportSection = byId<HTMLElement>("report");
const reportTitle = byId<HTMLHeadingElement>("report-title");
const reportMeta = byId<HTMLParagraphElement>("report-meta");
const reportCoverageBox = byId<HTMLDivElement>("report-coverage");
const reportCoverageText = byId<HTMLParagraphElement>("report-coverage-text");
const reportMissedWrap = byId<HTMLDivElement>("report-missed-wrap");
const reportMissedList = byId<HTMLUListElement>("report-missed");
const reportContext = byId<HTMLDivElement>("report-context");
const reportAppliedWrap = byId<HTMLDivElement>("report-applied-wrap");
const reportAppliedContext = byId<HTMLUListElement>("report-applied-context");
const reportSuppressedCount = byId<HTMLParagraphElement>(
  "report-suppressed-count",
);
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
let lastJwt: JwtInspection | null = null;
let lastCliError: ApiErrorBody | null = null;
let wasmStarted: Promise<unknown> | null = null;

type DropState = "idle" | "busy" | "done" | "error";
let dropState: DropState = "idle";
let dropSelectionName = "";
let dropSelectionDetail = "";

function renderDropState(): void {
  if (dropState === "idle") {
    dropStateText.textContent = "";
  } else if (dropState === "busy") {
    dropStateText.textContent = t("scan.selected", {
      name: dropSelectionName,
      detail: dropSelectionDetail,
    });
  } else if (dropState === "done") {
    dropStateText.textContent = t("scan.done", { name: dropSelectionName });
  } else {
    dropStateText.textContent = t("scan.error", { name: dropSelectionName });
  }
}

function setDropState(
  state: DropState,
  name: string,
  detail = "",
): void {
  dropState = state;
  dropSelectionName = name;
  dropSelectionDetail = detail;
  dropZone.classList.toggle("busy", state === "busy");
  dropZone.classList.toggle("done", state === "done");
  dropZone.classList.toggle("error", state === "error");
  renderDropState();
}

function applyText(): void {
  document.documentElement.lang = currentLang;
  document.title = t("app.pageTitle");
  for (const element of document.querySelectorAll<HTMLElement>("[data-i18n]")) {
    const key = element.getAttribute("data-i18n");
    if (key !== null) {
      element.textContent = t(key);
    }
  }
  for (const element of document.querySelectorAll<
    HTMLInputElement | HTMLTextAreaElement
  >("[data-i18n-placeholder]")) {
    const key = element.getAttribute("data-i18n-placeholder");
    if (key !== null) {
      element.placeholder = t(key);
    }
  }
  for (const element of document.querySelectorAll<HTMLElement>(
    "[data-i18n-aria-label]",
  )) {
    const key = element.getAttribute("data-i18n-aria-label");
    if (key !== null) {
      element.setAttribute("aria-label", t(key));
    }
  }
  for (const element of document.querySelectorAll<HTMLImageElement>(
    "[data-i18n-alt]",
  )) {
    const key = element.getAttribute("data-i18n-alt");
    if (key !== null) {
      element.alt = t(key);
    }
  }
  if (lastCliError !== null && !useCliSection.hidden) {
    useCliDetail.textContent = cliErrorDetail(lastCliError);
  }
  renderDropState();
}

function formatNumber(value: number): string {
  return value.toLocaleString(currentLang === "id" ? "id-ID" : "en-US");
}

function formatBytes(value: number): string {
  if (value >= 1024 * 1024) {
    return t("unit.mb", { value: (value / (1024 * 1024)).toFixed(1) });
  }
  if (value >= 1024) {
    return t("unit.kb", { value: (value / 1024).toFixed(1) });
  }
  return t("unit.bytes", { value: formatNumber(value) });
}

function fallbackLabel(value: string): string {
  const spaced = value.replace(/_/g, " ");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

function severityLabel(value: string): string {
  switch (value) {
    case "critical":
      return t("severity.critical");
    case "high":
      return t("severity.high");
    case "medium":
      return t("severity.medium");
    case "low":
      return t("severity.low");
    case "info":
      return t("severity.info");
    default:
      return fallbackLabel(value);
  }
}

function statusLabel(value: string): string {
  switch (value) {
    case "pass":
      return t("finding.status.pass");
    case "fail":
      return t("finding.status.fail");
    case "info":
      return t("finding.status.info");
    case "skipped":
      return t("finding.status.skipped");
    case "error":
      return t("finding.status.error");
    default:
      return fallbackLabel(value);
  }
}

function exposureLabel(value: string): string {
  switch (value) {
    case "internet":
      return t("exposure.internet");
    case "repo":
      return t("exposure.repo");
    case "content":
      return t("exposure.content");
    case "network":
      return t("exposure.network");
    case "local":
      return t("exposure.local");
    default:
      return fallbackLabel(value);
  }
}

function categoryLabel(value: string): string {
  switch (value) {
    case "secrets":
      return t("category.secrets");
    case "client_exposure":
      return t("category.client_exposure");
    case "config":
      return t("category.config");
    case "ai_leak":
      return t("category.ai_leak");
    case "llm_app":
      return t("category.llm_app");
    case "cost":
      return t("category.cost");
    case "auth":
      return t("category.auth");
    case "crypto":
      return t("category.crypto");
    case "injection":
      return t("category.injection");
    case "dependencies":
      return t("category.dependencies");
    case "supply_chain":
      return t("category.supply_chain");
    default:
      return fallbackLabel(value);
  }
}

function warningText(warning: string): string {
  switch (warning) {
    case "alg_none":
      return t("jwt.warning.algNone");
    case "service_role":
      return t("jwt.warning.serviceRole");
    case "no_exp":
      return t("jwt.warning.noExp");
    case "expired":
      return t("jwt.warning.expired");
    default:
      return warning;
  }
}

function isToolSource(source: ReportSource): boolean {
  return source.kind === "paste" || source.kind === "baas";
}

function sourceLabel(source: ReportSource): string {
  switch (source.kind) {
    case "folder":
    case "zip":
      return source.name;
    case "paste":
      return t("report.source.pasted");
    case "baas":
      switch (source.value) {
        case "supabase_sql":
          return t("report.source.supabaseSql");
        case "firestore_rules":
          return t("report.source.firestoreRules");
        case "rtdb_json":
          return t("report.source.rtdbJson");
        default:
          return fallbackLabel(source.value);
      }
  }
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
/** Bytes read of a large file to decide binary versus text: 8 KiB. */
const BINARY_SNIFF_BYTES = 8 * 1024;
/**
 * Raw bytes read of a root `zwei.toml`: one more than the CLI's 64 KiB
 * limit, so an oversized file is refused instead of loaded whole.
 */
const MAX_CONTEXT_READ_BYTES = 64 * 1024 + 1;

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

function parseErrorBody(value: unknown): ApiErrorBody | null {
  if (value !== null && typeof value === "object") {
    const record = value as { error?: unknown; message?: unknown };
    if (
      (record.error === "use_cli" ||
        record.error === "bad_input" ||
        record.error === "scan") &&
      typeof record.message === "string"
    ) {
      return value as ApiErrorBody;
    }
  }
  return null;
}

function toApiError(error: unknown): ApiErrorBody {
  if (typeof error === "string") {
    try {
      const parsed: unknown = JSON.parse(error);
      const body = parseErrorBody(parsed);
      if (body !== null) {
        return body;
      }
    } catch {
      // Plain string from the wasm bridge or the browser.
    }
    return { error: "bad_input", message: error };
  }
  const body = parseErrorBody(error);
  if (body !== null) {
    return body;
  }
  if (error instanceof Error) {
    return { error: "scan", message: error.message };
  }
  return { error: "scan", message: String(error) };
}

function resetView(): void {
  current = null;
  lastCliError = null;
  reportSection.hidden = true;
  reportContext.hidden = true;
  useCliSection.hidden = true;
  progressBar.hidden = true;
  progressBar.removeAttribute("value");
  progressBar.value = 0;
  statusLine.textContent = "";
}

function setBusy(value: boolean): void {
  busy = value;
  langToggle.disabled = value;
  folderInput.disabled = value;
  zipInput.disabled = value;
  dropZone.classList.toggle("busy", value);
  pasteCheckButton.disabled = value;
  jwtCheckButton.disabled = value;
  baasCheckButton.disabled = value;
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
    statusLine.textContent = t("status.scanningFiles", {
      done: formatNumber(update.done),
      total: formatNumber(update.total),
    });
  } else if (update.phase === "scanning") {
    statusLine.textContent = t("status.scanning");
  } else if (update.phase === "finishing") {
    statusLine.textContent = t("status.finishing");
  } else if (update.phase === "zip") {
    statusLine.textContent = t("status.zip");
  } else {
    statusLine.textContent = t("status.loading");
  }
}

function cliErrorDetail(error: ApiErrorBody): string {
  const parts: string[] = [];
  if (typeof error.files === "number") {
    parts.push(t("cli.files", { count: formatNumber(error.files) }));
  }
  if (typeof error.bytes === "number") {
    parts.push(formatBytes(error.bytes));
  }
  const limits: string[] = [];
  if (typeof error.max_files === "number") {
    limits.push(t("cli.files", { count: formatNumber(error.max_files) }));
  }
  if (typeof error.max_bytes === "number") {
    limits.push(formatBytes(error.max_bytes));
  }
  const size = parts.length > 0 ? ` (${parts.join(", ")})` : "";
  const limit =
    limits.length > 0
      ? t("cli.limit", { limits: limits.join(t("cli.or")) })
      : "";
  const next =
    typeof error.files === "number"
      ? t("cli.nextFolder")
      : t("cli.nextZip");
  return t("cli.tooLarge", { size, limit, next });
}

function showError(error: ApiErrorBody): void {
  reportSection.hidden = true;
  progressBar.hidden = true;
  if (error.error === "use_cli") {
    lastCliError = error;
    useCliSection.hidden = false;
    useCliDetail.textContent = cliErrorDetail(error);
    statusLine.textContent = t("cli.tooLargeShort");
  } else {
    lastCliError = null;
    useCliSection.hidden = true;
    statusLine.textContent = t("status.error", { message: error.message });
  }
}

interface DropSelection {
  name: string;
  detail: string;
}

async function runWithSession(
  selection: DropSelection,
  task: (session: Session) => Promise<void>,
): Promise<void> {
  if (busy) {
    return;
  }
  setBusy(true);
  resetView();
  setDropState("busy", selection.name, selection.detail);
  const session = new Session();
  session.onProgress = handleProgress;
  try {
    await task(session);
    setDropState("done", selection.name);
  } catch (error) {
    showError(toApiError(error));
    setDropState("error", selection.name);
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
        entry.item.file !== null &&
        entry.item.file.size <= MAX_FILE_BYTES &&
        !ignoreUnderPrunedDir(entry.item.path),
    )
    .sort((a, b) => a.item.path.localeCompare(b.item.path));
  const ignores: IgnoreFile[] = [];
  for (const entry of found) {
    try {
      if (entry.item.file !== null) {
        ignores.push({ dir: entry.dir, text: await entry.item.file.text() });
      }
    } catch {
      // An unreadable ignore file does not stop the scan.
    }
  }
  return ignores;
}

async function readGitmodules(picked: PickedFile[]): Promise<string> {
  const item = picked.find((entry) => entry.path === ".gitmodules");
  if (
    item === undefined ||
    item.file === null ||
    item.file.size > MAX_FILE_BYTES
  ) {
    return "";
  }
  try {
    const buffer = await item.file.arrayBuffer();
    return new TextDecoder("utf-8", { fatal: true }).decode(buffer);
  } catch {
    return "";
  }
}

function startFolderScan(
  picked: PickedFile[],
  folderName: string,
): Promise<void> {
  const selection: DropSelection = {
    name: folderName,
    detail: t("cli.files", { count: formatNumber(picked.length) }),
  };
  return runWithSession(selection, async (session) => {
    if (picked.length === 0) {
      statusLine.textContent = t("status.noFiles");
      return;
    }
    statusLine.textContent = t("status.readingIgnores");
    const ignores = await readIgnores(picked);
    const gitmodules = await readGitmodules(picked);
    const listing: ListingEntry[] = picked.map((item) => ({
      path: item.path,
      size: item.file === null ? 0 : item.file.size,
    }));
    session.send({ type: "select", listing, ignores, gitmodules });
    const selected: SelectedMessage = await session.wait("selected");
    if (selected.files.length === 0) {
      statusLine.textContent = t("status.noScannable");
    }
    const byPath = new Map<string, File>();
    for (const item of picked) {
      if (item.file !== null) {
        byPath.set(item.path, item.file);
      }
    }
    const contextFile = picked.find((item) => item.path === "zwei.toml");
    let contextUnread = false;
    const chosen: PickedFile[] = [];
    const unreadPaths: string[] = [];
    for (const path of selected.files) {
      const file = byPath.get(path);
      if (file === undefined) {
        if (path === "zwei.toml") {
          contextUnread = true;
        } else {
          unreadPaths.push(path);
        }
      } else {
        chosen.push({ path, file });
      }
    }
    statusLine.textContent = t("status.scanningCount", {
      count: formatNumber(chosen.length + selected.too_large.length),
    });
    progressBar.hidden = false;
    progressBar.max = 100;
    progressBar.value = 0;
    session.send({ type: "scan-begin", lang: currentLang, total: chosen.length });
    if (selected.depth_limit) {
      session.send({ type: "scan-depth-limit" });
    }
    if (selected.git_root) {
      session.send({ type: "scan-git-root" });
    }
    if (selected.nested_repos.length > 0) {
      session.send({ type: "scan-nested", paths: selected.nested_repos });
    }
    const leftOut: LeftOutScanFile[] = [];
    for (const item of selected.left_out) {
      if (item.size > MAX_FILE_BYTES) {
        leftOut.push({ path: item.path, size: item.size, buffer: null });
        continue;
      }
      const file = byPath.get(item.path);
      if (file === undefined) {
        leftOut.push({
          path: item.path,
          size: item.size,
          buffer: null,
          unreadable: true,
        });
        continue;
      }
      try {
        const buffer = await file.arrayBuffer();
        leftOut.push({ path: item.path, size: item.size, buffer });
      } catch {
        leftOut.push({
          path: item.path,
          size: item.size,
          buffer: null,
          unreadable: true,
        });
      }
    }
    if (leftOut.length > 0) {
      const transfer = leftOut
        .map((item) => item.buffer)
        .filter((buffer): buffer is ArrayBuffer => buffer !== null);
      session.send({ type: "scan-left-out", files: leftOut }, transfer);
    }
    const large: ScanFile[] = [];
    for (const item of selected.too_large) {
      const file = byPath.get(item.path);
      if (file === undefined) {
        unreadPaths.push(item.path);
        continue;
      }
      try {
        const buffer = await file.slice(0, BINARY_SNIFF_BYTES).arrayBuffer();
        large.push({ path: item.path, buffer });
      } catch {
        unreadPaths.push(item.path);
      }
    }
    if (large.length > 0) {
      session.send(
        { type: "scan-large", files: large },
        large.map((file) => file.buffer),
      );
    }
    if (!selected.files.includes("zwei.toml") && contextFile !== undefined) {
      if (contextFile.file === null) {
        contextUnread = true;
      } else {
        try {
          const bytes = await contextFile.file
            .slice(0, MAX_CONTEXT_READ_BYTES)
            .arrayBuffer();
          session.send({ type: "scan-context", bytes }, [bytes]);
        } catch {
          contextUnread = true;
        }
      }
    }
    const batchSize = 25;
    for (let offset = 0; offset < chosen.length; offset += batchSize) {
      const batch = chosen.slice(offset, offset + batchSize);
      const files: ScanFile[] = [];
      for (const item of batch) {
        if (item.file === null) {
          if (item.path === "zwei.toml") {
            contextUnread = true;
          } else {
            unreadPaths.push(item.path);
          }
          continue;
        }
        try {
          const buffer = await item.file.arrayBuffer();
          files.push({ path: item.path, buffer });
        } catch {
          if (item.path === "zwei.toml") {
            contextUnread = true;
          } else {
            unreadPaths.push(item.path);
          }
        }
      }
      if (files.length > 0) {
        session.send(
          { type: "scan-add", files },
          files.map((file) => file.buffer),
        );
        await session.wait("added");
      }
    }
    if (unreadPaths.length > 0) {
      session.send({ type: "scan-unread", paths: unreadPaths });
    }
    if (contextUnread) {
      session.send({ type: "scan-context-unread", reason: "unreadable" });
    }
    session.send({ type: "scan-finish" });
    const report: ReportMessage = await session.wait("report");
    displayReport(
      report.report,
      report.summary,
      report.markdown,
      report.coverage,
      { kind: "folder", name: folderName },
    );
  });
}

function startZipScan(file: File): Promise<void> {
  const selection: DropSelection = {
    name: file.name,
    detail: formatBytes(file.size),
  };
  return runWithSession(selection, async (session) => {
    if (file.size > MAX_ZIP_BYTES) {
      throw {
        error: "use_cli",
        message: t("cli.zipTooLarge"),
        bytes: file.size,
        max_bytes: MAX_ZIP_BYTES,
      } satisfies ApiErrorBody;
    }
    statusLine.textContent = t("status.readingZip");
    progressBar.hidden = false;
    progressBar.removeAttribute("value");
    const bytes = await file.arrayBuffer();
    session.send({ type: "scan-zip", lang: currentLang, bytes }, [bytes]);
    const report: ReportMessage = await session.wait("report");
    displayReport(
      report.report,
      report.summary,
      report.markdown,
      report.coverage,
      { kind: "zip", name: file.name },
    );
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
    try {
      out.push({ path, file: await entryFile(entry as FileSystemFileEntry) });
    } catch {
      out.push({ path, file: null });
    }
  } else if (entry.isDirectory && isPrunedDir(entry.name)) {
    // Like the CLI walk: never enter it, but `.git/info/exclude` still
    // applies to the files around it. A nested repository without that file
    // would be missed, so list the `.git` directory itself too.
    if (entry.name === ".git") {
      out.push({ path: `${path}/`, file: new File([], "") });
      const exclude = await excludeFile(entry as FileSystemDirectoryEntry);
      if (exclude !== null) {
        out.push({ path: `${path}/info/exclude`, file: exclude });
      }
    }
  } else if (entry.isDirectory) {
    try {
      const children = await readAllEntries(entry as FileSystemDirectoryEntry);
      for (const child of children) {
        await walkEntry(child, path, out);
      }
    } catch {
      out.push({ path: `${path}/`, file: null });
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
      await startFolderScan(picked, files[0].name);
      return;
    }
    statusLine.textContent = t("status.dropPrompt");
    return;
  }
  if (entries.length === 1 && entries[0].isFile && isZip(entries[0].name)) {
    const file = await entryFile(entries[0] as FileSystemFileEntry);
    await startZipScan(file);
    return;
  }
  const picked: PickedFile[] = [];
  const folderName = entries[0].name;
  try {
    for (const entry of entries) {
      if (entry.isDirectory) {
        try {
          const children = await readAllEntries(
            entry as FileSystemDirectoryEntry,
          );
          for (const child of children) {
            await walkEntry(child, "", picked);
          }
        } catch {
          picked.push({ path: `${normalizePath(entry.name)}/`, file: null });
        }
      } else if (entry.isFile) {
        try {
          const file = await entryFile(entry as FileSystemFileEntry);
          picked.push({ path: entry.name, file });
        } catch {
          picked.push({ path: entry.name, file: null });
        }
      }
    }
  } catch (error) {
    reportSection.hidden = true;
    progressBar.hidden = true;
    useCliSection.hidden = true;
    lastCliError = null;
    statusLine.textContent = t("status.dropError", {
      message: String(error),
    });
    setDropState("error", folderName);
    return;
  }
  if (picked.length === 0) {
    statusLine.textContent = t("status.dropPrompt");
    return;
  }
  await startFolderScan(picked, folderName);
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
  return makeElement(
    "span",
    `badge severity-${severity}`,
    severityLabel(severity),
  );
}

function renderMeta(summary: Summary): void {
  const counts = summary.counts;
  const parts = [
    t("meta.failing", { count: formatNumber(counts.fail) }),
    t("meta.passing", { count: formatNumber(counts.pass) }),
    t("meta.outside", { count: formatNumber(counts.outside) }),
    t("meta.inside", { count: formatNumber(counts.inside) }),
  ];
  reportMeta.textContent = parts.join(" · ");
}

function renderMatrix(summary: Summary): void {
  matrixTable.replaceChildren();
  const thead = makeElement("thead");
  const headRow = makeElement("tr");
  headRow.append(makeElement("th", undefined, t("report.matrixExposure")));
  for (const severity of summary.severities) {
    headRow.append(
      makeElement("th", `severity-${severity}`, severityLabel(severity)),
    );
  }
  headRow.append(makeElement("th", undefined, t("report.matrixTotal")));
  thead.append(headRow);
  matrixTable.append(thead);

  const tbody = makeElement("tbody");
  summary.exposures.forEach((exposure, rowIndex) => {
    const row = makeElement("tr");
    row.append(makeElement("th", undefined, exposureLabel(exposure)));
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
      makeElement("li", "status", t("report.noOutside")),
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
      categoryLabel(finding.category),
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
  const all = makeElement("option", undefined, t("filter.allCategories"));
  all.value = "";
  categoryFilter.append(all);
  for (const category of categories) {
    const option = makeElement("option", undefined, categoryLabel(category));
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
  const categoryCell = makeElement("td", undefined, categoryLabel(finding.category));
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
  const statusCell = makeElement("td", undefined, statusLabel(finding.status));
  const exposureCell = makeElement("td", undefined, exposureLabel(finding.exposure));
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
    const cell = makeElement("td", "status", t("filter.noMatch"));
    cell.colSpan = 6;
    row.append(cell);
    findingsBody.append(row);
  } else {
    for (const finding of filtered) {
      findingsBody.append(findingRow(finding));
    }
  }
  findingsCount.textContent = t("filter.showing", {
    shown: formatNumber(filtered.length),
    total: formatNumber(current.findings.length),
  });
}

function renderReportContext(report: Report): void {
  const applied = report.applied_context;
  const suppressed = report.suppressed.length;
  reportAppliedWrap.hidden = applied.length === 0;
  reportAppliedContext.replaceChildren();
  for (const entry of applied) {
    reportAppliedContext.append(makeElement("li", undefined, entry));
  }
  reportSuppressedCount.hidden = suppressed === 0;
  reportSuppressedCount.textContent = t("report.suppressedCount", {
    count: formatNumber(suppressed),
  });
  reportContext.hidden = applied.length === 0 && suppressed === 0;
}

function renderCoverage(info: CoverageInfo, source: ReportSource): void {
  if (isToolSource(source)) {
    reportCoverageBox.hidden = true;
    reportCoverageText.textContent = "";
    reportMissedList.replaceChildren();
    reportMissedWrap.hidden = true;
    return;
  }
  reportCoverageBox.hidden = false;
  reportCoverageText.textContent = t("report.coverage", { text: info.text });
  reportMissedList.replaceChildren();
  for (const missed of info.missed) {
    const item = makeElement("li");
    const path = makeElement("span", "missed-path", missed.path);
    const reason = makeElement("span", "missed-reason", missed.reason);
    item.append(path, document.createTextNode(" — "), reason);
    reportMissedList.append(item);
  }
  reportMissedWrap.hidden = info.missed.length === 0;
}

function displayReport(
  reportJson: string,
  summaryJson: string,
  markdownText: string,
  coverageInfo: CoverageInfo,
  source: ReportSource,
): void {
  const report = JSON.parse(reportJson) as Report;
  const summary = JSON.parse(summaryJson) as Summary;
  const fromTool = isToolSource(source);
  current = {
    reportJson,
    markdown: markdownText,
    findings: report.findings,
    source,
  };
  reportSection.hidden = false;
  useCliSection.hidden = true;
  lastCliError = null;
  progressBar.hidden = true;
  progressBar.value = 100;
  reportTitle.textContent = t("report.titleWithSource", {
    title: t("report.title"),
    source: sourceLabel(source),
  });
  statusLine.textContent = fromTool ? t("tool.done") : t("report.complete");
  renderMeta(summary);
  renderCoverage(coverageInfo, source);
  renderReportContext(report);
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

function ensureWasm(): Promise<unknown> {
  if (wasmStarted === null) {
    wasmStarted = init().catch((error: unknown) => {
      wasmStarted = null;
      throw error;
    });
  }
  return wasmStarted;
}

function showToolReport(reportJson: string, source: ReportSource): void {
  const summaryJson = reportSummary(reportJson);
  const markdownText = reportMarkdown(reportJson, currentLang);
  const coverageInfo = JSON.parse(
    reportCoverage(reportJson, currentLang),
  ) as CoverageInfo;
  displayReport(reportJson, summaryJson, markdownText, coverageInfo, source);
}

async function checkPaste(): Promise<void> {
  if (busy) {
    return;
  }
  const text = pasteText.value;
  if (text.trim() === "") {
    toolStatus.textContent = t("paste.empty");
    return;
  }
  toolStatus.textContent = t("tool.checking");
  try {
    await ensureWasm();
    const reportJson = paste("secrets", text, currentLang);
    showToolReport(reportJson, { kind: "paste" });
    toolStatus.textContent = "";
  } catch (error) {
    const err = toApiError(error);
    toolStatus.textContent = t("tool.error", { message: err.message });
  }
}

async function checkBaas(): Promise<void> {
  if (busy) {
    return;
  }
  const text = baasText.value;
  if (text.trim() === "") {
    toolStatus.textContent = t("baas.empty");
    return;
  }
  toolStatus.textContent = t("tool.checking");
  try {
    await ensureWasm();
    const reportJson = paste(baasKind.value, text, currentLang);
    showToolReport(reportJson, { kind: "baas", value: baasKind.value });
    toolStatus.textContent = "";
  } catch (error) {
    const err = toApiError(error);
    toolStatus.textContent = t("tool.error", { message: err.message });
  }
}

function renderJwt(inspection: JwtInspection): void {
  jwtResult.replaceChildren();
  jwtResult.append(makeElement("h3", undefined, t("jwt.warnings")));
  if (inspection.warnings.length === 0) {
    jwtResult.append(
      makeElement("p", "status", t("jwt.noWarnings")),
    );
  } else {
    const list = makeElement("ul", "jwt-warnings");
    for (const warning of inspection.warnings) {
      list.append(makeElement("li", undefined, warningText(warning)));
    }
    jwtResult.append(list);
  }
  jwtResult.append(makeElement("h3", undefined, t("jwt.header")));
  jwtResult.append(
    makeElement(
      "pre",
      "jwt-json",
      JSON.stringify(inspection.header, null, 2),
    ),
  );
  jwtResult.append(makeElement("h3", undefined, t("jwt.payload")));
  jwtResult.append(
    makeElement(
      "pre",
      "jwt-json",
      JSON.stringify(inspection.payload, null, 2),
    ),
  );
  const signature = makeElement("p", "jwt-meta");
  signature.append(
    makeElement("strong", undefined, t("jwt.signature")),
    document.createTextNode(
      `: ${t("jwt.signatureLength", {
        len: String(inspection.signature_len),
      })}`,
    ),
  );
  jwtResult.append(signature);
  if (inspection.iss !== null && inspection.iss !== undefined) {
    const issuerText =
      typeof inspection.iss === "string"
        ? inspection.iss
        : JSON.stringify(inspection.iss);
    const issuer = makeElement("p", "jwt-meta");
    issuer.append(
      makeElement("strong", undefined, t("jwt.issuer")),
      document.createTextNode(`: ${issuerText}`),
    );
    jwtResult.append(issuer);
  }
}

async function checkJwt(): Promise<void> {
  if (busy) {
    return;
  }
  const text = jwtText.value;
  if (text.trim() === "") {
    jwtResult.replaceChildren();
    lastJwt = null;
    toolStatus.textContent = t("jwt.empty");
    return;
  }
  toolStatus.textContent = t("tool.checking");
  try {
    await ensureWasm();
    const resultJson = jwt_inspect(text, Date.now() / 1000);
    const inspection = JSON.parse(resultJson) as JwtInspection;
    lastJwt = inspection;
    renderJwt(inspection);
    toolStatus.textContent = "";
  } catch (error) {
    lastJwt = null;
    jwtResult.replaceChildren();
    const err = toApiError(error);
    toolStatus.textContent = t("jwt.error", { message: err.message });
  }
}

function clearToolReport(): void {
  if (current === null || !isToolSource(current.source)) {
    return;
  }
  current = null;
  reportSection.hidden = true;
  reportTitle.textContent = "";
  reportMeta.textContent = "";
  statusLine.textContent = "";
}

function selectTab(index: number): void {
  if (tabButtons[index].getAttribute("aria-selected") !== "true") {
    clearToolReport();
  }
  tabButtons.forEach((button, position) => {
    const active = position === index;
    button.setAttribute("aria-selected", active ? "true" : "false");
    button.classList.toggle("active", active);
    tabPanels[position].hidden = !active;
  });
}

async function setLang(next: Lang): Promise<void> {
  if (next === currentLang || busy) {
    return;
  }
  currentLang = next;
  saveLang(next);
  applyText();
  const open = current;
  if (open !== null) {
    try {
      await ensureWasm();
      const relabeled = relabel(open.reportJson, currentLang);
      const summaryJson = reportSummary(relabeled);
      const markdownText = reportMarkdown(relabeled, currentLang);
      const coverageInfo = JSON.parse(
        reportCoverage(relabeled, currentLang),
      ) as CoverageInfo;
      displayReport(
        relabeled,
        summaryJson,
        markdownText,
        coverageInfo,
        open.source,
      );
    } catch (error) {
      const err = toApiError(error);
      statusLine.textContent = t("status.error", { message: err.message });
    }
  }
  if (lastJwt !== null) {
    renderJwt(lastJwt);
  }
}

folderInput.addEventListener("change", () => {
  const list = folderInput.files;
  if (list === null || list.length === 0) {
    return;
  }
  const picked: PickedFile[] = [];
  let folderName = "";
  for (const file of Array.from(list)) {
    const raw =
      file.webkitRelativePath !== "" ? file.webkitRelativePath : file.name;
    if (folderName === "") {
      folderName = raw.split("/")[0] ?? raw;
    }
    const path = stripRootSegment(raw);
    if (path !== "") {
      picked.push({ path, file });
    }
  }
  folderInput.value = "";
  void startFolderScan(picked, folderName);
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

tabButtons.forEach((button, index) => {
  button.addEventListener("click", () => selectTab(index));
});

pasteCheckButton.addEventListener("click", () => {
  void checkPaste();
});

jwtCheckButton.addEventListener("click", () => {
  void checkJwt();
});

baasCheckButton.addEventListener("click", () => {
  void checkBaas();
});

langToggle.addEventListener("click", () => {
  void setLang(currentLang === "en" ? "id" : "en");
});

applyText();
selectTab(0);
