import init, { Scanner, coverage, markdown, select, summary } from "./zwei_wasm.js";
import type {
  ApiErrorBody,
  CoverageInfo,
  IgnoreFile,
  Lang,
  LeftOutScanFile,
  ListingEntry,
  MainToWorker,
  Phase,
  ProgressMessage,
  ScanFile,
  Selection,
  WorkerToMain,
} from "./protocol.js";

interface WorkerScope {
  onmessage: ((event: MessageEvent<MainToWorker>) => void) | null;
  postMessage(message: WorkerToMain, transfer?: Transferable[]): void;
}

const ctx = self as unknown as WorkerScope;

let started: Promise<unknown> | null = null;
let scanner: Scanner | null = null;
let scanLang: Lang = "en";
let scanTotal = 0;
let scanDone = 0;

function ready(): Promise<unknown> {
  if (started === null) {
    started = init();
  }
  return started;
}

function post(message: WorkerToMain, transfer?: Transferable[]): void {
  ctx.postMessage(message, transfer);
}

function progress(
  phase: Phase,
  done: number,
  total: number,
  message?: string,
): void {
  const update: ProgressMessage = { type: "progress", phase, done, total };
  if (message !== undefined) {
    update.message = message;
  }
  post(update);
}

async function handleSelect(
  listing: ListingEntry[],
  ignores: IgnoreFile[],
  gitmodules: string,
): Promise<void> {
  await ready();
  const result = select(
    JSON.stringify(listing),
    JSON.stringify(ignores),
    gitmodules,
  );
  const parsed = JSON.parse(result) as Selection;
  post({
    type: "selected",
    files: parsed.files,
    total_bytes: parsed.total_bytes,
    too_large: parsed.too_large,
    depth_limit: parsed.depth_limit,
    git_root: parsed.git_root,
    nested_repos: parsed.nested_repos,
    left_out: parsed.left_out,
  });
}

async function handleBegin(lang: Lang, total: number): Promise<void> {
  await ready();
  if (scanner !== null) {
    scanner.free();
    scanner = null;
  }
  scanner = new Scanner(lang);
  scanLang = lang;
  scanTotal = total;
  scanDone = 0;
  progress("scanning", 0, total);
}

function handleAdd(files: ScanFile[]): void {
  if (scanner === null) {
    throw new Error("scan has not started");
  }
  try {
    for (const file of files) {
      scanner.add_file(file.path, new Uint8Array(file.buffer));
      scanDone += 1;
      progress("scanning", scanDone, scanTotal);
    }
  } catch (error) {
    scanner.free();
    scanner = null;
    throw error;
  }
  post({ type: "added", done: scanDone });
}

function handleLarge(files: ScanFile[]): void {
  if (scanner === null) {
    throw new Error("scan has not started");
  }
  for (const file of files) {
    scanner.add_large_file(file.path, new Uint8Array(file.buffer));
  }
}

function handleUnread(paths: string[]): void {
  if (scanner === null) {
    throw new Error("scan has not started");
  }
  for (const path of paths) {
    scanner.add_unread_file(path);
  }
}

function handleDepthLimit(): void {
  if (scanner === null) {
    throw new Error("scan has not started");
  }
  scanner.set_depth_limit();
}

function handleGitRoot(): void {
  if (scanner === null) {
    throw new Error("scan has not started");
  }
  scanner.set_git_root();
}

function handleContext(bytes: ArrayBuffer): void {
  if (scanner === null) {
    throw new Error("scan has not started");
  }
  scanner.add_context(new Uint8Array(bytes));
}

function handleContextUnread(reason: string): void {
  if (scanner === null) {
    throw new Error("scan has not started");
  }
  scanner.refuse_context(reason);
}

function handleNested(paths: string[]): void {
  if (scanner === null) {
    throw new Error("scan has not started");
  }
  for (const path of paths) {
    scanner.add_nested_repo(path);
  }
}

function handleLeftOut(files: LeftOutScanFile[]): void {
  if (scanner === null) {
    throw new Error("scan has not started");
  }
  for (const file of files) {
    if (file.buffer === null) {
      if (file.unreadable === true) {
        scanner.add_unreadable_file(file.path);
        continue;
      }
      scanner.add_left_out_file(file.path, file.size, new Uint8Array(0));
      continue;
    }
    const bytes = new Uint8Array(file.buffer);
    scanner.add_left_out_file(file.path, file.size, bytes);
  }
}

function emitReport(scan: Scanner, lang: Lang): void {
  progress("finishing", 0, 1);
  const report = scan.finish();
  const summaryJson = summary(report);
  const markdownText = markdown(report, lang);
  const coverageInfo = JSON.parse(coverage(report, lang)) as CoverageInfo;
  post({
    type: "report",
    report,
    summary: summaryJson,
    markdown: markdownText,
    coverage: coverageInfo,
  });
}

function handleFinish(): void {
  const scan = scanner;
  scanner = null;
  if (scan === null) {
    throw new Error("scan has not started");
  }
  emitReport(scan, scanLang);
}

async function handleZip(lang: Lang, bytes: ArrayBuffer): Promise<void> {
  await ready();
  progress("zip", 0, 1);
  const scan = new Scanner(lang);
  try {
    scan.add_zip(new Uint8Array(bytes));
  } catch (error) {
    scan.free();
    throw error;
  }
  progress("scanning", 1, 1);
  emitReport(scan, lang);
}

function normalizeError(error: unknown): ApiErrorBody {
  if (typeof error === "string") {
    try {
      const parsed: unknown = JSON.parse(error);
      if (parsed !== null && typeof parsed === "object") {
        const record = parsed as Record<string, unknown>;
        const code = record.error;
        if (
          (code === "use_cli" || code === "bad_input" || code === "scan") &&
          typeof record.message === "string"
        ) {
          return record as unknown as ApiErrorBody;
        }
      }
    } catch {
      // Plain string from the wasm bridge or the browser.
    }
    return { error: "bad_input", message: error };
  }
  if (error instanceof Error) {
    return { error: "scan", message: error.message };
  }
  return { error: "scan", message: String(error) };
}

async function handle(message: MainToWorker): Promise<void> {
  try {
    switch (message.type) {
      case "select":
        await handleSelect(
          message.listing,
          message.ignores,
          message.gitmodules,
        );
        break;
      case "scan-begin":
        await handleBegin(message.lang, message.total);
        break;
      case "scan-add":
        handleAdd(message.files);
        break;
      case "scan-large":
        handleLarge(message.files);
        break;
      case "scan-unread":
        handleUnread(message.paths);
        break;
      case "scan-depth-limit":
        handleDepthLimit();
        break;
      case "scan-git-root":
        handleGitRoot();
        break;
      case "scan-left-out":
        handleLeftOut(message.files);
        break;
      case "scan-nested":
        handleNested(message.paths);
        break;
      case "scan-context":
        handleContext(message.bytes);
        break;
      case "scan-context-unread":
        handleContextUnread(message.reason);
        break;
      case "scan-finish":
        handleFinish();
        break;
      case "scan-zip":
        await handleZip(message.lang, message.bytes);
        break;
    }
  } catch (error) {
    if (scanner !== null) {
      scanner.free();
      scanner = null;
    }
    post({ type: "error", error: normalizeError(error) });
  }
}

let chain: Promise<void> = Promise.resolve();

ctx.onmessage = (event: MessageEvent<MainToWorker>) => {
  const message = event.data;
  chain = chain.then(() => handle(message));
};
