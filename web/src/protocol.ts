export type Lang = "en" | "id";

export interface ListingEntry {
  path: string;
  size: number;
}

export interface IgnoreFile {
  dir: string;
  text: string;
}

export interface Selection {
  files: string[];
  total_bytes: number;
  too_large: ListingEntry[];
  depth_limit: boolean;
  git_root: boolean;
  nested_repos: string[];
  left_out: ListingEntry[];
}

export interface CoverageInfo {
  state: string;
  text: string;
  missed: Array<{ path: string; reason: string }>;
}

export interface ApiErrorBody {
  error: "use_cli" | "bad_input" | "scan";
  message: string;
  files?: number;
  bytes?: number;
  max_files?: number;
  max_bytes?: number;
}

export interface FindingSummary {
  rule_id: string;
  fingerprint: string;
  area: string;
  category: string;
  severity: string;
  status: string;
  confidence: string;
  exposure: string;
  assumptions: string[];
  title: string;
  description: string;
  evidence: string[];
  remediation: string;
  location: {
    file: string;
    line: number;
    column: number;
    snippet: string[];
  } | null;
  http: unknown;
  cwe: string[];
  owasp: string[];
  cvss: string | null;
  needs_root: boolean;
}

export interface Report {
  version: number;
  zwei_version: string;
  targets: unknown[];
  started_at: number;
  finished_at: number;
  findings: FindingSummary[];
  attack_paths: unknown[];
  applied_context: string[];
  suppressed: unknown[];
}

export interface Summary {
  exposures: string[];
  severities: string[];
  matrix: number[][];
  top_outside: FindingSummary[];
  counts: {
    pass: number;
    fail: number;
    info: number;
    skipped: number;
    error: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info_fail: number;
    outside: number;
    inside: number;
  };
  scores: Record<string, number>;
}

export interface ScanFile {
  path: string;
  buffer: ArrayBuffer;
}

export interface LeftOutScanFile {
  path: string;
  size: number;
  buffer: ArrayBuffer | null;
  unreadable?: boolean;
}

export type MainToWorker =
  | {
      type: "select";
      listing: ListingEntry[];
      ignores: IgnoreFile[];
      gitmodules: string;
    }
  | { type: "scan-begin"; lang: Lang; total: number }
  | { type: "scan-add"; files: ScanFile[] }
  | { type: "scan-large"; files: ScanFile[] }
  | { type: "scan-unread"; paths: string[] }
  | { type: "scan-depth-limit" }
  | { type: "scan-git-root" }
  | { type: "scan-left-out"; files: LeftOutScanFile[] }
  | { type: "scan-nested"; paths: string[] }
  | { type: "scan-context"; bytes: ArrayBuffer }
  | { type: "scan-context-unread"; reason: string }
  | { type: "scan-finish" }
  | { type: "scan-zip"; lang: Lang; bytes: ArrayBuffer };

export type Phase = "loading" | "zip" | "scanning" | "finishing";

export interface ProgressMessage {
  type: "progress";
  phase: Phase;
  done: number;
  total: number;
  message?: string;
}

export type WorkerToMain =
  | {
      type: "selected";
      files: string[];
      total_bytes: number;
      too_large: ListingEntry[];
      depth_limit: boolean;
      git_root: boolean;
      nested_repos: string[];
      left_out: ListingEntry[];
    }
  | { type: "added"; done: number }
  | ProgressMessage
  | {
      type: "report";
      report: string;
      summary: string;
      markdown: string;
      coverage: CoverageInfo;
    }
  | { type: "error"; error: ApiErrorBody };
