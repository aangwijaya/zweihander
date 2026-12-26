export type InitInput =
  | RequestInfo
  | URL
  | Response
  | BufferSource
  | WebAssembly.Module;

export default function init(
  module_or_path?:
    | { module_or_path: InitInput | Promise<InitInput> }
    | InitInput
    | Promise<InitInput>,
): Promise<unknown>;

export function select(
  listing_json: string,
  ignores_json: string,
  gitmodules: string,
): string;

export class Scanner {
  constructor(lang: string);
  add_file(path: string, bytes: Uint8Array): void;
  add_context(bytes: Uint8Array): void;
  refuse_context(reason: string): void;
  add_zip(bytes: Uint8Array): void;
  add_nested_repo(path: string): void;
  add_unreadable_file(path: string): void;
  add_left_out_file(path: string, size: number, bytes: Uint8Array): void;
  add_large_file(path: string, head: Uint8Array): void;
  add_unread_file(path: string): void;
  set_depth_limit(): void;
  set_git_root(): void;
  finish(): string;
  free(): void;
}

export function summary(report_json: string): string;
export function markdown(report_json: string, lang: string): string;
export function relabel(report_json: string, lang: string): string;
export function coverage(report_json: string, lang: string): string;
export function paste(kind: string, text: string, lang: string): string;
export function jwt_inspect(text: string, now: number): string;
