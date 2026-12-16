import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const webDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(webDir, "..");
const distDir = path.join(webDir, "dist");
const brandDir = path.join(repoRoot, "assets", "brand", "v2");
const brandFiles = [
  "zweihander-icon-16.png",
  "zweihander-icon-32.png",
  "zweihander-mark.svg",
  "zweihander-mark-purple.svg",
];
const targetDir = process.env.CARGO_TARGET_DIR
  ? path.resolve(repoRoot, process.env.CARGO_TARGET_DIR)
  : path.join(repoRoot, "target");
const wasmPath = path.join(
  targetDir,
  "wasm32-unknown-unknown",
  "wasm",
  "zwei_wasm.wasm",
);

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { stdio: "inherit", ...options });
  if (result.error) {
    console.error(`failed to run ${command}: ${result.error.message}`);
    process.exit(1);
  }
  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }
}

const isWindows = process.platform === "win32";
const localTsc = path.join(
  webDir,
  "node_modules",
  ".bin",
  isWindows ? "tsc.cmd" : "tsc",
);
const tsc = existsSync(localTsc) ? localTsc : "tsc";

rmSync(distDir, { recursive: true, force: true });
mkdirSync(distDir, { recursive: true });

run(tsc, ["-p", path.join(webDir, "tsconfig.json")], {
  cwd: webDir,
  shell: isWindows,
});

run(
  "cargo",
  [
    "build",
    "-p",
    "zwei-wasm",
    "--profile",
    "wasm",
    "--target",
    "wasm32-unknown-unknown",
  ],
  { cwd: repoRoot },
);

run("wasm-bindgen", [
  "--target",
  "web",
  "--remove-name-section",
  "--remove-producers-section",
  "--no-typescript",
  "--out-name",
  "zwei_wasm",
  "--out-dir",
  distDir,
  wasmPath,
]);

copyFileSync(path.join(webDir, "index.html"), path.join(distDir, "index.html"));
copyFileSync(path.join(webDir, "style.css"), path.join(distDir, "style.css"));
for (const file of brandFiles) {
  copyFileSync(path.join(brandDir, file), path.join(distDir, file));
}

const requiredFiles = [
  "index.html",
  "style.css",
  "main.js",
  "worker.js",
  "i18n.js",
  "protocol.js",
  "zwei_wasm.js",
  "zwei_wasm_bg.wasm",
  ...brandFiles,
];
for (const file of requiredFiles) {
  if (!existsSync(path.join(distDir, file))) {
    console.error(`build is missing dist/${file}`);
    process.exit(1);
  }
}

const textExtensions = new Set([".js", ".css", ".html", ".svg"]);

function contentHash(bytes) {
  return createHash("sha256").update(bytes).digest("hex").slice(0, 10);
}

function isTextFile(name) {
  return textExtensions.has(path.extname(name).toLowerCase());
}

function rewriteReferences(text, names) {
  return text.replace(
    /(['"])(\.\/)?([^'"\r\n]+)\1/g,
    (match, quote, prefix, name) => {
      const replacement = names.get(name);
      if (replacement === undefined) {
        return match;
      }
      return `${quote}${prefix ?? ""}${replacement}${quote}`;
    },
  );
}

function hashFile(original, names) {
  const filePath = path.join(distDir, original);
  let bytes = readFileSync(filePath);
  if (isTextFile(original)) {
    const text = rewriteReferences(bytes.toString("utf8"), names);
    bytes = Buffer.from(text, "utf8");
    writeFileSync(filePath, bytes);
  }
  const hash = contentHash(bytes);
  const ext = path.extname(original);
  const base = ext === "" ? original : original.slice(0, -ext.length);
  const hashed = `${base}.${hash}${ext}`;
  renameSync(filePath, path.join(distDir, hashed));
  names.set(original, hashed);
}

function rewriteOnly(original, names) {
  if (!isTextFile(original)) {
    return;
  }
  const filePath = path.join(distDir, original);
  const text = readFileSync(filePath, "utf8");
  writeFileSync(filePath, rewriteReferences(text, names));
}

const originalFiles = new Set(readdirSync(distDir));
const names = new Map();
const processed = new Set();

const hashGroups = [
  ["zwei_wasm_bg.wasm"],
  ["zwei_wasm.js"],
  ["i18n.js", "protocol.js"],
  ["worker.js"],
  ["main.js"],
  ["style.css", ...brandFiles],
];

for (const group of hashGroups) {
  for (const file of group) {
    hashFile(file, names);
    processed.add(file);
  }
}

for (const file of originalFiles) {
  if (file === "index.html" || processed.has(file)) {
    continue;
  }
  hashFile(file, names);
  processed.add(file);
}

rewriteOnly("index.html", names);
