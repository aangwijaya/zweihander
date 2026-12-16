import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const webDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(webDir, "..");
const distDir = path.join(webDir, "dist");
const brandDir = path.join(repoRoot, "assets", "brand", "v2");
const brandFiles = [
  "zweihander-icon-16.png",
  "zweihander-icon-32.png",
  "zweihander-logo.svg",
  "zweihander-logo-dark.svg",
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

for (const file of [
  "index.html",
  "style.css",
  "main.js",
  "worker.js",
  "zweihander-icon-16.png",
  "zweihander-icon-32.png",
  "zweihander-logo.svg",
  "zweihander-logo-dark.svg",
  "zweihander-mark.svg",
  "zweihander-mark-purple.svg",
  "zwei_wasm.js",
  "zwei_wasm_bg.wasm",
]) {
  if (!existsSync(path.join(distDir, file))) {
    console.error(`build is missing dist/${file}`);
    process.exit(1);
  }
}
