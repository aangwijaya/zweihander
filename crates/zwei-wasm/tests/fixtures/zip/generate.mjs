// Generates the .zip fixtures for tests/zip.rs. Run with:
//   node crates/zwei-wasm/tests/fixtures/zip/generate.mjs
// No dependencies: raw zip records are built so each fixture can carry one
// deliberate anomaly (bad CRC, encrypted flag, zip64 marker, ...).

import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateRawSync } from "node:zlib";

const here = dirname(fileURLToPath(import.meta.url));
const TOKEN = "ghp_FAKE9cQ2xK7mW3vB8nZ5rT1yU6pL4oI0sHtx";
const DOS_DATE = ((2020 - 1980) << 9) | (1 << 5) | 1;

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let k = 0; k < 8; k++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function zip64Extra() {
  const extra = Buffer.alloc(20);
  extra.writeUInt16LE(0x0001, 0);
  extra.writeUInt16LE(16, 2);
  extra.writeBigUInt64LE(0n, 4);
  extra.writeBigUInt64LE(0n, 12);
  return extra;
}

function buildZip(entries) {
  const localChunks = [];
  const centralChunks = [];
  const locals = [];
  let offset = 0;
  for (const spec of entries) {
    const nameBuf = Buffer.isBuffer(spec.name)
      ? spec.name
      : Buffer.from(spec.name, "utf8");
    let record = spec.aliasOf === undefined ? undefined : locals[spec.aliasOf];
    if (record === undefined) {
      const method = spec.method ?? 0;
      const data = spec.data ?? Buffer.alloc(0);
      const raw =
        spec.raw ?? (method === 8 ? deflateRawSync(data, { level: 9 }) : data);
      const crc =
        spec.crc === undefined ? crc32(data) : spec.crc >>> 0;
      const flags = spec.flags ?? 0x0800;
      const uncompressedSize =
        spec.uncompressedSize === undefined ? data.length : spec.uncompressedSize;
      const compressedSize =
        spec.compressedSize === undefined ? raw.length : spec.compressedSize;
      const extra = spec.extra ?? Buffer.alloc(0);

      const local = Buffer.alloc(30);
      local.writeUInt32LE(0x04034b50, 0);
      local.writeUInt16LE(20, 4);
      local.writeUInt16LE(flags, 6);
      local.writeUInt16LE(method, 8);
      local.writeUInt16LE(0, 10);
      local.writeUInt16LE(DOS_DATE, 12);
      local.writeUInt32LE(crc, 14);
      local.writeUInt32LE(compressedSize, 18);
      local.writeUInt32LE(uncompressedSize, 22);
      local.writeUInt16LE(nameBuf.length, 26);
      local.writeUInt16LE(extra.length, 28);
      localChunks.push(local, nameBuf, extra, raw);

      record = {
        offset,
        flags,
        method,
        crc,
        compressedSize,
        uncompressedSize,
        extra,
      };
      offset += 30 + nameBuf.length + extra.length + raw.length;
    }
    locals.push(record);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(spec.madeBy ?? 20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(record.flags, 8);
    central.writeUInt16LE(record.method, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(DOS_DATE, 14);
    central.writeUInt32LE(record.crc, 16);
    central.writeUInt32LE(record.compressedSize, 20);
    central.writeUInt32LE(record.uncompressedSize, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(record.extra.length, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(spec.externalAttr ?? 0, 38);
    central.writeUInt32LE(record.offset, 42);
    centralChunks.push(central, nameBuf, record.extra);
  }

  const cd = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);
  return Buffer.concat([...localChunks, cd, eocd]);
}

function write(name, bytes) {
  mkdirSync(here, { recursive: true });
  writeFileSync(join(here, name), bytes);
}

const text = (s) => Buffer.from(s, "utf8");
const tokenFile = `const token = "${TOKEN}";\n`;

write(
  "normal.zip",
  buildZip([
    { name: "src/", data: Buffer.alloc(0) },
    { name: "README.md", data: text("# demo\n") },
    { name: "src/app.js", method: 8, data: text(tokenFile) },
    { name: "win\\src\\util.js", method: 8, data: text(tokenFile) },
    { name: "docs/notes.txt", method: 8, data: text("notes\n") },
    { name: ".gitignore", data: text("ignored.txt\n") },
    { name: "ignored.txt", data: text(tokenFile) },
    { name: "empty.txt", data: Buffer.alloc(0) },
  ]),
);

write(
  "github.zip",
  buildZip([
    { name: "demo-main/README.md", data: text("# demo\n") },
    { name: "demo-main/src/app.js", method: 8, data: text(tokenFile) },
  ]),
);

write(
  "traversal.zip",
  buildZip([
    { name: "../escape.txt", data: text(tokenFile) },
    { name: "src/../../outside.txt", data: text(tokenFile) },
    { name: "a/../inside.txt", data: text(tokenFile) },
    { name: "ok.txt", data: text(tokenFile) },
  ]),
);

write(
  "absolute.zip",
  buildZip([
    { name: "/etc/passwd", data: text(tokenFile) },
    { name: "C:/Windows/win.ini", data: text(tokenFile) },
    { name: "\\windows\\system.ini", data: text(tokenFile) },
    { name: Buffer.from(`bad\0name.txt`), data: text(tokenFile) },
    { name: "ok.txt", data: text(tokenFile) },
  ]),
);

write(
  "bomb.zip",
  buildZip([
    { name: "zeros.txt", method: 8, data: Buffer.alloc(500000, 0) },
    { name: "ok.txt", method: 8, data: text(tokenFile) },
  ]),
);

write(
  "too_large.zip",
  buildZip([
    {
      name: "liar.txt",
      method: 8,
      data: Buffer.alloc(1500000, 0),
      uncompressedSize: 100,
    },
    { name: "ok.txt", data: text(tokenFile) },
  ]),
);

const badData = text(tokenFile);
const goodCrc = crc32(badData);
write(
  "bad_crc.zip",
  buildZip([
    { name: "bad.txt", method: 8, data: badData, crc: goodCrc ^ 0xffffffff },
    { name: "ok.txt", data: text("# safe\n") },
  ]),
);

write(
  "encrypted.zip",
  buildZip([
    {
      name: "secret.txt",
      flags: 0x0801,
      data: text(tokenFile),
    },
  ]),
);

write(
  "zip64.zip",
  buildZip([
    { name: "ok.txt", data: text(tokenFile) },
    { name: "marked.txt", data: text("marked\n"), extra: zip64Extra() },
  ]),
);

write(
  "unsupported.zip",
  buildZip([
    {
      name: "bzip.txt",
      method: 12,
      data: text(tokenFile),
    },
  ]),
);

write(
  "node_modules.zip",
  buildZip([
    { name: "package.json", data: text('{"name":"demo"}\n') },
    { name: "src/app.js", method: 8, data: text(tokenFile) },
    { name: "node_modules/pkg/index.js", data: text(tokenFile) },
  ]),
);

const ALPHABET =
  "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
function base62(n) {
  let s = "";
  for (let i = 0; i < 3; i++) {
    s = ALPHABET[n % 62] + s;
    n = Math.floor(n / 62);
  }
  return s;
}

function manyEntries(count) {
  const entries = [];
  for (let i = 0; i < count; i++) {
    entries.push({ name: base62(i), data: Buffer.alloc(0) });
  }
  return entries;
}

write(
  "many_after_walk.zip",
  buildZip([
    ...manyEntries(20000),
    ...Array.from({ length: 5 }, (_, i) => ({
      name: `node_modules/x${i}.js`,
      data: Buffer.alloc(0),
    })),
  ]),
);

write("too_many.zip", buildZip(manyEntries(20001)));

write(
  "pruned_top.zip",
  buildZip([
    { name: "node_modules/pkg/package.json", data: text('{"name":"pkg"}\n') },
    { name: "node_modules/pkg/index.js", method: 8, data: text(tokenFile) },
  ]),
);

write(
  "overlapping.zip",
  buildZip([
    { name: "a.txt", method: 8, data: text(tokenFile) },
    { name: "b.txt", aliasOf: 0 },
  ]),
);

function repeatBlock(size, total) {
  const block = Buffer.alloc(size);
  let x = 0x12345678;
  for (let i = 0; i < size; i++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    block[i] = x & 255;
  }
  const out = Buffer.alloc(total);
  for (let i = 0; i < total; i++) {
    out[i] = block[i % size];
  }
  return out;
}

const mib = 1024 * 1024;
const bigData = repeatBlock(5000, mib);
const bigRaw = deflateRawSync(bigData, { level: 9 });
if (bigData.length > bigRaw.length * 100) {
  throw new Error(`too_big data compress ratio is over 100:1 (${bigRaw.length} bytes)`);
}
const bigCrc = crc32(bigData);
write(
  "too_big.zip",
  buildZip(
    Array.from({ length: 201 }, (_, i) => ({
      name: `f${i}.txt`,
      method: 8,
      data: bigData,
      raw: bigRaw,
      crc: bigCrc,
    })),
  ),
);

// Unix symlink entry (made by host 3, mode 0o120777): skipped like the walk.
write(
  "symlink.zip",
  buildZip([
    {
      name: "link.txt",
      data: text(tokenFile),
      madeBy: (3 << 8) | 30,
      externalAttr: (0o120777 << 16) >>> 0,
    },
    { name: "ok.txt", data: text(tokenFile) },
  ]),
);

// Declares 100 bytes, inflates to 500,000 (under the 1 MiB cap): inflating
// stops at the declared size.
write(
  "short_liar.zip",
  buildZip([
    {
      name: "liar.txt",
      method: 8,
      data: Buffer.alloc(500000, 0),
      uncompressedSize: 100,
    },
    { name: "empty.txt", method: 8, data: Buffer.alloc(0) },
  ]),
);

// Supabase RLS findings must be the same from a folder, a ZIP and scan_files.
write(
  "rls.zip",
  buildZip([
    { name: "README.md", data: text("RLS fixture\n") },
    {
      name: "supabase/migrations/01_x.sql",
      method: 8,
      data: text(
        "create table public.a (id int);\ncreate table public.b (id int);\n",
      ),
    },
    {
      name: "supabase/migrations/02_y.sql",
      method: 8,
      data: text("alter table public.b enable row level security;\n"),
    },
  ]),
);
