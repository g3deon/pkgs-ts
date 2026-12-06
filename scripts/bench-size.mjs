#!/usr/bin/env node
// What each package costs a browser: every published entry point (package.json "exports") bundled
// with `bun build` for the browser, as built, minified, and minified then gzip (level 9) and brotli
// (quality 11). It also checks what the README promises: no runtime dependencies, and no `node:`
// import anywhere in dist/ or in a bundle. Dev-only: it needs bun on PATH and writes only to a
// temporary directory (and to --out).
//
//   node scripts/bench-size.mjs [--no-build] [--out docs/bench/size.md]
//
// Exits 1 when a check fails.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const build = !args.includes("--no-build");
const outIndex = args.indexOf("--out");
const out = outIndex === -1 ? undefined : args[outIndex + 1];
const bun = process.platform === "win32" ? "bun.exe" : "bun";

function sh(cmd, cmdArgs, cwd) {
  const r = spawnSync(cmd, cmdArgs, { cwd, encoding: "utf8" });
  if (r.status !== 0) {
    throw new Error(`${cmd} ${cmdArgs.join(" ")} failed in ${cwd}:\n${r.stdout}${r.stderr}`);
  }
  return r.stdout.trim();
}

function filesUnder(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? filesUnder(join(dir, e.name)) : [join(dir, e.name)],
  );
}

// An import or re-export of a node: module, static or dynamic, or a require of one.
const NODE_IMPORT = /(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)["']node:[a-z_/]+["']/;

const tmp = mkdtempSync(join(tmpdir(), "bench-size-"));
const failures = [];
const rows = [];
const bunVersion = sh(bun, ["--version"], root);

try {
  const packagesDir = join(root, "packages");
  for (const name of readdirSync(packagesDir).sort()) {
    const dir = join(packagesDir, name);
    let pkg;
    try {
      pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
    } catch {
      continue;
    }
    if (build) sh(bun, ["run", "build"], dir);

    const deps = Object.keys(pkg.dependencies ?? {});
    if (deps.length > 0)
      failures.push(`${pkg.name}: dependencies is not empty (${deps.join(", ")})`);
    const peers = Object.keys(pkg.peerDependencies ?? {});
    if (peers.length > 0)
      failures.push(`${pkg.name}: peerDependencies is not empty (${peers.join(", ")})`);

    const distFiles = filesUnder(join(dir, "dist")).filter((f) => /\.(?:m?js|d\.ts)$/.test(f));
    for (const f of distFiles) {
      if (NODE_IMPORT.test(readFileSync(f, "utf8"))) {
        failures.push(`${pkg.name}: ${relative(root, f)} imports a node: module`);
      }
    }

    for (const [subpath, target] of Object.entries(pkg.exports ?? {})) {
      const entry = typeof target === "string" ? target : (target.default ?? target.import);
      const entryPath = join(dir, entry);
      const base = join(tmp, `${name}-${subpath.replace(/[^a-z0-9]+/gi, "_")}`);
      const common = ["build", entryPath, "--target", "browser", "--format", "esm"];
      sh(bun, [...common, "--outfile", `${base}.js`], root);
      sh(bun, [...common, "--minify", "--outfile", `${base}.min.js`], root);
      const plain = readFileSync(`${base}.js`);
      const min = readFileSync(`${base}.min.js`);
      if (/["']node:/.test(min.toString("utf8"))) {
        failures.push(`${pkg.name}${subpath.slice(1)}: the bundle names a node: module`);
      }
      rows.push({
        entry: `${pkg.name}${subpath === "." ? "" : subpath.slice(1)}`,
        file: entry,
        bundled: plain.length,
        min: min.length,
        gzip: gzipSync(min, { level: 9 }).length,
        brotli: brotliCompressSync(min, {
          params: {
            [constants.BROTLI_PARAM_QUALITY]: 11,
            [constants.BROTLI_PARAM_SIZE_HINT]: min.length,
          },
        }).length,
      });
    }
  }
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

const fmt = (n) => `${n.toLocaleString("en-US")} B`;
const lines = [
  `Bundled with bun ${bunVersion} (\`bun build --target browser --format esm\`, then \`--minify\`), gzip level 9 and brotli quality 11 from node:zlib (Node ${process.versions.node}).`,
  "",
  "| Entry point | Bundled | Minified | Min + gzip | Min + brotli |",
  "| --- | ---: | ---: | ---: | ---: |",
  ...rows.map(
    (r) =>
      `| \`${r.entry}\` | ${fmt(r.bundled)} | ${fmt(r.min)} | ${fmt(r.gzip)} | ${fmt(r.brotli)} |`,
  ),
  "",
  failures.length === 0
    ? "Checks: `dependencies` and `peerDependencies` are empty in every package, and no file in `dist/` nor any bundle imports a `node:` module."
    : `Checks FAILED:\n\n${failures.map((f) => `- ${f}`).join("\n")}`,
  "",
];
const text = lines.join("\n");
if (out !== undefined) writeFileSync(join(process.cwd(), out), text);
process.stdout.write(text);
if (failures.length > 0) process.exit(1);
