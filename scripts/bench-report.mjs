#!/usr/bin/env node
// The two halves of scripts/bench-save.sh that are easier in JavaScript than in shell.
//
//   node scripts/bench-report.mjs load [--top]
//     Prints one JSON line: how busy the CPUs were over one second (from os.cpus(), so it works on
//     Windows, where os.loadavg() is always zero), the load average where there is one, and with
//     --top the processes using the most CPU.
//
//   node scripts/bench-report.mjs table --date YYYY-MM-DD --runs N --runtimes "node bun" --out FILE
//     Reads docs/bench/raw-<date>-<runtime>.jsonl (bench records and load samples) and writes the
//     median table, with the machine, the runtimes, the load and docs/bench/size.md when present.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const benchDir = join(root, "docs", "bench");
const [command, ...rest] = process.argv.slice(2);
const option = (name, fallback) => {
  const i = rest.indexOf(`--${name}`);
  return i === -1 ? fallback : rest[i + 1];
};

function cpuTimes() {
  let idle = 0;
  let total = 0;
  for (const c of os.cpus()) {
    idle += c.times.idle;
    total += c.times.user + c.times.nice + c.times.sys + c.times.irq + c.times.idle;
  }
  return { idle, total };
}

function topProcesses() {
  try {
    if (process.platform === "win32") {
      // CPU seconds of every process, one second apart (Get-Counter is flaky and localized).
      const script =
        "$a = @{}; Get-Process | % { $a[$_.Id] = $_.CPU }; Start-Sleep -Milliseconds 1000; " +
        "Get-Process | % { [pscustomobject]@{ N = $_.ProcessName; D = $_.CPU - $a[$_.Id] } } | " +
        "? { $_.D -gt 0 } | sort D -desc | select -first 6 | " +
        `% { '{0}|{1:N0}' -f $_.N, (100 * $_.D / ${os.cpus().length}) }`;
      return execFileSync("powershell.exe", ["-NoProfile", "-Command", script], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      })
        .trim()
        .split(/\r?\n/)
        .filter(Boolean)
        .map((l) => {
          const [name, pct] = l.trim().split("|");
          return `${name} ${pct}% of all CPUs`;
        });
    }
    const args =
      process.platform === "darwin"
        ? ["-Ao", "pcpu,comm", "-r"]
        : ["-eo", "pcpu,comm", "--sort=-pcpu"];
    return execFileSync("ps", args, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] })
      .trim()
      .split("\n")
      .slice(1, 7)
      .map((l) => {
        const [pct, ...name] = l.trim().split(/\s+/);
        return `${name.join(" ")} ${pct}% of one CPU`;
      });
  } catch {
    return [];
  }
}

async function load() {
  const a = cpuTimes();
  await new Promise((r) => setTimeout(r, 1000));
  const b = cpuTimes();
  const busy = 100 * (1 - (b.idle - a.idle) / Math.max(1, b.total - a.total));
  const record = {
    load: Math.round(busy),
    loadavg: process.platform === "win32" ? null : os.loadavg().map((x) => +x.toFixed(2)),
    at: new Date().toISOString(),
  };
  if (rest.includes("--top")) record.top = topProcesses();
  process.stdout.write(`${JSON.stringify(record)}\n`);
}

const median = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};

function time(ns) {
  if (ns === undefined) return "";
  if (ns < 1e3) return `${ns.toFixed(ns < 10 ? 2 : 1)} ns`;
  if (ns < 1e6) return `${(ns / 1e3).toFixed(ns < 1e4 ? 2 : 1)} \u00b5s`;
  if (ns < 1e9) return `${(ns / 1e6).toFixed(ns < 1e7 ? 2 : 1)} ms`;
  return `${(ns / 1e9).toFixed(2)} s`;
}

function table() {
  const date = option("date", new Date().toISOString().slice(0, 10));
  const runs = Number(option("runs", "5"));
  const runtimes = option("runtimes", "node bun").split(/\s+/).filter(Boolean);
  const outFile = option("out", join(benchDir, "results.md"));

  // results[pkg][bench][runtime] = per-run p50 values; order keeps the benchmarks as declared.
  const results = new Map();
  const loads = new Map();
  const tops = [];
  const versions = new Map();
  for (const rt of runtimes) {
    const file = join(benchDir, `raw-${date}-${rt}.jsonl`);
    if (!existsSync(file)) throw new Error(`missing ${file}`);
    loads.set(rt, []);
    for (const line of readFileSync(file, "utf8").split("\n")) {
      if (line.trim() === "") continue;
      const rec = JSON.parse(line);
      if (rec.load !== undefined) {
        loads.get(rt).push(rec.load);
        if (rec.top?.length) tops.push({ rt, at: rec.at, top: rec.top });
        continue;
      }
      versions.set(rt, rec.runtime);
      if (!results.has(rec.pkg)) results.set(rec.pkg, new Map());
      const byBench = results.get(rec.pkg);
      for (const row of rec.rows) {
        if (row.error !== undefined) continue;
        if (!byBench.has(row.name)) byBench.set(row.name, new Map());
        const byRt = byBench.get(row.name);
        if (!byRt.has(rt)) byRt.set(rt, []);
        byRt.get(rt).push(row.p50);
      }
    }
  }

  const spreads = new Map(runtimes.map((rt) => [rt, []]));
  const sections = [];
  for (const [pkg, byBench] of results) {
    const header = `| Benchmark | ${runtimes.map((rt) => `${rt} median | ${rt} spread`).join(" | ")} |`;
    const align = `| --- | ${runtimes.map(() => "---: | ---:").join(" | ")} |`;
    const lines = [`### ${pkg}`, "", header, align];
    for (const [name, byRt] of byBench) {
      const cells = runtimes.map((rt) => {
        const xs = byRt.get(rt) ?? [];
        if (xs.length === 0) return " | ";
        const m = median(xs);
        const spread = (100 * (Math.max(...xs) - Math.min(...xs))) / m;
        spreads.get(rt).push(spread);
        return `${time(m)} | ${spread.toFixed(0)}%${xs.length < runs ? ` (${xs.length} runs)` : ""}`;
      });
      lines.push(`| ${name.replaceAll("|", "\\|")} | ${cells.join(" | ")} |`);
    }
    sections.push(lines.join("\n"));
  }

  const cpus = os.cpus();
  const loadLine = runtimes
    .map((rt) => {
      const xs = loads.get(rt);
      if (xs.length === 0) return `${rt}: not sampled`;
      return `${rt}: median ${median(xs)}% busy (min ${Math.min(...xs)}%, max ${Math.max(...xs)}%, ${xs.length} samples)`;
    })
    .join("; ");
  const spreadLine = runtimes
    .map((rt) => {
      const xs = spreads.get(rt);
      if (xs.length === 0) return `${rt}: none`;
      const over = (t) => xs.filter((x) => x > t).length;
      return `${rt}: median spread ${median(xs).toFixed(0)}%, ${over(10)} of ${xs.length} benchmarks over 10%, ${over(25)} over 25%`;
    })
    .join("; ");
  const topLines = tops
    .slice(0, 4)
    .map((t) => `- ${t.at} (before a ${t.rt} run): ${t.top.join(", ")}`);
  const sizePath = join(benchDir, "size.md");

  const doc = [
    "# Benchmark results",
    "",
    "Generated by `scripts/bench-save.sh`; do not edit by hand. The raw mitata output of every run is in",
    `\`raw-${date}-<runtime>.txt\` and the records this table is computed from in \`raw-${date}-<runtime>.jsonl\``,
    "(regenerate the table with `node scripts/bench-report.mjs table --date " +
      `${date} --runs ${runs} --runtimes "${runtimes.join(" ")}"\`).`,
    "",
    "| | |",
    "| --- | --- |",
    `| Date | ${date} |`,
    `| Machine | ${cpus.length} logical CPUs, ${(os.totalmem() / 2 ** 30).toFixed(0)} GiB RAM |`,
    `| CPU | ${cpus[0]?.model.trim() ?? "unknown"} |`,
    `| OS | ${os.version()} (${os.type()} ${os.release()}, ${os.arch()}) |`,
    `| Runtimes | ${runtimes.map((rt) => versions.get(rt) ?? rt).join(", ")} |`,
    `| Runs | ${runs} per runtime, interleaved (run 1 of every runtime, then run 2...) |`,
    `| CPU load during the runs | ${loadLine} |`,
    "",
    "**How to read it.** Each cell is the median, over the runs, of mitata's p50 (the median sample of",
    "one run), so one disturbed run or a burst of interference inside a run moves it little. *Spread* is",
    "(slowest run \u2212 fastest run) / median: the run-to-run noise of that line. Numbers from different",
    "machines, or from runs under different load, are not comparable; compare lines of one table.",
    "",
    `**Noise.** ${spreadLine}.`,
    ...(topLines.length > 0
      ? ["", "Busiest processes when the load was sampled:", "", ...topLines]
      : []),
    "",
    "## Time per operation",
    "",
    sections.join("\n\n"),
    "",
    "## Bundle size",
    "",
    existsSync(sizePath)
      ? readFileSync(sizePath, "utf8").trim()
      : "_Not measured: run `node scripts/bench-size.mjs`._",
    "",
  ].join("\n");
  writeFileSync(outFile, doc);
  process.stdout.write(`wrote ${outFile}\n`);
}

if (command === "load") await load();
else if (command === "table") table();
else {
  process.stderr.write(
    'usage: bench-report.mjs load [--top] | table --date D --runs N --runtimes "node bun" [--out F]\n',
  );
  process.exit(2);
}
