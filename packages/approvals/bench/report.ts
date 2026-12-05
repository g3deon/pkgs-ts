// Runs the registered benchmarks and, when BENCH_OUT names a file, writes one JSON record per
// benchmark there for scripts/bench-report.mjs (the median table in docs/bench/results.md). The
// printed mitata output stays what it was, so `bun run bench` reads the same as before.
//
//   BENCH_OUT=path      write the records to path
//   BENCH_FILTER=regex  run only the benchmarks whose name matches
//
// The same file lives in each package's bench/ (a package's bench must not import another's).
import { writeFileSync } from "node:fs";
import { run } from "mitata";

declare const Bun: { version: string } | undefined;

export async function runAndReport(pkg: string): Promise<void> {
  const { BENCH_OUT: out, BENCH_FILTER: filter } = process.env;
  const { benchmarks } = await run({
    ...(out === undefined ? {} : { colors: false }),
    ...(filter === undefined || filter === "" ? {} : { filter: new RegExp(filter) }),
  });
  if (out === undefined) return;
  const rows = [];
  for (const trial of benchmarks) {
    for (const r of trial.runs) {
      if (r.stats === undefined) {
        rows.push({ name: r.name, error: String(r.error) });
        continue;
      }
      const { avg, p50, p75, p99, min, max, ticks } = r.stats;
      rows.push({ name: r.name, avg, p50, p75, p99, min, max, ticks });
    }
  }
  const runtime =
    typeof Bun === "undefined" ? `node ${process.versions.node}` : `bun ${Bun.version}`;
  writeFileSync(out, `${JSON.stringify({ pkg, runtime, rows })}\n`);
}
