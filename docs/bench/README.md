# Benchmarks kept in the repository

| File | What it is |
| --- | --- |
| `results.md` | The median table of the last saved session: machine, OS, CPU, runtime versions, date, CPU load, run-to-run spread, bundle sizes. |
| `raw-<date>-<runtime>.txt` | The mitata output of every run of that session, with the CPU load sampled before and after each one. |
| `raw-<date>-<runtime>.jsonl` | The records `results.md` is computed from: one line per package run (every benchmark's avg, p50, p75, p99, min, max) and one per load sample. |
| `size.md` | Bundle sizes of every published entry point, minified, gzip and brotli, and the checks that there are no dependencies and no `node:` imports. |

## Reproduce

```sh
bun install
scripts/bench-save.sh        # 5 runs under Node and Bun; or scripts/bench-save.sh 10
node scripts/bench-size.mjs  # bundle sizes only
```

`BENCH_RUNTIMES="node"` limits the runtimes, and `BENCH_FILTER=<regex>` the benchmarks (a quick look;
the table then holds only those). The benchmarks themselves are `packages/*/bench/run.ts`. Each runs on
the built package (`dist/`) in the plain runtime, never under a test runner. `bun run bench` still
prints them once without saving anything.

Benchmark on a machine at rest: close builds, fuzzers and browsers, and plug a laptop in. The script
records the load but does not prevent it, and `results.md` tells how noisy the session was. Compare
lines of one table, not tables of different sessions or machines.
