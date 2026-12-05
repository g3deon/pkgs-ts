#!/usr/bin/env bash
# Runs every package's benchmarks N times (default 5) under each runtime (default Node and Bun) and
# keeps the results in the repository:
#
#   docs/bench/raw-<date>-<runtime>.txt    the mitata output of every run, with the load around it
#   docs/bench/raw-<date>-<runtime>.jsonl  the per-benchmark records and load samples the table uses
#   docs/bench/size.md                     the bundle sizes (scripts/bench-size.mjs)
#   docs/bench/results.md                  the median table, machine, runtimes, date and load
#
# Usage: scripts/bench-save.sh [runs]
#   BENCH_RUNTIMES="node bun"  the runtimes to run (each must be on PATH)
#   BENCH_FILTER=regex         only the benchmarks whose name matches (for a quick look; the table
#                              then holds only those)
#
# The runs are interleaved (run 1 under every runtime, then run 2...) so a change in the machine's
# load during the session falls on every runtime alike. Close what you can before running it: the
# load is recorded, not prevented.
set -euo pipefail

runs="${1:-${BENCH_RUNS:-5}}"
runtimes="${BENCH_RUNTIMES:-node bun}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

date="$(date +%Y-%m-%d)"
out="docs/bench"
mkdir -p "$out"
packages=()
for dir in packages/*/; do
  [ -f "${dir}bench/run.ts" ] && packages+=("$(basename "$dir")")
done

for rt in $runtimes; do
  command -v "$rt" >/dev/null || { echo "bench-save: $rt is not on PATH" >&2; exit 1; }
done

echo "== build and type check (packages and benches)"
for pkg in "${packages[@]}"; do
  (cd "packages/$pkg" && bun run build && "$root/node_modules/.bin/tsc" -p bench/tsconfig.json)
done

echo "== bundle size"
node scripts/bench-size.mjs --no-build --out "$out/size.md" >/dev/null

version() {
  case "$1" in
    node) node --version ;;
    bun) echo "bun $(bun --version)" ;;
    *) "$1" --version | head -n 1 ;;
  esac
}

for rt in $runtimes; do
  raw="$out/raw-$date-$rt.txt"
  : >"$raw"
  : >"$out/raw-$date-$rt.jsonl"
  {
    echo "# $(version "$rt") on $(uname -srm), $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "# $runs runs of: ${packages[*]}${BENCH_FILTER:+ (filter: $BENCH_FILTER)}"
    echo "# git: $(git rev-parse --short HEAD 2>/dev/null || echo none)$(git diff --quiet 2>/dev/null || echo ' (with uncommitted changes)')"
  } >>"$raw"
done

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

for i in $(seq 1 "$runs"); do
  for rt in $runtimes; do
    raw="$out/raw-$date-$rt.txt"
    jsonl="$out/raw-$date-$rt.jsonl"
    for pkg in "${packages[@]}"; do
      echo "== run $i/$runs, $rt, $pkg"
      top=""
      [ "$pkg" = "${packages[0]}" ] && top="--top"
      before="$(node scripts/bench-report.mjs load $top)"
      echo "$before" >>"$jsonl"
      {
        echo
        echo "## run $i/$runs, $pkg, $(version "$rt")"
        echo "## load before: $before"
      } >>"$raw"
      # mitata pads its histograms with spaces; drop them so the saved text passes `git diff --check`.
      BENCH_OUT="$tmp/record.json" NO_COLOR=1 FORCE_COLOR=0 \
        "$rt" "packages/$pkg/bench/run.ts" 2>&1 | sed 's/[[:space:]]*$//' >>"$raw"
      cat "$tmp/record.json" >>"$jsonl"
      after="$(node scripts/bench-report.mjs load)"
      echo "$after" >>"$jsonl"
      echo "## load after: $after" >>"$raw"
    done
  done
done

node scripts/bench-report.mjs table --date "$date" --runs "$runs" --runtimes "$runtimes" \
  --out "$out/results.md"
