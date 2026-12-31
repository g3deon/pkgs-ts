# The name every G3deon project shares.
alias format := fix

# List the recipes.
default:
    @just --list

# Install the workspace's dependencies.
install:
    bun install

# Everything CI runs: lint, type check, tests, build.
check:
    bun run check

# Build every package.
build:
    bun run build

# Run the tests of every package.
test:
    bun run test

# Lint with Biome.
lint:
    bun run lint

# Type-check.
typecheck:
    bun run typecheck

# Fix formatting and the lint fixes Biome is sure of.
fix:
    bun run format

# The benchmarks of each package.
bench:
    bun run bench

# Regenerate the differential fixtures from checkouts of g3deon/pkgs (see fixtures/README.md).
fixtures which="all":
    bash scripts/gen-fixtures.sh {{which}}

# The fast-check property suites at scale: FUZZ_RUNS runs per property (`bun run check` makes ~1,000).
fuzz runs="200000":
    FUZZ_RUNS={{runs}} bun run fuzz

# The live Go↔TS differential fuzzer: n inputs per package against tools/fuzz-oracle, built with the
# pinned GOTOOLCHAIN (go1.27.4) over sibling checkouts of the Go twins (see tools/fuzz-oracle/go.mod).
# Mismatches are saved to packages/*/tests/fuzz/regressions/, which the normal tests replay.
fuzz-diff n="10000" which="all":
    if [ "{{which}}" = all ] || [ "{{which}}" = approvals ]; then bun packages/approvals/tests/fuzz/diff.ts {{n}}; fi
    if [ "{{which}}" = all ] || [ "{{which}}" = permissions ]; then bun packages/permissions/tests/fuzz/diff.ts {{n}}; fi

# Run every benchmark 5 times (or N) under Node and Bun and save results in docs/bench/.
bench-save runs="5":
    bash scripts/bench-save.sh {{runs}}

# Bundle size of every published entry point, and the no-dependency / no-node: checks.
bench-size:
    node scripts/bench-size.mjs

# Install the agents' skills: those skills-lock.json pins, and G3deon's private ones (from g3deon/tools).
skills:
    g3 skills add workflow vitest
