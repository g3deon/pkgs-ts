# Install the workspace's dependencies.
install:
    bun install

# Everything CI runs: lint, type check, tests, build.
check:
    bun run check

# Fix formatting and the lint fixes Biome is sure of.
fix:
    bun run format

# The benchmarks of each package.
bench:
    bun run bench

# Regenerate the differential fixtures from checkouts of g3deon/pkgs (see fixtures/README.md).
fixtures which="all":
    bash scripts/gen-fixtures.sh {{which}}
