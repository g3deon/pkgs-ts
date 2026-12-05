#!/usr/bin/env bash
# Regenerates the differential fixtures from checkouts of g3deon/pkgs.
#
#   PKGS_APPROVALS=../pkgs-approvals PKGS_PERMISSIONS=../pkgs scripts/gen-fixtures.sh [approvals|permissions|all]
#
# Each checkout must be at the commit fixtures/sources.json names for it: approvals is on the
# `feat/approvals` branch of github.com/g3deon/pkgs until it is merged, permissions is on `main`
# (PKGS sets both when one checkout serves). A generator is built in a temporary copy whose go.mod
# replaces the Go modules with the checkout, so no path of one machine is committed. What it writes is
# what the real Go packages answered; the TypeScript tests replay it.
set -euo pipefail

# Go on Windows takes paths in the host's form (C:/Users/...), where Git Bash shows /c/Users/...
native() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
which="${1:-all}"

checkout() { # name, the environment variable's value
  local dir="${2:-${PKGS:-$root/../pkgs}}"
  dir="$(cd "$dir" 2>/dev/null && pwd)" || { echo "gen-fixtures: no checkout of g3deon/pkgs at $2" >&2; exit 1; }
  if [ ! -f "$dir/$1/go.mod" ]; then
    echo "gen-fixtures: $dir has no $1 module; use a checkout with it (approvals: branch feat/approvals)" >&2
    exit 1
  fi
  printf '%s' "$dir"
}

# build <tool dir> <module of the package> <pkgs checkout> <args...>: runs the generator in a temp module.
build() {
  local tool="$1" pkg="$2" pkgs="$3"
  shift 3
  local work
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' RETURN
  cp "$root/tools/$tool/main.go" "$work/main.go"
  cat >"$work/go.mod" <<MOD
module $tool

go 1.27.0

toolchain go1.27.4

require (
	go.g3deon.com/pkgs/$pkg v0.0.0
	go.g3deon.com/pkgs/fault v0.1.0
)

replace go.g3deon.com/pkgs/$pkg => $(native "$pkgs")/$pkg

replace go.g3deon.com/pkgs/fault => $(native "$pkgs")/fault
MOD
  (cd "$work" && go run . "$@")
}

if [ "$which" = approvals ] || [ "$which" = all ]; then
  pkgs="$(checkout approvals "${PKGS_APPROVALS:-}")"
  build approvals-fixtures approvals "$pkgs" "$(native "$root")/fixtures/approvals/differential.json"
fi

if [ "$which" = permissions ] || [ "$which" = all ]; then
  pkgs="$(checkout permissions "${PKGS_PERMISSIONS:-}")"
  build permissions-fixtures permissions "$pkgs" \
    -out "$(native "$root")/fixtures/permissions/differential.json" \
    -corpus "$(native "$pkgs")/tests/units/permissions/testdata/fuzz" \
    -vectors "$(native "$root")/fixtures/permissions/vectors.json" \
    -commit "$(git -C "$pkgs" rev-parse HEAD)"
fi
