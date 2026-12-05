# Tools

Go programs that make what the TypeScript packages are tested with or built from. They are not part of
any package and need a checkout of [`g3deon/pkgs`](https://github.com/g3deon/pkgs); none is run by the
quality gates.

| Directory | What it writes | Run with |
|---|---|---|
| `approvals-fixtures` | `fixtures/approvals/differential.json`: the answers of the real Go `approvals` package | `scripts/gen-fixtures.sh approvals` |
| `permissions-fixtures` | `fixtures/permissions/differential.json`: the answers of the real Go `permissions` package | `scripts/gen-fixtures.sh permissions` |
| `foldtable` | `packages/approvals/src/jcs/fold-table.ts`: the simple-case-folding table | `cd tools/foldtable && go run . > ../../packages/approvals/src/jcs/fold-table.ts`, then `biome check --write` on the file |

`foldtable` takes the table from Go's `unicode.SimpleFold` (Unicode 17.0.0 in Go 1.27) because the strict
reader must refuse the same pairs of member names as the Go reader, and JavaScript has no
simple-folding function. A test compares a digest over the folding key of every code point with the one
Go computed, so a stale table fails.

`fixtures/README.md` explains the fixtures and how a regeneration is recorded.
