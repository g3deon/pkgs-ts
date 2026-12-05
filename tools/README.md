# Tools

Go programs that make what the TypeScript packages are tested with or built from. They are not part of
any package and need a checkout of [`g3deon/pkgs`](https://github.com/g3deon/pkgs); none is run by the
quality gates.

| Directory | What it writes | Run with |
|---|---|---|
| `approvals-fixtures` | `fixtures/approvals/differential.json`: the answers of the real Go `approvals` package | `scripts/gen-fixtures.sh approvals` |
| `permissions-fixtures` | `fixtures/permissions/differential.json`: the answers of the real Go `permissions` package | `scripts/gen-fixtures.sh permissions` |
| `foldtable` | `packages/approvals/src/jcs/fold-table.ts`: the simple-case-folding table | `cd tools/foldtable && go run . > ../../packages/approvals/src/jcs/fold-table.ts`, then `biome check --write` on the file |
| `bidi-table` | `packages/approvals/src/bidi-table.ts`: the right-to-left blocks and the code points of Bidi_Class R, AL and AN | `node tools/bidi-table/generate.mjs > packages/approvals/src/bidi-table.ts`, then `biome check --write` on the file |

`foldtable` takes the table from Go's `unicode.SimpleFold` (Unicode 17.0.0 in Go 1.27) because the strict
reader must refuse the same pairs of member names as the Go reader, and JavaScript has no
simple-folding function. A test compares a digest over the folding key of every code point with the one
Go computed, so a stale table fails.

`fixtures/README.md` explains the fixtures and how a regeneration is recorded.

`bidi-table` takes its table from the Unicode 17.0.0 `DerivedBidiClass.txt` (the Unicode of Go 1.27), downloaded
and checked against the sha256 pinned in the script, because the review's display must escape every
character a bidirectional renderer draws right to left and JavaScript's regular expressions have no
`\p{Bidi_Class=...}`. It is plain Node: no Go and no checkout needed.
