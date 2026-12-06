# Test coverage of PR #1 (approvals and permissions), 2026-12-05

This report covers branch `test/pr1-coverage`, based on `534858b` (g3deon/pkgs-ts#1, "feat: approvals
and permissions, twins of the Go packages"). The branch adds test layers on top of the PR. It does not
change anything under `packages/*/src/`: every defect below is left for the PR author to fix, and each
one is pinned by a test that fails today and reports itself once the fix lands.

## What is tested, layer by layer

| Layer | approvals | permissions | Where |
|---|---:|---:|---|
| Unit, vectors, static differential (in the PR) | 214 passed, 9 files | 647 passed, 8 files | `packages/*/tests/*.test.ts` |
| Blind (from the public types and specs) | 99 passed, 4 `it.fails` | 345 passed, 1 `it.fails` | `packages/*/tests/blind/` |
| fast-check properties and regression replay | 21 passed, 7 `it.fails` | 13 passed, 2 `it.fails` | `packages/*/tests/fuzz/` |
| **Total in `bun run check`** | **334 passed, 11 expected fail (19 files)** | **1,005 passed, 3 expected fail (19 files)** | |
| Live Go↔TS differential (not in `check`) | 1,300,000 inputs, 0 mismatches | 1,000,000 inputs, 0 mismatches | `just fuzz-diff`, `tools/fuzz-oracle/` |
| Benchmarks and bundle sizes (not in `check`) | 148 benchmarks × 2 runtimes | (same run) | `packages/*/bench/`, `docs/bench/` |

The counts are vitest's. Permissions' 345 blind cases come from 138 `it` / `it.each` definitions once
the tables expand.

### Unit tests (already in the PR)

The PR came with unit tests, the cross-language vectors, a static differential corpus generated from
the Go twins (`fixtures/`), seeded property tests, performance and allocation tests, and tests of the
README examples. This branch leaves them as they are.

### Blind tests

A separate agent wrote the blind tests without access to the implementation, its tests or its
fixtures. It saw only the built `.d.ts` files of PR commit `534858b`, the package's `README.md` and
`package.json`, a `HOW-TO-RUN.md`, and the Go doc comments and design specs of the Go twins (approvals
at g3deon/pkgs `2a57ce5`, permissions at tag `permissions/v0.1.0`). Each
`packages/*/tests/blind/NOTES.md` lists every file it saw, with its source and blob, and the stricter
reading it chose wherever the documents leave room. The tests import only the public entry points.

- approvals: 103 tests in 6 files (reader, canonical, statement, review, receipt and client data,
  display).
- permissions: 138 definitions, 346 cases, in 8 files (grammar, grants and sets, JSON, allows,
  requirements, catalogs, errors and redaction, hostile input).

They were then copied into the repo and run. 444 of 449 passed as written. The 5 that failed were
triaged one by one against the implementation, the README and the specs. All 5 are known findings
(A1 twice, A2, A3, P2) and are now `it.fails` with a `// known: <ID> — flip to it() when fixed`
comment. No blind test contradicted the documented design, so none needed a `blind-fix`. None of the
5 revealed a new defect. Biome formatted the files and sorted their imports. It made two edits that
keep the same meaning, listed in each NOTES.md. No passing test and no assertion was changed.

### Properties and the live Go differential

`docs/fuzz/2026-12-05-pr1-fuzz.md` has the full report. In short:

- 21 approvals properties and 13 permissions properties written with fast-check 4.11. They run about
  1,000 times each inside `bun run check`, and at any scale with `FUZZ_RUNS` (`just fuzz`).
- Runs made: approvals at 200,000 runs per property (195 s, ≈ 3.95 M iterations) and 1,000,000
  (559 s, ≈ 19.75 M); permissions at 200,000 (630 s under load, ≈ 2.2 M).
- A Go oracle (`tools/fuzz-oracle/`) built against the Go twins with the pinned `go1.26.4`. The
  drivers compare every answer field by field: 1.3 M approvals inputs (jcs, statements, receipts) and
  1.0 M permissions inputs (permissions, requirements, catalogs, sets with about 1,500 decisions
  each). There were 0 mismatches.
- A drift probe with `go1.27.4` found F1 (below): 84 of 100,000 approvals inputs disagree.
- Every mismatch the driver finds is saved under `packages/*/tests/fuzz/regressions/` and replayed by
  the normal tests.
- Sanity run for this report: `FUZZ_RUNS=20000 bun run fuzz` passed. Approvals: 21 passed, 7
  expected fail, 26.5 s. Permissions: 13 passed, 2 expected fail, 94.7 s. The two packages ran in
  parallel, 96 s wall. `bun run check` took 23 s.

### Benchmarks

`docs/bench/` holds the saved session of 2026-12-04: 5 interleaved runs under Node 24.23.0 and Bun
1.4.4 of every benchmark in `packages/*/bench/run.ts`, run on the built `dist/` outside any test
runner. It also holds the median table with each line's run-to-run spread (`results.md`), the raw
mitata output and JSON records, and the bundle sizes (`size.md`): `@g3deon/approvals` 9,395 B min +
gzip, `/jcs` 4,836 B, `@g3deon/permissions` 7,640 B. Neither package has dependencies, and nothing
imports a `node:` module. Recipes: `just bench-save [runs]`, `just bench-size`
(`bun run bench:save`, `bun run bench:size`). The session ran while fuzzers were running: CPU was at
a median of 100% busy and the median spread was 15%. Treat these numbers as provisional (see below).

## Findings and the tests that pin them

**Status.** A1 to A5, P1 and P2 are fixed on the PR 1 branch and their tests are plain `it(...)` now;
none is `it.fails` any more. How each was fixed:

- A1: `escapeInvisible` escapes every character of a right-to-left block and every R, AL and AN code
  point, from a table generated from the Unicode 17 character database (`tools/bidi-table`); the README
  requires drawing the display with `dir="ltr"`, `unicode-bidi: bidi-override` and `white-space: pre-wrap`.
- A2: it also escapes U+FFFC, every unassigned code point, and a space that is first, last or next to
  another space or a quote.
- A3: `Expectation` is required and complete (deployment, host, proposal, capability, job version) and
  its nonce, times binding is all or none, as Go's `Verify` has it; an expectation that is missing, has
  an unknown member or breaks either rule is `invalid_call`.
- A4: `isValidText`, `statementJson` and `checkClientData` check their run-time types
  (`approvals/tests/hardening.test.ts`).
- A5: `readStatement` judges `issuedAt` whole (kind, then range) before `expiresAt`, as Go's parser does
  (same file).
- P1: `Denied.covers` of a non-string is `true` (fails closed).
- P2: `buildGrant` and `newCatalog` read each list once, into a copy that is checked and stored.
- P3: `newCatalog` reads only an own `scopes`, and a catalog stores an own (possibly empty) `scopes`
  for every permission, so a polluted `Object.prototype.scopes` is never read
  (`permissions/tests/hardening.test.ts`).
- P4: `buildGrant` detaches every resource ID (`detach`: interned, or a copy for an ID that looks like an
  array index), so a set no longer keeps the 1 MiB document it was read from; the test measures the
  heap after a collection, with a control (same file). Cost: 13 to 95 percent more parse time,
  `packages/permissions/README.md`.
- A6: CI actions are pinned by commit SHA (the same majors: checkout v4, setup-node v4, setup-bun v2),
  the workflow has `permissions: contents: read`, and both packages have a `prepack` that builds `dist`.
- The unkilled memory-bound mutants: the string list of `Scanner.strings` is pinned by a test of the
  list it returns (`permissions/tests/hardening.test.ts`). The caps in `scanSet` and `scanCatalog`
  only bound a private array that is never observable except as memory, and are left to the heap test.
- Not changed: P6 (information: merging is quadratic but bounded by the caps) and P7 (information: the
  `"reason" in x` checks read inherited properties; they fail closed, and a polluted prototype is
  already a compromised process; replacing them means rewriting about thirty type narrowings).
- `.superpowers/` is ignored; CLAUDE.md, AGENTS.md and `skills-lock.json` are in the repository.

Before the fixes each pinning test was `it.fails`; when a finding was fixed, vitest reported the unexpected
pass and the test was flipped to `it(...)`.

| ID | Finding | Pinned by (file › test) |
|---|---|---|
| A1 | The display does not escape strong right-to-left letters or Arabic-Indic digits, so bidi reordering moves JSON punctuation on screen (`{"א":1}` is drawn as `{"1:"א}`) | `approvals/tests/blind/display.test.ts` › blind: Hebrew letters next to digits and JSON punctuation cannot reorder the shown document; › blind: Arabic letters next to Arabic-Indic or ASCII digits cannot reorder the shown document; `approvals/tests/fuzz/display.fuzz.test.ts` › no strong right-to-left letter or Arabic-Indic digit appears raw (A1); › reviewApproval's display holds no raw right-to-left letter (A1, end to end) |
| A2 | U+FFFC, unassigned code points and runs of spaces are shown raw | `approvals/tests/blind/display.test.ts` › blind: U+FFFC (object replacement character) is escaped; `approvals/tests/fuzz/display.fuzz.test.ts` › no U+FFFC, unassigned code point or run of spaces appears raw (A2) |
| A3 | `reviewApproval` accepts a review with no `expect`, or a partial one, and a partial nonce/time binding (Go refuses it as `invalid_call`) | `approvals/tests/blind/review.test.ts` › blind: a partial Atta binding (a nonce without its times) is refused, not half-checked; `approvals/tests/fuzz/statement.fuzz.test.ts` › reviewApproval refuses a review whose expectation leaves out who the action is for (A3) |
| A4 | Public functions trust the TypeScript types at run time: `isValidText`, `statementJson` with non-strings or non-`Uint8Array`s (a duck-typed `host` injects a member into the signed JSON), `checkClientData` origins given as a string, an empty challenge, `evidenceHash` of a non-`Uint8Array` | `approvals/tests/fuzz/statement.fuzz.test.ts` › statementJson never throws on fields of the wrong run-time type (A4); › what statementJson accepts, parseStatement reads back to the same statement, whatever the run-time types (A4). `isValidText`, `checkClientData` and `evidenceHash` have no pinning test yet |
| A5 | The order of the reasons for `issuedAt` and `expiresAt` differs from Go | none on this branch: the blind review test checks `expiresAt <= issuedAt` only as `malformed`, and the differential's statement inputs did not reach it |
| A6 | Info. CI pins actions by tag, not commit SHA, and has no `permissions:` block; both packages publish a gitignored `dist` with no `prepack` (the local `dist` matched a fresh build) | none (configuration, not behaviour) |
| P1 | `Denied.covers` given a non-string ID fails open (denied `["2","10"]`, `covers(10)` is false) | `permissions/tests/fuzz/allows.fuzz.test.ts` › Denied.covers never reads a denied ID passed as a number as not denied (P1). The blind tests ask non-strings only of `Coverage.covers`, where `false` is the closed answer, and pass |
| P2 | A grant validates its resources on one read and stores them from a second, so a getter or Proxy list stores an invalid ID | `permissions/tests/blind/hostile.test.ts` › blind: an element that reads valid then invalid never ends up in a grant; `permissions/tests/fuzz/set.fuzz.test.ts` › a grant stores the resources it validated, even from a list that changes between reads (P2) |
| P3 | Low. With `Object.prototype.scopes` polluted, a catalog admits scoped grants of a permission declared without scopes (`catalog.ts:122`, `208`, `300`); fix: always store an own `scopes` | none on this branch |
| P4 | Low. A resource ID sliced from the document keeps the whole document alive: 200 kept sets from 1 MiB padded documents held +400.6 MiB on Bun (`json.ts:153`); fix: `intern()` each resource | none on this branch |
| P5 | Info. Through P2, the private constructors are reachable while the brand gate is open (`brand.ts:6-19`) | none on this branch (fixed with P2) |
| P6 | Info. Merging is quadratic but bounded by the caps: 52 ms for a 1 MiB document, 346 ms for `newSet` of 1,024 denials of 1,024 IDs (`set.ts:321-340`) | `docs/bench/results.md` (parseSet 1 MiB) |
| P7 | Info. `in` checks in both packages read inherited properties: with `Object.prototype.reason` polluted, caller text reaches the error; it still fails closed | none on this branch |
| F1 | Fixed 2026-12-05 (founder: the latest Go). `src/jcs/fold-table.ts` was Unicode 15.0 (Go 1.26); a Go twin built with Go 1.27 refused documents TS accepted (`{"Ᲊ":1,"ᲊ":2}`). Regenerated with go1.27.4 (Unicode 17.0.0, 1,512 entries); live differential against go1.27.4: 300,000 approvals and 200,000 permissions inputs, 0 mismatches | `approvals/tests/fuzz/regressions.fuzz.test.ts` › jcs-unicode17-fold.json agrees with Go (now `it`) |

New findings from this round (B*): none. The blind tests, the properties and the differential found
no defect beyond the list above. The fuzz report does add new reproductions of A4 (a number, a
duck-typed object, a 32-character string as `argsHash`, out-of-range nonce bytes).

## Open for the founder

1. **F1, which Unicode the fold table follows.** Decided by the founder on 2026-12-05: the latest Go,
   go1.27.4 (Unicode 17.0.0), for both repositories. `fold-table.ts` and both differential fixtures were
   regenerated with it, every generator and the oracle pin `toolchain go1.27.4`, and the F1 regression
   now runs as a plain test. A later Go that changes Unicode needs the same regeneration in the same
   change that moves the Go twin.
2. **Where the failing-known tests live.** This branch keeps every known finding as `it.fails`, so
   `bun run check` is green and each fix announces itself. Decide whether these tests should go onto
   the PR branch in this form, or wait as plain `it(...)` tests that land with each fix.
3. **Benchmark numbers.** `just bench-save` was rerun on 2026-12-05 (twice: once as it is, once pinned
   to four cores at high priority). Both sessions were noisy (median spread 53 to 63 percent, other
   programs using 30 to 40 percent of the CPU) and the numbers in the READMEs are from the pinned one.
   Rerun on a machine at rest before quoting any number or comparing it to the Go twins.
