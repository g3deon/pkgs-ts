# Porting `approvals/v0.1.0` to `@g3deon/approvals`, 2026-12-05

`@g3deon/approvals` followed the Go twin at `2a57ce5` (branch `feat/approvals` of g3deon/pkgs). The Go
package is now released as `approvals/v0.1.0`, commit `e4388a9311f71dba4df13adc1b8bb775083771c1` on
`main`. This note maps every Go change between the two commits under `approvals/` and
`tests/units/approvals/` to what this port does with it, and gives the plan. Branch:
`port/approvals-v0.1.0`, from `feat/approvals-and-permissions` at `bb48c1e`. `@g3deon/permissions`
does not change.

## What the TypeScript package covers

The package README draws the line, and it does not move here. The package covers the strict reader,
the canonical form, the statement and its challenge, the app's review (`reviewApproval`, the checks of
Go's `Verify` that need no key), the display, the receipt (build and parse) and the client-data checks.
It leaves out the trusted key manifest and its administration, signature verification, replay and
counters, and `jcs.Decode`. The Go round-2 design (`docs/superpowers/specs/2026-12-04-approvals-round2-design.md`,
section 7) lists what the TypeScript twin must add: the new vectors; the statement's `factors` member and
its suite coupling, with the refusals of `Statement.Bytes`; the manifest body rules only "if it reads
bodies" (it does not); and, in the app, refusing a ceremony for a factor statement until the code has
been checked.

## Mapping

| Go commit | Change | Here | Why |
|---|---|---|---|
| b923fb2 (DEVOPS-561) | A manifest key holding both `approve` and `admin` is refused; uses never change | Out of scope | Manifest body rules. This package reads no manifest. The manifest vectors changed, and `vectors.test.ts` does not read them |
| b9cfedb (562) | Signed manifest `issuedAt`, `MaxManifestAge`, `ErrManifestStale` (91918), `CheckFresh` | Out of scope | Manifest and verifier. 91918 is a server-only code, and the README says those are not defined here |
| 3d37a71 (564) | `Verify` checks the signature before comparing the statement | Out of scope, with Decision 4 | The review verifies no signature. In its spirit, the review now compares the received challenge right after the suite, before the fields and the time (Decision 4) |
| 3d37a71 (564) | `Expected.Evidence` holds the evidence bytes; nil is `invalid_call want.Evidence` | Ported | `request.evidence` was already bytes. New: evidence that is not a `Uint8Array` is `invalid_call argument=want.Evidence`, at Go's position (after the action fields, before the binding). Before, it threw |
| 3d37a71 (564) | `Approval.Args`: the canonical bytes that were hashed | Already the case | `review.canonical.args` is the text that was hashed |
| 3d37a71 (564) | `Statement.challenge` skips the lifetime rule so step 9 judges it | Ported with Decision 4 | The review compares the challenge before the time checks, so it recomputes it without the lifetime rule (internal `reviewedStatement`), and the time step still says `Lifetime not positive` |
| 3056e8b (575) | `Statement.Factors`, `SuiteWebAuthnES256Factors`, `FactorOTP`; `Bytes` writes `factors` between `expiresAt` and `host`; suite and factors coupled both ways (`invalid_call Statement.Factors`) | Ported | `Statement.factors`, `SUITE_WEBAUTHN_ES256_FACTORS`, `FACTOR_OTP`, `statementJson` |
| 3056e8b (575) | Parsing: statement `factors` ("Invalid factors"), "Suite and factors disagree"; receipt `factors` ("Invalid factors", "Factors disagree"), `Receipt.Factors`, `FactorProof` | Ported | `readStatement`, `parseReceipt`, `Receipt.factors`, `FactorProof` |
| 3056e8b (575) | `Verify` accepts both suites; `Expected.Factors` compared as `mismatch field=factors`; `invalid_call want.Factors` | Ported, with Decisions 1 and 3 | `reviewApproval` accepts both suites. `expect.factors` is the factor types, the counterpart of `Expected.Factors` without the `Check`; `expect.factorsConfirmed` gates the ceremony |
| 3056e8b (575) | `FactorCheck.Check`, `FactorInput`, `ErrFactor` (91919), step 10 | Out of scope | A proof is checked by the caller on the server. The app holds no secret to check one against |
| 3056e8b (575) | A receipt carries proofs | Ported, with Decision 2 | `parseReceipt` reads the Go wire shape with proofs. `buildReceipt` never writes proofs: the server adds them |
| 644bd38, 5e328be | Round-2 minors: the parse order documented in `ParseReceipt` and pinned one test per position (R2-3, R2-4); `want.Factors` judged and copied once (R2-1) | Ported | The seven steps and the order inside step 4 are followed and pinned by a unit test per position. `expect.factors` is read once into a copy |
| 644bd38 | A manifest body without `issuedAt` is "Missing member"; R2-2, R2-5, R2-6 | Out of scope | Manifest, verifier settings, Go fuzz oracle, Go style |
| c8a5c41 | Go 1.27 and `unicode.Version` pinned | Already the case | The fold table, the bidi table and every fixture were made with go1.27.4 (Unicode 17.0.0), finding F1. New: a test asserts that the differential fixture's Unicode version is 17.0.0 |
| c6e8f08, 5cf63f5 (S2-2) | Client data: a member whose name folds to `type`, `challenge`, `origin`, `crossOrigin` or `topOrigin` without being that name is `clientData`, also after `_` and `-` are dropped | Ported | `checkClientData`, with `foldName` (the same key as `strings.EqualFold`) |
| 924d29a (S2-4) | `Review` and `ReviewGenesis` refuse what no Verifier can open | Out of scope | Manifest review, for the administrators' tool |
| 5f065dc, 5cf63f5 (S2-5) | `print.go`: six types print names and lengths, never bytes | Ported, Decision 5 | What the package returns prints its type, names and lengths through `util.inspect`, `console.log` and `toString`; the wire is untouched |
| 56068d9 (S2-1) | Docs: a factor proof must be unguessable; Check may run many times | Docs only | The README's receipt section says a proof is opaque, unsigned and checked by the server |
| 7d99602 (S2-3, S2-7), 54461a7 (S2-6) | Docs: cost of junk receipts, one deployment per credential, one nonce set per Host; counter in the usage example | Out of scope | Server operation |
| 8911f68 | Go blind tests, round 2 | Test only | They inform the unit tests here |

## Plan

1. **Vectors.** Copy `tests/units/approvals/testdata/vectors.json` from the tag byte for byte and record
   it in `fixtures/sources.json`. `vectors.test.ts` reads `factors`, so "statement 3" fails until
   step 2 lands.
2. **Statement.** A unit test first for each rule: the bytes of the factor vector; old statements
   unchanged; `unsupported_suite` before `Statement.Factors`; the coupling both ways; invalid lists
   (empty with the factors suite, a repeat, an unknown type, more than 4, not an array, not strings);
   the parse order inside the statement (members, factors, text members, suite agreement, type,
   hashes, nonce, times).
3. **Receipt.** Tests for the seven parse steps of `ParseReceipt`'s doc, one per position, including
   "webauthn before the receipt's factors" and "a proof's own damage is Invalid factors, never Invalid
   base64url". Then `buildReceipt` with proofs.
4. **Review.** Both suites; `expect.factors` (absent means none) compared after `evidenceHash`;
   `invalid_call want.Factors` and `want.Evidence` at Go's positions.
5. **Client data.** The folded-name refusals, with and without `_` and `-`, and the near misses that
   stay unknown members (`crossOrigin ` with a space, `cross.origin`).
6. **Display (M-5).** A fast-check property, a hard gate: two statements that differ only in factors
   display differently, and the factor statement's display holds `"factors":["otp"]`.
7. **Fixtures and oracle.** Extend `tools/approvals-fixtures` with factor statements and receipts,
   every new reason and the client-data refusals. Regenerate `fixtures/approvals/differential.json`
   with go1.27.4 against `e4388a9`. Extend the differential test to read `factors`. Extend
   `tools/fuzz-oracle` with statement and receipt factors and a `clientData` op, point its comments at
   the tag, and extend `diff.ts` to generate them.
8. **Docs.** The package README (API, receipt, review, client data, the Go source), `fixtures/README.md`
   and `scripts/gen-fixtures.sh` stop saying approvals lives on `feat/approvals`. Status tables,
   badges, `docs/progress.svg` and the Performance sections are not touched.
9. **Blind tests** for the new surface, written by a subagent that sees only the built `.d.ts`, the
   README and the Go `doc.go` and `receipt.go` doc comments.
10. **Gates**: lint, typecheck, test (unit and fuzz) and build from the root; the live differential at
    200,000 inputs with 0 mismatches; permissions still green.

## Decided by the founder

The five items left open by the port were settled on 2026-12-05. The founder's rule: the safest option
wins, even when it takes more code. Each was implemented test first, in its own commit.

1. **`expect.factors` in the review.** Decided by the founder 2026-12-05: keep `expect.factors`, the
   factor types only, fail-closed. Absent means no factors, and a factor statement the app did not
   declare is `mismatch field=factors`. There is no `check` function: a check needs the code's secret
   (the OTP secret), and it must never be in the browser. Go's `{type, check}` pairs and a `check`
   member are refused (`invalid_call want.Factors`, `invalid_call expect`). Documented in
   `ExpectedAction.factors` and the README's review section.
2. **Who puts the proofs in the receipt.** Decided by the founder 2026-12-05: only the server.
   `buildReceipt(input: ReceiptInput)` (`{ statement, keyId, assertion }`, no `factors`) refuses a
   `factors` input, whatever its value and also from plain JavaScript or through the prototype, as
   `invalid_call argument=input.factors`, before anything else. For a statement that requires factors
   it writes the receipt without proofs. The calling system's server (Atta's) adds the `factors`
   member, first since `factors` sorts before `keyId`, before Go's `Verify`; until it does, Go's
   `ParseReceipt` refuses the receipt, and so does `parseReceipt` (`Factors disagree`). The read-back
   keeps every other rule of `parseReceipt`. `parseReceipt` still reads the full Go wire shape with
   proofs, exactly as Go does. Four blind tests that gave `buildReceipt` proofs were rewritten to the
   decision, as a decision change and not a blind-test failure (`tests/blind/NOTES.md`).
3. **Gating the ceremony on the code.** Decided by the founder 2026-12-05: a required gate.
   `ExpectedAction.factorsConfirmed?: boolean`. When `expect.factors` declares a factor, the review
   refuses anything but exactly `true` (left out, `false`, or a value that is not a boolean); when it
   declares none, `true` is refused, so a confused app is caught. The app sets it only after its server
   has confirmed the code. The refusal is `invalid_call argument=expect.factorsConfirmed`: the review
   reports a missing or wrong expectation member as `invalid_call` naming it, and this is one. It is
   judged in step 1, after `want.Factors` and before the arguments and the statement. Because the
   statement must require exactly the declared factors, a factor statement never passes the review
   without `factorsConfirmed: true`; a fast-check property holds it and fails when the gate is
   removed. The expectation is now read once into a snapshot.
4. **Order of the review's challenge check.** Decided by the founder 2026-12-05: the challenge first.
   `reviewApproval` checks the policy, clock and expectation, then the arguments, the statement and
   the suite, then compares the challenge, then the fields, then the time. This is in the spirit of Go
   564, which checks the binding before revealing anything about a guessed action. The challenge is
   recomputed without the lifetime rule, as Go's `Statement.challenge` is. `parseStatement` and
   `parseReceipt` keep exactly Go's parse order, so the A5 time-order tests of `hardening.test.ts`, which
   are parse-order tests, did not change. The review order tests (`review.test.ts`, the factor order
   tests of `factors.test.ts`, and three blind order tests) were updated. The order is documented in
   the README.
5. **Printing secrets (S2-5).** Decided by the founder 2026-12-05: redact on print, wire untouched. A
   parsed `Statement`, a parsed `Receipt`, its assertion, each `FactorProof`, an `ApprovalReview` (and
   its `canonical` and `display` objects) and a checked `ClientData` print like Go's `print.go`: their
   type, the names of the action, the factor types and the times, and the length of every byte field or
   private text, for example `approvals.FactorProof{type: "otp", proof: 32 bytes}`. Each gets two own,
   non-enumerable, unchangeable members: `Symbol.for("nodejs.util.inspect.custom")` (Node and Bun
   `util.inspect` and `console.log`, `Bun.inspect`) and `toString` (`String(x)`, template literals).
   `Symbol.toStringTag` is not set, because it changes `Object.prototype.toString`, which deep-equality
   checks compare. There is no `toJSON` and no enumerable member changes, so `JSON.stringify`,
   `structuredClone`, the canonical bytes, `statementBytes`, the challenge and every vector stay byte
   for byte. Unit tests, two fast-check properties and a test run under Bun hold this. There is no
   `node:` import and still no dependency. The objects stay unfrozen, as they were.

## Results

All results are from this Windows machine on 2026-12-05, with Go 1.27.4 (Unicode 17.0.0), bun 1.4.4 and
Node 24.

- **Fixtures.** `vectors.json` is copied byte for byte from the tag. `differential.json` was regenerated
  with `scripts/gen-fixtures.sh approvals` (`PKGS_APPROVALS=../pkgs-ts-goref` at `e4388a9`). It holds
  7397 jcs cases, 1020 statements (120 with factors, 200 factor breaks), 1020 receipts and 797
  client-data cases. Both sha256 values are in `fixtures/sources.json`.
- **Unit tests.** `@g3deon/approvals` has 427 tests in 19 files, outside `tests/fuzz`. That includes 156
  blind tests, 51 of them new in `blind/factors.test.ts`.
- **Fuzz tests.** There are 34 tests in 4 files. New this release: the M-5 hard gate (two statements
  that differ only in factors never share a display, and the review refuses factors the app did not
  declare), and round trips of factor statements and receipts with proofs.
- **Live differential.** `bun packages/approvals/tests/fuzz/diff.ts 200000` (seed 1222679649) ran
  200000 inputs in 35.6 s with 0 mismatches:
  - jcs 91983;
  - receipt 46460, of which 2099 statement `Invalid factors`, 829 `Suite and factors disagree`, 1877
    receipt `Invalid factors` and 442 `Factors disagree`;
  - client 30976, with every check reached;
  - stmt 30581, of which 3247 `Statement.Factors`.
- **Order tests.** The documents of the A5 order tests (`hardening.test.ts`) and of the new factor
  order tests (`factors.test.ts`) were sent to the oracle as receipts: 24 documents, 0 differences.
  `"factors":null` in a statement and in a receipt, and repeated proofs, also agree with Go.
- **Permissions.** Unchanged and green: 997 unit and 15 fuzz tests.

### After the founder's decisions

From the same machine on 2026-12-05, at the head of `port/approvals-v0.1.0` after the five decisions.

- **Unit tests.** `@g3deon/approvals` has 457 tests in 20 files, outside `tests/fuzz`. That includes 156
  blind tests (51 in `blind/factors.test.ts`) and the new `print.test.ts`.
- **Fuzz tests.** There are 37 tests in 5 files. New: a factor statement never passes the review without
  `factorsConfirmed: true` (nor a plain one with it); a receipt reads back once the server adds the
  proofs and `buildReceipt` takes no factors input; and `print.fuzz.test.ts`, where a parsed statement
  and a parsed receipt print no byte field while their JSON, bytes and challenge are unchanged.
- **Live differential.** `bun packages/approvals/tests/fuzz/diff.ts 200000` (seed 1224532482) ran
  200000 inputs in 24.7 s with 0 mismatches:
  - jcs 92561;
  - receipt 45867, of which 1993 statement `Invalid factors`, 788 `Suite and factors disagree`, 1857
    receipt `Invalid factors`, 399 `Factors disagree` and 1456 accepted with factors;
  - client 30858;
  - stmt 30714, of which 3303 `Statement.Factors`.
- **Gates.** `bun run check` (lint, typecheck, unit and fuzz tests, build) and `bun run build` pass from
  the root. `node scripts/bench-size.mjs` finds no dependency and no `node:` import in `dist/` or the
  bundles.
- **Permissions.** Unchanged and green: 997 unit and 15 fuzz tests. Its `allocation.test.ts` counts GC
  events, so it failed once under the parallel load of a full `bun run check`, then passed alone three
  times and in the next full run.
