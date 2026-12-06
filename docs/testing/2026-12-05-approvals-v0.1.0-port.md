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
| 3d37a71 (564) | `Verify` checks the signature before comparing the statement | Out of scope, with one Open item | The review verifies no signature. Its order (fields, then time, then the received challenge) is unchanged. See Open item 4 |
| 3d37a71 (564) | `Expected.Evidence` holds the evidence bytes; nil is `invalid_call want.Evidence` | Ported | `request.evidence` was already bytes. New: evidence that is not a `Uint8Array` is `invalid_call argument=want.Evidence`, at Go's position (after the action fields, before the binding). Before, it threw |
| 3d37a71 (564) | `Approval.Args`: the canonical bytes that were hashed | Already the case | `review.canonical.args` is the text that was hashed |
| 3d37a71 (564) | `Statement.challenge` skips the lifetime rule so step 9 judges it | No change needed | The review computes the challenge after the time checks |
| 3056e8b (575) | `Statement.Factors`, `SuiteWebAuthnES256Factors`, `FactorOTP`; `Bytes` writes `factors` between `expiresAt` and `host`; suite and factors coupled both ways (`invalid_call Statement.Factors`) | Ported | `Statement.factors`, `SUITE_WEBAUTHN_ES256_FACTORS`, `FACTOR_OTP`, `statementJson` |
| 3056e8b (575) | Parsing: statement `factors` ("Invalid factors"), "Suite and factors disagree"; receipt `factors` ("Invalid factors", "Factors disagree"), `Receipt.Factors`, `FactorProof` | Ported | `readStatement`, `parseReceipt`, `Receipt.factors`, `FactorProof` |
| 3056e8b (575) | `Verify` accepts both suites; `Expected.Factors` compared as `mismatch field=factors`; `invalid_call want.Factors` | Ported, with Open items 1 and 2 | `reviewApproval` accepts both suites. `expect.factors` is the factor types, the counterpart of `Expected.Factors` without the `Check` |
| 3056e8b (575) | `FactorCheck.Check`, `FactorInput`, `ErrFactor` (91919), step 10 | Out of scope | A proof is checked by the caller on the server. The app holds no secret to check one against |
| 3056e8b (575) | A receipt carries proofs | Ported, with Open item 2 | `buildReceipt` takes optional `factors` (the Go wire shape) and reads its document back |
| 644bd38, 5e328be | Round-2 minors: the parse order documented in `ParseReceipt` and pinned one test per position (R2-3, R2-4); `want.Factors` judged and copied once (R2-1) | Ported | The seven steps and the order inside step 4 are followed and pinned by a unit test per position. `expect.factors` is read once into a copy |
| 644bd38 | A manifest body without `issuedAt` is "Missing member"; R2-2, R2-5, R2-6 | Out of scope | Manifest, verifier settings, Go fuzz oracle, Go style |
| c8a5c41 | Go 1.27 and `unicode.Version` pinned | Already the case | The fold table, the bidi table and every fixture were made with go1.27.4 (Unicode 17.0.0), finding F1. New: a test asserts that the differential fixture's Unicode version is 17.0.0 |
| c6e8f08, 5cf63f5 (S2-2) | Client data: a member whose name folds to `type`, `challenge`, `origin`, `crossOrigin` or `topOrigin` without being that name is `clientData`, also after `_` and `-` are dropped | Ported | `checkClientData`, with `foldName` (the same key as `strings.EqualFold`) |
| 924d29a (S2-4) | `Review` and `ReviewGenesis` refuse what no Verifier can open | Out of scope | Manifest review, for the administrators' tool |
| 5f065dc, 5cf63f5 (S2-5) | `print.go`: six types print names and lengths, never bytes | Out of scope, Open item 5 | No TS counterpart in the spec. The TS values are plain objects and `Uint8Array`s |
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

## Open for the founder

1. **`expect.factors` in the review.** Go's `Expected.Factors` is a list of `{Type, Check}`. The port
   adds `expect.factors`, the types alone, because the app checks no proof. Without it, the review
   would have to either accept a factor statement it cannot judge or refuse it with a reason Go never
   gives. Absent means "none", so a factor statement is `mismatch field=factors` for an app that does
   not declare it, the fail-closed row of the Go design. Founder: keep this member, or have the review
   refuse every factor statement until the app flow is designed?
2. **Who puts the proofs in the receipt.** The Go design says the calling system produces a proof
   "possibly after the person signed". `buildReceipt` takes optional `factors` so the app can write
   the Go wire shape when it holds them, and refuses a factor statement without them ("Factors
   disagree" on read-back). If the calling system adds proofs on the server, the app never builds a
   factor receipt. Founder: confirm where receipts with proofs are assembled.
3. **Gating the ceremony on the code.** Go spec section 7 asks the app to refuse a ceremony for a
   factor statement until the code has been checked. The package cannot know when that happens. It
   exposes `statement.factors` (and `expect.factors` must name them), and the README tells the app to
   gate. No API was added for it.
4. **Order of the review's challenge check.** Go 564 moved the signature ahead of the statement
   comparison so an unsigned sender learns nothing about a guessed action. The review's last step
   compares the challenge Atta sent with the one recomputed. That is not a signature, and its refusal
   is shown to the person on their own device, so the order was kept (fields, time, challenge).
   Founder: confirm, or move the challenge comparison ahead of the field comparison.
5. **Printing secrets (S2-5).** Go types no longer print nonces, hashes or proofs. In TypeScript a
   `Statement` or `Receipt` is a plain object, so `console.log` prints its bytes, factor proofs
   included. No `toString`/`inspect` was invented. Founder: decide whether the TS values need a
   redacting form.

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
