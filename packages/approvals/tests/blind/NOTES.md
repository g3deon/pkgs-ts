# Blind tests for `@g3deon/approvals`: notes

Written without reading the implementation, its tests or fixtures. The only sources were `types/`,
`README.md`, `package.json`, `HOW-TO-RUN.md` and `spec/` in this folder. Imports come only from
`"@g3deon/approvals"` and `"@g3deon/approvals/jcs"`. Every test is named `blind: ...`. The tests have not
been run, because the blind tester has no access to the repo. Typing was checked by reading the `.d.ts`
files and allowing for `strict`, `noUncheckedIndexedAccess` and `exactOptionalPropertyTypes`.

There are 103 tests in 6 files. That is more than the 40–80 the brief aimed for. Each large table (the
reasons, the character classes) is still one test, and a test is only split off where a failure should
point at one rule.

Independent oracles used inside the tests:
- SHA-256 through Web Crypto (`globalThis.crypto.subtle`, typed locally): `SHA-256(tag || bytes)` with the
  tags written out as literals, not taken from `TAGS`.
- A base64url encoder written in the test files.
- A small UAX #9 resolver (rules W2–W7, N1–N2, I1; no explicit embeddings) used to tell when JSON
  punctuation would be drawn out of its logical place. The test "oracle self-check" checks this resolver
  on its own.

## Files and the contract behind each group

| File | Tests | Group | Contract source |
|---|---|---|---|
| `reader.test.ts` | 25 | Error shape (91901, `malformed`, `part=json`, Go message) | README "Errors"; jcs-doc.go example output |
| | | Size limit: checked first, counted in UTF-8 bytes, limit itself accepted; bad limit is `invalid_call` | README "The strict reader…" ("checked first, in UTF-8 bytes", "never 'no limit'"); jcs-doc.go "Too long" |
| | | One test per reason: BOM, Syntax, Trailing text, Invalid UTF-8 (overlong, encoded surrogate, > U+10FFFF, stray continuation, truncated, in names; unpaired surrogate in a JS string), Lone surrogate (incl. `\ud800A`), Control character, Noncharacter (raw/escaped, several planes, names), Duplicate name after unescape, Case-colliding (ASCII, Kelvin, long s, sigma, ß/ẞ, `__proto__`), Not an integer (`-0`, `1.0`, `1e2`, `01`), Number out of range (±2^53), Too deep (32 ok / 33 refused) | README reason table; jcs-doc.go `Parse` list; design "jcs" section; README "JsonDocument … refused as invalid UTF-8" |
| | | Arguments: null refused (`invalid_args`, `Null`), reader reasons passed through as `invalid_args` | README `canonicalizeArgs`; types/jcs/parse.d.ts; approvals-doc.go "ErrInvalidArgs" |
| | | Tree shape, exact `lookup`, no prototype reach, no input in errors | README tree paragraph and "Names are read exactly"; types/jcs/reader.d.ts; README "An error never carries your data" |
| `canonical.test.ts` | 9 | RFC 8785: README example, §3.2.3 example, U+1F600 before U+FB33 (and U+10000 before U+E000), §3.2.2.2 escapes incl. `quote` on both string paths, integers, whitespace dropped, idempotence and fixed point, one form per value | jcs-doc.go `Canonicalize`; README examples and "Why the canonical text sorts…", "Performance" (`quote` above 24 chars); RFC text quoted in security review §8 |
| | | `__proto__`, `constructor`, `prototype`, `toString` as names; `Object.prototype` unchanged | README tree paragraph; types/jcs/reader.d.ts `ObjectValue` |
| `statement.test.ts` | 21 | Constants, tags (no tag a prefix of another), limits | README "Statement and challenge"; types/statement.d.ts; approvals-doc.go "Domain tags", "Limits" |
| | | Text rule, checked over every code unit up to U+03FF | README `isValidText`; approvals-doc.go "Limits" |
| | | `statementJson` exact bytes, raw `/ < > & ~ !`, canonical base64url, `unsupported_suite`, `invalid_call` with `Statement.<Field>`, hash/nonce/time rules | README "statementJson refuses…"; approvals-doc.go "The statement", "Limits"; design "The statement and its challenge" |
| | | Challenge, argsHash and evidenceHash checked against Web Crypto; domain separation; one hash per value; the 256 KiB bound; every field changes the challenge | README table formulas; approvals-doc.go "Domain tags" |
| | | base64url: canonical spelling only, round-trip at every length | README "Encodings"; types/bytes.d.ts |
| | | `parseStatement`: round-trip from any spelling; `part=statement` reasons; `part=json` reasons; 4096-byte bound | types/statement.d.ts `parseStatement`/`readStatement`; approvals-doc.go "Faults" reason list |
| `review.test.ts` | 17 | Honest approval and what the review returns; challenge as base64url text | README "The review" |
| | | `argsHash`, `evidenceHash` and `challenge` mismatches; what `expect` binds; the order of the fields; partial nonce/time binding | README checks 5 and 7; types/review.d.ts; approvals-doc.go "Expected.Nonce…" |
| | | Order of the checks (config/clock, then args, then parse, then suite, then fields, then time, then challenge) | README checks 1–7 |
| | | Skew (30 default, 0 means default, 120), expiry, MaxTTL (300 default, 10, 900) boundaries to the second; `resolveLifetimePolicy` settings and reasons | README lifetime paragraph; types/review.d.ts `POLICY`, `resolveLifetimePolicy` |
| `receipt-client-data.test.ts` | 16 | Receipt exact document, read back, length bounds, key ID, `factors`/missing/unknown members, canonical base64url, zero hash, 16 KiB, reader ambiguities | README "Receipt and client data"; types/receipt.d.ts; approvals-doc.go receipt shape, "Limits", "Faults" |
| | | Client data: accepted form, `type`, `challenge`, `origin`, `topOrigin`, `crossOrigin`, `clientData`, the 4096 bound, the order of the checks | README; types/client-data.d.ts; design "The assertion (webauthn)" step 1 |
| `display.test.ts` | 15 | Each documented class escaped in names and values (Cc incl. DEL/C1, Cf incl. bidi/joiners/BOM/soft hyphen/tags, U+2028/2029, non-U+0020 spaces, private use, default-ignorables incl. variation selectors and Hangul fillers, blank Braille); visible text untouched | README "What is displayed"; types/display.d.ts |
| | | No ambiguity: every display reads back as the same value, an escape never collides with a typed backslash, documents that differ by one invisible character never display alike, RLO in a name, `review.display` against `canonical` and the hash | Security review M-5; design residual risk 2; README "Show the canonical document" |
| | | U+FFFC; Hebrew/Arabic letters next to digits and JSON punctuation | M-5 (stricter reading, see below) |

## Ambiguities (each test written to the stricter reading, marked `// ambiguity:` in the code)

1. **Bidi reordering of visible right-to-left letters** (`display.test.ts`, 2 tests: Hebrew and
   Arabic). The README escapes only invisible characters. Under the Unicode bidi algorithm,
   `["א",1]` is drawn as `["1,"א]` and `{"א":1}` as `{"1:"א}`, so the JSON punctuation moves with the
   letters. M-5 says "never see one thing and sign another", so these tests require that no JSON token
   outside string contents is reordered. **These two tests are expected to fail against an implementation
   that does exactly what the README says.** A failure is a finding for the founder or reviewer, not a
   broken test. The oracle self-check shows that escaping the letter (`א`) satisfies the property.
2. **U+FFFC** (`display.test.ts`). It is `So`, outside the documented classes, and renderers draw it as
   a box, as an embedded object or as nothing. The test requires it to be escaped. It will fail if the
   implementation follows the README literally.
3. **Runs of U+0020** (`display.test.ts`). The README keeps U+0020. The test checks only that runs are
   kept exactly and stay distinct. Collapsing them on screen (HTML `white-space: normal`) is left to the
   app and noted in the code.
4. **Partial nonce/issuedAt/expiresAt binding in `expect`** (`review.test.ts`). Go refuses a partial
   binding as `invalid_call`. The README says only "when set". The test requires the review to refuse it
   too (kind `invalid_call`, argument name not checked).
5. **A challenge text that is not canonical base64url** (`review.test.ts`). The fault is not documented.
   The test requires only that it is refused, of any kind.
6. **`decodeBase64Url("")`** (`statement.test.ts`). The test expects `[]`, because `""` is the only text
   the encoder can give for zero bytes.
7. **Client data over 4096 bytes** (`receipt-client-data.test.ts`). The fault is not documented. The test
   expects `check=clientData` and accepts exactly 4096 bytes.
8. **Receipt key ID outside the text rule** (`receipt-client-data.test.ts`). The closed list has both
   `Invalid text` and `Invalid key ID`. The test expects `part=receipt reason=Invalid key ID`.
9. **The `now` argument name** (`review.test.ts`). The README does not name it for `reviewApproval`. The
   test expects `argument=now`, the Go name, which is also the TypeScript field name.
10. **Assumptions taken from the Go doc and not restated in the README** (smaller):
    - `Statement.<Field>` names follow Go's struct field order when one field is broken.
    - `statementJson` does not apply a lifetime policy (`issuedAt 0`, `expiresAt 2^53-1` is accepted;
      security review R4 relies on this).
    - `ß` and `ẞ` (U+1E9E) collide under Go's `SimpleFold`.
    - The review's `expiresAt <= issuedAt` refusal is checked only as `malformed`, not by its reason.
    - The invalid limit (`maxBytes`) is checked only as `invalid_call`, not by its argument name.
11. **Hex case of display escapes.** The README does not say whether hex digits are upper or lower case,
    so the display tests match escapes without regard to case. Lower case is required only where RFC 8785
    asks for it (`canonical`/`quote`).

## What the tester saw (snapshot)

The blind folder itself lives in `.superpowers/blind/`-style scratch space that is not committed, so
this is the record of it. The tester saw exactly these files, and nothing else of either repository:

| File | Source |
|---|---|
| `README.md` | `packages/approvals/README.md` at PR commit `534858b` (same blob, `dec6634`) |
| `package.json` | `packages/approvals/package.json` at `534858b` (exports map) |
| `HOW-TO-RUN.md` | written for the tester: public imports only, vitest 5, where the files go |
| `types/index.d.ts`, `bytes.d.ts`, `client-data.d.ts`, `display.d.ts`, `errors.d.ts`, `receipt.d.ts`, `review.d.ts`, `sha256.d.ts`, `statement.d.ts` | `tsc -p tsconfig.build.json` output of `packages/approvals/src` at `534858b` |
| `types/jcs/index.d.ts`, `canonical.d.ts`, `fold-table.d.ts`, `fold.d.ts`, `parse.d.ts`, `reader.d.ts` | the same build, `src/jcs` |
| `spec/approvals-doc.go` | g3deon/pkgs `approvals/doc.go` at `2a57ce5` (blob `85f7444`) |
| `spec/jcs-doc.go` | g3deon/pkgs `approvals/jcs/doc.go` at `2a57ce5` (blob `50c8816`) |
| `spec/2026-12-02-approvals-design.md` | g3deon/pkgs `docs/superpowers/specs/2026-12-02-approvals-design.md` at `2a57ce5` (blob `a0a2fc8`) |
| `spec/2026-12-04-approvals-security-review.md` | g3deon/pkgs `docs/superpowers/reviews/2026-12-04-approvals-security-review.md` at `2a57ce5` (blob `ea75de8`) |

PR under test: g3deon/pkgs-ts#1, commit `534858b` ("feat: approvals and permissions, twins of the Go
packages"). Go reference: g3deon/pkgs `2a57ce5` ("docs(approvals): the founder's decisions of
2026-12-04").

## Results in the repo (2026-12-04)

Run with `bun run --filter @g3deon/approvals test`: 103 tests, 99 passed as written, 4 failed. The
four were triaged against the implementation, the README and the Go doc. All four are known findings
and are now `it.fails` with a `// known: <ID> — flip to it() when fixed` comment. No test needed a
`blind-fix`, and no new defect was found.

| Test | Finding | Why it fails |
|---|---|---|
| `display.test.ts` › U+FFFC (object replacement character) is escaped | A2 | `src/display.ts` escapes Cc, Cf, Zl, Zp, Zs, Co, Default_Ignorable and U+2800; U+FFFC is So |
| `display.test.ts` › Hebrew letters next to digits and JSON punctuation cannot reorder the shown document | A1 | `{"א":1}` is shown raw; strong RTL letters are not escaped |
| `display.test.ts` › Arabic letters next to Arabic-Indic or ASCII digits cannot reorder the shown document | A1 | `["ا","١"]` is shown raw |
| `review.test.ts` › a partial Atta binding (a nonce without its times) is refused, not half-checked | A3 | `src/review.ts` checks each `expect` member only "when set", so `{ nonce }` alone is accepted; Go refuses it as `invalid_call` |

## Mechanical edits made when the files entered the repo

Biome (`biome check --write`) formatted the files and sorted their imports. It made no other change,
except two that keep the same meaning: `Object.prototype.hasOwnProperty.call(o, k)` became
`Object.hasOwn(o, k)` (approvals `canonical.test.ts`), and `(x as Record<string, unknown>).polluted`
became `["polluted"]` for `noPropertyAccessFromIndexSignature` (permissions `hostile.test.ts`). No
assertion was changed.

## blind-fix for approvals/v0.1.0 (2026-12-05)

One assertion changed because the Go twin's design changed under it. The test wrote it from the Go doc
of `2a57ce5`, where `factors` was a reserved receipt member, refused as `Unknown member`. At
`approvals/v0.1.0` (`e4388a9`, DEVOPS-575) `factors` is the receipt's list of factor proofs, and an
empty list is `part=receipt reason=Invalid factors`. Go's own fixtures say so. In
`receipt-client-data.test.ts` › "parseReceipt requires every member and refuses any other, factors
included", the expected reason for `"factors":[]` is now `Invalid factors`, marked `// blind-fix`. The
rest of the test is unchanged.

## factors.test.ts (approvals/v0.1.0)

Blind tests of the second-factor release, written from `types/**/*.d.ts`, `README.md`,
`spec/approvals-doc.go` and `spec/approvals-receipt-doc-comments.txt` only. 51 tests, each named
`blind: ...`. The source is ASCII: U+017F and U+212A are written as `\u` escapes.

| Group | Tests | Contract source |
|---|---:|---|
| statement factors: constants, `statementJson` bytes with and without factors, challenge, `invalid_call` `Statement.Factors`, `parseStatement` reasons and their order, round trips | 14 | `statement.d.ts` (`SUITE_WEBAUTHN_ES256_FACTORS`, `FACTOR_OTP`, `Statement.factors`, `statementJson`, `readStatement`); README "Statement and challenge"; Go doc "The statement", "Domain tags", "Limits", "Faults" |
| receipt factors: `RECEIPT_LIMITS`, `buildReceipt` bytes and refusals, `parseReceipt` `factors` limits, `Invalid factors`, `Factors disagree`, order of steps 1 to 7 | 17 | `receipt.d.ts` (`parseReceipt` steps, `buildReceipt`, `FactorProof`); README "Receipt and client data"; `approvals-receipt-doc-comments.txt` (ParseReceipt order, proof rules); Go doc "The statement", "Limits" |
| review factors: both suites, `mismatch` `factors` both ways, where factors are compared, `want.Factors`, `want.Evidence`, `unsupported_suite` first, display | 12 | `review.d.ts` (`ExpectedAction.factors`, `reviewApproval` steps 1 to 7); README "The review"; Go doc "Verify and what the caller records" (Expected.Factors, nil Evidence), "Faults" |
| client data S2-2: case variants, `_` and `-` dropped, long s, escaped spellings, exact and unrelated names accepted, order against type/challenge/origin | 8 | `client-data.d.ts` (`checkClientData`); README "Receipt and client data"; Go doc "Faults" (ErrAssertion check list) |

### Ambiguities left out (or asserted only as far as the contract goes)

1. **`statementJson` order between faults.** The contract names `Statement.Factors` and the other
   `Statement.<field>` arguments, but not which one wins when a statement has a bad factor list and
   another bad field, nor whether an unknown suite with factors is `unsupported_suite` or
   `Statement.Factors`. Not tested.
2. **The fault `buildReceipt` gives.** It reads its output back with `parseReceipt`, but the contract
   does not say whether a proof list that does not match the statement (or a proof of 0 or 1025
   bytes, or of type `sms`) comes back as `malformed` (from the read-back) or `invalid_call`. The test
   checks only `ok === false`.
3. **The part of a key ID refusal.** Step 3 of `parseReceipt` lists "Not a string" and "Invalid key
   ID" but does not name the part (the list of parts makes `receipt` likely). The test checks only
   `kind` and `reason`.
4. **Order inside review step 1.** README and `review.d.ts` list the policy, the clock, the
   expectation's members, `want.Evidence`, the binding and `want.Factors` in one sentence, but do not
   say that this is the order. Only the order between steps is tested (`want.Factors` and
   `want.Evidence` before `invalid_args`, `malformed` and `mismatch`). Never tested: `want.Evidence`
   against `want.Factors`, `want.Factors` against `want.Host` or `invalid_config`.
5. **The shape of `expect.factors`.** A non-array value or non-string entries (outside the types)
   are not tested. Whether the list must be sorted is not tested either: `review.d.ts` says "known
   types, each once, at most 4" and no more. With one known type the question cannot come up.
6. **The `invalid_call` message.** Go's ErrInvalidCall carries `argument, reason`, and the README's
   table lists only `argument`. The `message` of an `invalid_call` is not asserted. Only
   `mismatch field=factors` has its message asserted, on the model of the documented
   `91903 The approval is for another action field=argsHash`.
7. **Repeated proofs in a receipt.** Step 6 asks for "1 to 4 objects of exactly proof and type", a
   known type and a proof of 1 to 1024 bytes. It does not ask for distinct types. So `[otp, otp]`
   (and four `otp` proofs) on a one-factor statement is taken as `Factors disagree` ("in number"),
   not `Invalid factors`. This is inferred from the absence of a distinctness rule; flagging it in
   case the intent differs.
8. **`null` as a `factors` value.** In the statement and in the receipt, `"factors":null` is taken
   as present and not an array, so `Invalid factors`. The contract says "when present" and never
   says that null counts as absent.
9. **Client data, crossOrigin absent.** Every document in the tests carries `"crossOrigin":false`.
   None relies on `crossOrigin` being optional, which the contract implies but never says. As a
   result, a case variant of `crossOrigin` (or `cro\u017fsOrigin`) also case-collides with the
   exact name in the strict reader. Both readings give `clientData`, so the result is the same.
   Isolated cases (`cross_origin`, `-crossOrigin_`, `cro\u017fs_origin`, `top-Origin` without
   `topOrigin`) do not collide in the reader.
10. **Client data, exact names written with escapes.** `"type"` and `"crossOrigin"` are
    taken as the names themselves and accepted. They are judged after unescaping, as the reader
    judges `Duplicate name`, and the decoded name is "that name byte for byte". The contract does
    not show this case explicitly.
11. **Client data, unknown members accepted.** Unrelated names (`typed`, `origins`, `challenge2`,
    `\u212aey`, `other_keys_can_be_added_here`) are taken as ignored. This follows from
    `client-data.d.ts` calling `crossOrigin ` "an unknown member". Never tested: `topOrigin`
    against `crossOrigin` when both fail (their relative order is not given), and a BOM followed by
    a folded name.
12. **Kelvin sign.** None of the five known names (`type`, `challenge`, `origin`, `crossOrigin`,
    `topOrigin`) has a `k`, so no Kelvin-sign refusal case exists. A long s is tested in
    `crossOrigin`, the only name with an `s`. A Kelvin sign appears only in an unrelated name that
    must be accepted (`\u212aey`, which folds to `key`).
13. **"Two statements that differ only in factors".** Inside a passing review this cannot exist:
    the suite is tied to the list both ways. The display test therefore compares a factored
    statement with a plain one, which differ in `factors` and in `suite`. A pair that differs only
    in `factors` parses only under an unknown suite, and the review refuses that as
    `unsupported_suite`.

### Places where the sources seem to disagree

- **`MAX_STATEMENT_BYTES` doc comment** (`statement.d.ts`) says "twelve members ... at most four
  factor types". A statement with factors has thirteen members: the twelve v1 members plus
  `factors`. The bound (4096) is still larger than any statement, so this is wording only.
- **`ErrInvalidCall` pairs.** The Go doc gives `argument, reason`, while the README's error table
  gives `argument` for 91916.
- **`want.Factors` limit wording.** README step 1 and `ExpectedAction.factors` say "known types,
  each once, at most 4", but the `reviewApproval` doc comment (step 1) says only "known types, each
  once" and drops "at most 4".
- **Receipt member order in examples.** The Go doc writes `{"statement":...,"keyId":...,
  "webauthn":...}`, while `receipt.d.ts` writes `{"keyId":...,"statement":...}` with `factors`
  first. The order does not matter for parsing, and `buildReceipt` promises RFC 8785 order, which
  the tests assert (`factors`, `keyId`, `statement`, `webauthn`). This is presentation only.
- **S2-2 is not in the Go spec text provided.** `spec/approvals-doc.go` lists `clientData` among
  the ErrAssertion checks but never describes the folded-name rule. The rule comes only from the
  README and `client-data.d.ts`, which call it "Go's S2-2".
- **Empty list: value versus document.** For a `Statement` value, `factors: []` is allowed and
  means "none" (`statement.d.ts`, README). In a statement document, `"factors":[]` is
  `Invalid factors` (1 to 4 types, Go doc and receipt doc comments). This is consistent, but
  `statementJson` and `parseStatement` treat the empty list differently, and a reader of only one
  source could take it for a contradiction.

### Triage (2026-12-05)

The 51 tests were copied into the repo, and biome formatted them and sorted their imports, with no other edit. All 51 pass as
written. None needed a `blind-fix` or an `it.fails`.

- Inferences 7 and 8 (repeated proofs are `Factors disagree`, `"factors":null` is `Invalid factors` in
  the statement and in the receipt) were sent to the live Go oracle (`tools/fuzz-oracle`), and Go gives
  the same answers.
- Two doc-comment slips are fixed in the source: `MAX_STATEMENT_BYTES` now says "at most thirteen
  members", and `reviewApproval` step 1 now says "at most 4" for `want.Factors`.
- `ErrInvalidCall`'s `reason` pair was already absent before this release and is left as it was.
- The other points are presentation only, or the deliberate split between a `Statement` value and a
  statement document. No change was made for them.

## Decisions of the founder, 2026-12-05

The founder settled the five open items of the approvals/v0.1.0 port, the safest option winning. A
blind test that asserted the earlier design was rewritten to the decided one. These are decision
changes, not blind-test failures: the earlier assertions matched the design they were written from.

- **Only the server puts factor proofs in a receipt.** In `factors.test.ts` › "receipt factors", the
  tests that gave `buildReceipt` proofs ("writes factors first", "writes no factors member for an empty
  or left-out list", "refuses proofs that do not match", "with factors reads back through
  parseReceipt") now assert that `buildReceipt` writes a factor statement's receipt without proofs,
  refuses any `factors` input as `invalid_call` `input.factors`, and that `parseReceipt` refuses the
  receipt with `Factors disagree` until the server's proofs are added. The `parseReceipt` tests, which
  read the full Go wire shape, are unchanged.
- **A required ceremony gate.** In `factors.test.ts`, the expectation that declares `otp`
  (`WITH_OTP`, and the bound one of "factors are compared before the nonce binding") now carries
  `factorsConfirmed: true`, which an app passes only once its server has confirmed the code. Without
  it every such review is `invalid_call` `expect.factorsConfirmed`. No assertion changed.
- **The review compares the challenge first.** In `review.test.ts` › "the order of the checks", "time
  failures come after field mismatches and before the challenge check" became "the challenge is
  compared before field mismatches and time failures", and "expiresAt not after issuedAt is
  malformed, before the challenge is compared" now gives the challenge over the edited bytes (and
  checks that the old challenge is `mismatch` `challenge`). In `factors.test.ts`, "factors are
  compared before the time checks and the challenge" became "the challenge is compared before
  factors, and factors before the time checks". The parse-order tests are unchanged: `parseStatement`
  and `parseReceipt` keep Go's order.
