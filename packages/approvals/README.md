# @g3deon/approvals

What a person approves with a passkey, read and checked in the browser, byte for byte as the server
reads it. This is the TypeScript twin of the `approvals` package of G3deon's Go
[`pkgs`](https://github.com/g3deon/pkgs): the strict JSON reader, the RFC 8785 canonical form
(integers only), the statement a person signs, its challenge, and the checks an approval app makes
before it asks a passkey to sign.

It has no runtime dependencies and signs nothing: the person's passkey signs, in the app's WebAuthn
ceremony. It uses only ES2022 and the standard `TextEncoder`, so it runs in browsers and in Node; it is
tested on Node 24.

## Why the app needs it

The challenge a passkey signs commits to hashes a person cannot read. An issuer that is compromised or
misled can show "update a contact's name" and hand over a challenge over "delete all contacts". The
server cannot tell what the person saw; only the app can. So the app must rebuild the challenge from
the arguments and the evidence it is about to display, with the same reader, the same canonical form and
the same bytes as the server, and refuse the ceremony when they differ. That is what this package is
for, and why it must agree with the Go twin to the byte: a difference in how either reads one document
is a document that is shown one way and signed another.

## Install

```sh
bun add @g3deon/approvals     # or: npm install @g3deon/approvals
```

## Quick start

An approval, from Atta's statement to the receipt sent back (Atta's and the app's halves in one file,
so it runs):

```ts
// examples/review-approval.ts
import {
  argsHash,
  buildReceipt,
  evidenceHash,
  parseReceipt,
  reviewApproval,
  type Statement,
  statementChallenge,
  statementJson,
} from "@g3deon/approvals";

/** Throws the error of a refused result: an example has no better answer to a refusal. */
function must<T>(result: { ok: true; value: T } | { ok: false; error: Error }): T {
  if (!result.ok) throw result.error;
  return result.value;
}

export function main(): string[] {
  const lines: string[] = [];

  // Atta's side: the action, the evidence behind it and the statement that binds them.
  const args = `{"patch":{"name":"Ana"},"contactId":"c_42"}`;
  const evidence = new TextEncoder().encode("the customer's request, as received");
  const issuedAt = 1764699880;
  const statement: Statement = {
    suite: "webauthn-es256",
    deployment: "mejia-prod",
    host: "host_01",
    proposal: "p_123",
    capability: "crm.contacts.update",
    argsHash: must(argsHash(args)),
    evidenceHash: evidenceHash(evidence),
    jobVersion: "7",
    nonce: new Uint8Array(16).fill(7), // 16 to 64 random bytes in practice
    issuedAt,
    expiresAt: issuedAt + 120,
  };
  const sent = {
    statement: must(statementJson(statement)),
    challenge: must(statementChallenge(statement)),
  };

  // The app's side: what it knows about the action, from its own records and never from the request.
  const expect = {
    deployment: "mejia-prod",
    host: "host_01",
    proposal: "p_123",
    capability: "crm.contacts.update",
    jobVersion: "7",
  };

  // Recompute everything from what is about to be shown, trusting nothing it was told.
  const review = must(
    reviewApproval(
      { statement: sent.statement, args, evidence, challenge: sent.challenge },
      {
        now: issuedAt + 10, // in the app: Math.floor(Date.now() / 1000)
        expect,
      },
    ),
  );
  lines.push(`show: ${review.display.args}`);
  lines.push(`seconds left: ${review.secondsLeft}`);

  // Only now is the passkey asked to sign review.challenge (navigator.credentials.get, as
  // publicKey.challenge). The ceremony's answer, with its fields as bytes, becomes the receipt.
  const assertion = {
    authenticatorData: new Uint8Array(37).fill(1),
    clientDataJSON: new TextEncoder().encode("{}"),
    signature: new Uint8Array(70).fill(2),
  };
  const receipt = must(buildReceipt({ statement: review.statement, keyId: "k_p1", assertion }));
  lines.push(`receipt reads back: ${must(parseReceipt(receipt)).keyId}`);

  // A statement over other arguments than the ones shown is refused, not shown.
  const swapped = reviewApproval(
    { statement: sent.statement, args: `{"deleteAll":true}`, evidence, challenge: sent.challenge },
    { now: issuedAt + 10, expect },
  );
  lines.push(swapped.ok ? "swapped: accepted" : `swapped: ${swapped.error.message}`);
  return lines;
}
```

The reader on its own, at `@g3deon/approvals/jcs` (also `jcs` from the package root):

```ts
// examples/strict-reader.ts
import { canonicalize, canonicalizeArgs, parse } from "@g3deon/approvals/jcs";

const LIMIT = 1 << 16; // the caller's own bound on the document, in bytes

function reason(doc: string): string {
  const result = parse(doc, LIMIT);
  return result.ok ? "accepted" : (result.error.reason ?? result.error.message);
}

export function main(): string[] {
  const lines: string[] = [];

  // The canonical form of RFC 8785: members sorted, no whitespace, integers only.
  const canonical = canonicalize(` {"b": 2, "a": {"y": 1, "x": [true, null]}} `, LIMIT);
  lines.push(canonical.ok ? canonical.value : canonical.error.message);

  // What JSON.parse would accept and this reader refuses, each with a fixed reason.
  for (const doc of [
    `{"amount":1,"amount":2}`,
    `{"amount":1,"Amount":2}`,
    `{"amount":1.0}`,
    `{"amount":9007199254740992}`,
    `{"text":"\\ud800"}`,
    `\ufeff{}`,
  ]) {
    lines.push(`${doc.replace("\ufeff", "<BOM>")} -> ${reason(doc)}`);
  }

  // Arguments also refuse null: the executor could not decode them.
  const args = canonicalizeArgs(`{"note":null}`, LIMIT);
  lines.push(args.ok ? args.value : args.error.message);
  return lines;
}
```

## What it covers, and what it leaves out

| In this package | Left to the server (the Go `approvals` package) |
|---|---|
| The strict JSON reader: bytes in, one tree out, every ambiguity refused | Verifying the assertion: the signature, the RP ID hash, the flags |
| The RFC 8785 canonical form, integers only | The trusted keys (the signed manifest) and their administration |
| The statement, its canonical bytes and its challenge | Consumed nonces, signature counters, replay |
| The hashes of arguments and of evidence, with their domain tags | `jcs.Decode`, the executor's typed decoder |
| The review: arguments, evidence, statement, lifetime and challenge, recomputed | Issuing statements and storing them |
| What to display: the canonical documents with invisible characters escaped | |
| The receipt: build (without factor proofs) and parse (with them), with the server's limits | Checking a second-factor proof (Go's `FactorCheck`), and adding the proofs to a receipt |
| The client-data checks of WebAuthn section 7.2 | |

## API

Every operation that can be refused returns a `Result<T>`: `{ ok: true, value }` or
`{ ok: false, error }`, where `error` is an `ApprovalsError`. Nothing in this package throws on
untrusted input.

### Statement and challenge

| | |
|---|---|
| `argsHash(args: JsonDocument): Result<Uint8Array>` | SHA-256(`g3deon.approvals.v1.args\0` ‖ canonical arguments). At most 256 KiB, no null anywhere |
| `evidenceHash(evidence: Uint8Array): Uint8Array` | SHA-256(`g3deon.approvals.v1.evidence\0` ‖ the evidence bytes) |
| `statementJson(s: Statement): Result<string>` | The statement's canonical JSON |
| `statementBytes(s: Statement): Result<Uint8Array>` | Its UTF-8 bytes |
| `statementChallenge(s: Statement): Result<Uint8Array>` | SHA-256(`g3deon.approvals.v1.approval\0` ‖ statement bytes): what the passkey signs |
| `parseStatement(doc: JsonDocument): Result<Statement>` | A statement document read the way the verifier reads one |
| `isValidText(text: string): boolean` | The text rule of every identifier: 1 to 128 bytes of ASCII `0x21` to `0x7E` except `"` and `\` |
| `TAGS`, `LIMITS`, `SUITE_WEBAUTHN_ES256`, `SUITE_WEBAUTHN_ES256_FACTORS`, `FACTOR_OTP`, `STATEMENT_TYPE` | The constants of the protocol |

A `JsonDocument` is a `Uint8Array` or a `string`. A string must be well-formed Unicode: one with an unpaired
surrogate is refused as invalid UTF-8, never encoded as U+FFFD.

```ts
interface Statement {
  readonly suite: string;        // "webauthn-es256", or "webauthn-es256+factors" with factors
  readonly deployment: string;
  readonly host: string;
  readonly proposal: string;
  readonly capability: string;
  readonly argsHash: Uint8Array;     // 32 bytes, never all zero
  readonly evidenceHash: Uint8Array; // 32 bytes, never all zero
  readonly jobVersion: string;
  readonly factors?: readonly string[]; // the second factors it requires: ["otp"], or none
  readonly nonce: Uint8Array;        // 16 to 64 bytes
  readonly issuedAt: number;         // whole Unix seconds, 0 to 2^53-1
  readonly expiresAt: number;        // whole Unix seconds, after issuedAt
}
```

`statementJson` refuses a statement the verifier would refuse, with the Go twin's fault (an issuer bug
is found where it is made): another suite is `unsupported_suite`; any other broken field is
`invalid_call` with the argument named as Go names it (`Statement.Host`), a zero hash among them.

A statement may require second factors (Go's DEVOPS-575): `factors` lists their types, 1 to 4, each
known and in strictly ascending order, and today the only type is `FACTOR_OTP` (`"otp"`), so the one
valid list is `["otp"]`. The suite and the list are tied both ways: `webauthn-es256+factors` exactly
when the list is not empty, `webauthn-es256` when it is left out or empty, so each meaning has one
encoding. Anything else is `invalid_call` `Statement.Factors`. The member is written between
`expiresAt` and `host` (RFC 8785 order) and only when the list is not empty, so a statement without
factors has the very bytes and challenge it had before. `parseStatement` reads `factors` right after
the members (`Invalid factors`), then the text members, then the suite against the list (`Suite and
factors disagree`, for the two known suites), then the rest, as Go's `ParseReceipt` does.

### The review

| | |
|---|---|
| `reviewApproval(request, options): Result<ApprovalReview>` | Every check the app can make before the ceremony, in one pass over one parse |
| `resolveLifetimePolicy(policy?): Result<ResolvedLifetimePolicy>` | The defaults and bounds of the lifetime checks |
| `escapeInvisible(text: string): string` | Escapes every character a person cannot see or a renderer moves (controls, format, blanks, unassigned, right-to-left blocks), and a space it may drop, as JSON escapes |

`reviewApproval` takes what Atta sent (`statement`, `args`, `evidence`, `challenge`) and the device's
clock, and returns the first failure of these checks, in this order:

1. the policy, the clock and the expectation are valid (`invalid_config`, `invalid_call`): the
   expectation names the deployment, host, proposal, capability and job version, the evidence is a
   `Uint8Array` (`want.Evidence`: an action with no evidence passes empty bytes), its nonce, issue time
   and expiry are all set or all unset, its factors are known types, each once, at most 4
   (`want.Factors`), and the ceremony gate holds: `factorsConfirmed` is exactly `true` when factors are
   declared, and left out or `false` when none are (`expect.factorsConfirmed`);
2. the arguments are acceptable (`invalid_args`);
3. the statement parses (`malformed`);
4. its suite is `webauthn-es256` or `webauthn-es256+factors` (`unsupported_suite`);
5. the challenge recomputed from the statement equals the one received (`mismatch`, `field=challenge`);
6. it matches, field by field: deployment, host, proposal, capability, job version (against
   `options.expect`), arguments hash and evidence hash (against the arguments and the evidence about to
   be displayed), factors (against `options.expect.factors`), then nonce, issue time and expiry (when
   the binding is set) (`mismatch`, pair `field`);
7. the time: expiry after issue time (else `malformed`), issue time no later than the clock plus the
   skew (`not_yet_valid`), the clock before the expiry (`expired`), a lifetime within the maximum
   (`ttl_too_long`).

The challenge is compared first, right after the suite (decided by the founder on 2026-12-05), in the
spirit of Go 564, where `Verify` checks the signature before it reveals anything about a guessed
action. The review has no signature to check (the passkey signs after it), and the challenge is what
binds Atta's request to the statement, so a request without the right challenge learns nothing about
the fields, the binding or the times. The challenge is recomputed without the lifetime rule, as Go's
`Statement.challenge` is, so a statement whose expiry is not after its issue time reaches step 7. The
other steps keep the Go verifier's order, and this is only the app's review order: `parseStatement`
and `parseReceipt` read in exactly Go's order.

`options.expect` is required: it is what the app itself knows about the action (the deployment, host,
proposal, capability and job version of the one the person opened), never taken from the request, and a
review without it would accept a statement for any other action. As in Go's `Verify`, a missing or empty
member is `invalid_call` (`want.Host`, ...), and so is a member the package does not know (a misspelt
`capabilty`, which would leave the real one unset). Atta's binding, the `nonce`, `issuedAt` and
`expiresAt` of the statement it issued, is all three or none: a nonce bound without the times accepts a
statement whose lifetime was moved, so a partial binding is `invalid_call` naming the first unset one
(`want.Nonce`, `want.IssuedAt`, `want.ExpiresAt`). The lifetime policy has the Go verifier's bounds: a maximum
lifetime of 5 minutes by default (10 seconds to 15 minutes), a clock skew of 30 seconds by default (0 to
2 minutes); 0 or left out takes the default, as in Go.

`options.expect.factors` is the second factors the app's own policy requires for the action, never
read from the request. Left out or empty means none. The statement must require exactly these
(`mismatch`, `field=factors`): an app that declares none refuses a statement that requires one, and an
app that declares one refuses a statement that requires none. The factors are part of the displayed
statement.

`options.expect.factors` is the factor types alone, fail-closed, and never a check (decided by the
founder on 2026-12-05). Go's `Expected.Factors` pairs each type with a `Check`, which needs the code's
secret (an OTP secret, say), and that secret must never be in the browser. So the package has no
`check` function and checks no proof: the calling system's server sends the code, checks it and makes
the proof that goes into the receipt (see "Receipt and client data").

`options.expect.factorsConfirmed` is the ceremony gate (decided by the founder on 2026-12-05). A
factor statement must not reach a passkey before its code was checked, and the package cannot see
that happen, so the app says so explicitly: it sets `factorsConfirmed: true` only after its own server
has confirmed the person's code for this approval. When `factors` declares a factor, anything but
`true` (left out, `false`, `"true"`, `1`, any other value) is `invalid_call`
`argument=expect.factorsConfirmed`. When `factors` declares none, `factorsConfirmed` must be left out or
`false`, and `true` is the same refusal, so an app confused about which flow it is in is caught. It is
`invalid_call`, as a missing or wrong expectation member is, and it is judged in step 1, before the
arguments and the statement are read. Since the statement must require exactly the declared factors,
a factor statement never passes the review without `factorsConfirmed: true`. The flow for a factor
statement is therefore: the person enters the code, the app's server confirms it, the app calls
`reviewApproval` with `factorsConfirmed: true`, shows the display, and only then starts the ceremony.

On success the review gives the parsed `statement`, the recomputed `challenge` (the bytes for
`publicKey.challenge`), the exact `canonical` texts of the statement and the arguments, the same two
texts as `display` with invisible and reordering characters escaped (and to be drawn with a pinned direction, see "What is displayed"), and `lifetimeSeconds` and `secondsLeft`.

### Receipt and client data

| | |
|---|---|
| `buildReceipt({ statement, keyId, assertion }: ReceiptInput): Result<string>` | The receipt document, members in RFC 8785 order, read back before it is returned; never a factor proof |
| `parseReceipt(doc: JsonDocument): Result<Receipt>` | A receipt read as Go's `ParseReceipt` reads it |
| `checkClientData(clientDataJSON, { challenge, origins }): Result<ClientData>` | The client-data steps of WebAuthn section 7.2 |
| `RECEIPT_LIMITS`, `MAX_CLIENT_DATA_BYTES` | 16 KiB receipt; authenticator data 37 to 1024 bytes, client data 1 to 4096, signature 8 to 72; 1 to 4 factor proofs of 1 to 1024 bytes |

`parseReceipt` requires every member but `factors` and refuses any other, holds every byte field to its
one canonical base64url spelling and its length, and refuses a zero hash. Its steps, each with its own
`part`: the JSON, the receipt's members, the key ID, the statement (above), the WebAuthn assertion,
the receipt's `factors` (1 to 4 objects of exactly `proof` and `type`, a known type and a proof of 1 to
1024 bytes, else `Invalid factors`), and last the proofs against the statement: one per factor, in the
statement's order, present exactly when the statement has factors (`Factors disagree`). A receipt's
`factors` are `FactorProof`s, `{ type, proof }`, the opaque proofs the calling system made after
checking the code. `parseReceipt` reads this full Go wire shape, proofs included, exactly as Go does.

Only the server puts factor proofs in a receipt (decided by the founder on 2026-12-05). A proof is a
credential for the approval's lifetime and the code's secret never reaches the browser, so neither
passes through the app. `buildReceipt` refuses a `factors` input, whatever its value (`invalid_call`,
`argument=input.factors`, before anything else, also from plain JavaScript and through the prototype).
For a statement that requires factors it writes the receipt without proofs, and the calling system's
server (Atta's) adds them before Go's `Verify`: it writes the `factors` member first, since `factors`
sorts before `keyId` (`{"factors":[{"proof":"<b64url>","type":"otp"}],"keyId":...`), one proof per
factor in the statement's order. Until it does, Go's `ParseReceipt` refuses the receipt, and so does
`parseReceipt` (`part=receipt reason=Factors disagree`). `buildReceipt` reads its document back by
`parseReceipt`'s rules with only that last step left to the server, so nothing else Go would refuse
leaves the app.

`checkClientData` names the first failing check as `assertion` with the pair `check`: `clientData`,
`type`, `challenge`, `origin`, `topOrigin` or `crossOrigin`. A member whose name, with `_` and `-`
dropped, folds (Unicode simple case folding) to one of the names it reads (`type`, `challenge`,
`origin`, `crossOrigin`, `topOrigin`) without being that name byte for byte is refused as `clientData`
(Go's S2-2): a reader that folds names, or drops those characters, would take it for the real one.

### Encodings

`encodeBase64Url(bytes)` and `decodeBase64Url(text)`: base64url without padding. The decoder returns
`undefined` for anything that is not the one canonical text of some bytes: padding, the standard
alphabet, a line break, a length no byte count produces, stray non-zero trailing bits.

## The strict reader and the integer policy

`jcs.parse(doc, maxBytes)` reads the grammar of RFC 8259 and the I-JSON subset of RFC 7493, and refuses
what `JSON.parse` quietly reads one way. The size limit is the caller's own and is checked first, in
UTF-8 bytes, so no work is done on a document over it. A limit that is not a non-negative integer is an
`invalid_call`, never "no limit". Every refusal is `malformed` with part `json` and one reason of a
closed list, which never quotes the document:

| Reason | What it refuses |
|---|---|
| `Too long` | more bytes than the limit |
| `Byte order mark` | a leading U+FEFF (a parser may ignore one: two readings) |
| `Syntax` | broken grammar, an unknown or short escape, an empty document |
| `Trailing text` | anything but whitespace after the value |
| `Invalid UTF-8` | an overlong form, an encoded surrogate, a value above U+10FFFF, a stray continuation byte, a truncated sequence (for a string: an unpaired surrogate) |
| `Lone surrogate` | a `\u` escape of a surrogate that is not half of a valid pair |
| `Control character` | U+0000 to U+001F unescaped in a string |
| `Noncharacter` | U+FDD0 to U+FDEF and U+FFFE, U+FFFF of every plane, raw or escaped, in a value or a name |
| `Duplicate name` | two members of one object with the same name, after unescaping |
| `Case-colliding name` | two names that differ only under Unicode simple case folding (`amount`, `Amount`; `k` and the Kelvin sign) |
| `Not an integer` | a fraction, an exponent, `-0`, a leading zero |
| `Number out of range` | an integer beyond plus or minus (2^53-1) |
| `Too deep` | more than 32 containers nested |

Numbers are integers within plus or minus (2^53-1): every one is exact in a JavaScript `number`, and
there is no float to serialize, so no implementation can disagree about one. Names are looked up exactly
(`jcs.lookup`), never folded.

`jcs.canonicalize(doc, maxBytes)` gives the RFC 8785 text, `jcs.canonicalizeBytes` its UTF-8 bytes,
`jcs.canonicalizeArgs` the same for a caller's own arguments (refusals are `invalid_args`, and null
anywhere is refused with the reason `Null`), `jcs.canonical(value)` the form of a tree already read, and
`jcs.hasNull(value)` and `jcs.lookup(value, name)` work on a tree. A tree is `{ kind: "object", members }`
with the members in document order as a list: a name such as `__proto__` is a name like any other, and
nothing it holds can reach a prototype.

Why the canonical text sorts with a plain comparison: JavaScript strings are UTF-16, so `<` on two
names is already the order of their UTF-16 code units that RFC 8785 section 3.2.3 asks for (Go has to
compare runes by their UTF-16 units on purpose).

## What is displayed

RFC 8785 keeps strings "as is", so a canonical document may hold characters that are valid, hashed
exactly as they are, and drawn as something else: a right-to-left override (U+202E) that reverses what
follows it, a zero-width character, a no-break space that pads a value so the real text hides off
screen. `review.display` is the canonical text with these characters replaced by the JSON escape of
their UTF-16 units, in values and in names:

- every control, format (which includes every bidirectional control), line or paragraph separator, space
  other than U+0020, private-use, default-ignorable, blank Braille character and U+FFFC (which draws as a
  blank);
- every unassigned code point;
- every character of a right-to-left block of Unicode (Hebrew, Arabic, Syriac, Thaana and the others,
  from a table generated from the Unicode 17 character database, `tools/bidi-table`), because the
  bidirectional algorithm moves the digits and the punctuation of a JSON document around a strong
  right-to-left letter: `{"a":"1<alef>","<alef>":2}` and `{"a":"<alef>","<alef>":12}` are drawn alike and
  hash differently. Text in those scripts is shown as its escapes (`\u05d0`), which costs legibility and
  nothing else: show the `canonical` text where a person has to read it;
- a space that is first or last in a string, or next to another space or a quote, which a renderer may
  collapse or trim; a single space between two characters stays a space.

The result is still a JSON document and the strict reader reads it as the very same value; an escape in
it is never ambiguous with a backslash in the text, which the canonical form writes as two.

**Draw it in a pinned context.** Escaping what the algorithm moves is not enough in a right-to-left page,
which reorders the numbers and the punctuation of plain ASCII (`["42","10"]` drawn as `["10","42"]`).
The element that shows `display` must set the direction, the bidi override and the white space:

```html
<pre dir="ltr" style="unicode-bidi: bidi-override; white-space: pre-wrap">...</pre>
```

It cannot tell apart characters that look alike (a Cyrillic "a" and a Latin one) and cannot stop a run
of combining marks from drawing over its neighbours. Show `canonical` bytes as hex where that matters.

## Errors

`ApprovalsError` has `code`, `kind` and the pairs `part`, `reason`, `field`, `check`, `argument` and
`setting` that apply. Its `message` is exactly what the Go fault's `Error()` prints, for example
`91903 The approval is for another action field=argsHash`. No error carries a piece of the input.

| Code | Kind | Pairs |
|---|---|---|
| 91901 | `malformed` | `part` (`json`, `receipt`, `statement`, `webauthn`), `reason` |
| 91902 | `unsupported_suite` | |
| 91903 | `mismatch` | `field` (`deployment`, `host`, `proposal`, `capability`, `jobVersion`, `argsHash`, `evidenceHash`, `factors`, `nonce`, `issuedAt`, `expiresAt`, and `challenge` in the review) |
| 91904 | `expired` | |
| 91905 | `not_yet_valid` | |
| 91906 | `ttl_too_long` | |
| 91910 | `assertion` | `check` |
| 91915 | `invalid_config` | `setting` (`MaxTTL`, `ClockSkew`), `reason` |
| 91916 | `invalid_call` | `argument` |
| 91917 | `invalid_args` | `reason` |

The Go fault codes for what only the server can raise (an untrusted key, a replay, a bad counter, a
failed factor check (91919), a manifest) are not defined here.

## Security considerations

- **Where this code comes from decides whether it defends anything.** The check runs in the approval
  app. If the issuer, or anything deployed with it, serves the page that runs it, the issuer serves the
  check too. Build and serve the approval ceremony from an origin the issuer does not serve, with no
  third-party script and a strict Content Security Policy, or ship it in a native app with its own
  release path (the Go design's residual risk 2 and its boundary).
- **Never read an approval with `JSON.parse`.** It accepts duplicate names (the last wins), floats,
  names that collide under case, a byte order mark and lone surrogates (as U+FFFD); the `refused` vectors
  of the Go twin fail a reader built on it. Display and hash from the one tree this reader returns.
- **Show the canonical document**, escaped with `escapeInvisible`, never a summary the app built from
  field names: the summary is the thing a misled issuer controls.
- **Names are read exactly.** The reader refuses two names that fold together, so a program that looks
  names up exactly and one that folds read the same member.
- **The clock is the device's.** An authenticator has no clock, so nothing ties `issuedAt` to when the
  person signed; the review refuses a statement issued ahead of the device's clock, expired, or with a
  lifetime beyond the maximum. Pass the device's own `now`, never a value from the request.
- **SHA-256 is written out here** (`src/sha256.ts`) so the challenge is a synchronous pure function and
  works where Web Crypto does not. Everything it hashes is public. It is tested against the FIPS 180-4
  examples and against `node:crypto` at every length around the block boundaries. For evidence of many
  megabytes, hash with Web Crypto instead: `SHA-256(tag ‖ evidence)` with `TAGS.evidence` gives the same
  bytes (a test shows it).
- **An error never carries your data**, so it is safe to log.
- **What the package returns prints redacted; the wire is untouched** (decided by the founder on
  2026-12-05, the counterpart of Go's `print.go`). A statement, a receipt, its assertion, a factor
  proof, a review (and its `canonical` and `display` objects) and checked client data print their type,
  the names of the action, the factor types and the times, and the length of every byte field or
  private text, never its bytes:
  `approvals.Statement{suite: "webauthn-es256", deployment: "mejia-prod", ..., nonce: 16 bytes,
  issuedAt: 2025-12-02T18:24:40Z, expiresAt: 2025-12-02T18:26:40Z}`. This covers `util.inspect` and
  `console.log` in Node and Bun (and `Bun.inspect`), through `Symbol.for("nodejs.util.inspect.custom")`,
  and `String(x)` and template literals, through `toString`. Both are own, non-enumerable and
  unchangeable members; nothing enumerable changes and there is no `toJSON`, so `JSON.stringify`,
  `structuredClone`, `statementJson`, `statementBytes`, the challenge and every vector are byte for byte
  what they were (tests and a fast-check property hold it). `JSON.stringify` of a value still writes its
  bytes: that is the wire, not a log line. A copy (`{ ...statement }`) is a plain object again, an object
  you build yourself was never marked, and a browser's developer tools show an object's members
  whatever it defines, so do not log these values in the browser. Other printers also show the bytes,
  because they read an object's members and not its printing form: `console.dir`, Node's report of an
  uncaught error or rejection that carries the value (directly, as a property or as `cause`),
  `util.inspect(x, { customInspect: false })`, the messages of `node:assert`, Bun's `console.table`
  and `Bun.inspect.table`, and a test runner's diff of a failed equality. Keep these values out of
  all of them.

## Compatibility with the Go twin

The Go `approvals` package is the source of truth; this one is tested against it and a vector that fails
here is a bug in one of the two.

- `fixtures/approvals/vectors.json` is the Go package's own committed vector file, copied byte for byte
  (`fixtures/sources.json` records its commit and sha256, and a test checks it). Every line is
  reproduced: arguments to canonical form to hash, evidence hashes, statement bytes and challenges, and
  every document under `refused`, each refused with the reason the Go reader gives.
- `fixtures/approvals/differential.json` is Go's answer to a large deterministic corpus, generated by
  `tools/approvals-fixtures` running the real package (`scripts/gen-fixtures.sh`): documents (random,
  mutated and hand-picked) through `Parse`, `Canonicalize` and `ArgsHash`; broken statements with the
  fault text, with and without factors; receipts, factor proofs and every kind of damage to one through
  `ParseReceipt`; client data (folded member names among it) through the
  client-data stage of `VerifyAssertion`; and a digest of the case-folding key of every code point from
  U+0000 to U+10FFFF. The TypeScript answers must be the same.
- The case-folding table (`src/jcs/fold-table.ts`) is generated from Go's `unicode.SimpleFold` by
  `tools/foldtable`: JavaScript has no simple-folding function and its Unicode version moves with the
  engine, so the reference's own table is committed.

The fixtures come from the Go package's release `approvals/v0.1.0` of `g3deon/pkgs` (on `main`);
`fixtures/sources.json` records the commit.

Differences, all of idiom: operations return `Result` instead of `(value, error)`; times are whole Unix
seconds as `number` instead of `time.Time`; hashes and nonces are `Uint8Array`; the text of a document
may be given as a `string`. The TypeScript side has no `Decode` (it is the executor's typed decoder) and
has the review, the display and the receipt builder, which the Go package leaves to the app.

## Performance

Measured by `scripts/bench-save.sh` (`bench/run.ts`, mitata, on the built package, in plain Node and in
Bun, five interleaved runs each) on an Apple M5, macOS, Node v24.19.0 and Bun 1.4.4, at rest and
plugged in, on 2026-12-05. Every benchmark kept in the repository comes from this one machine. Each cell
is the median over the runs of mitata's median sample. The runs of one line differ from each other by a
median of 11 percent under Node and 12 under Bun (the spread of each line is in
[`docs/bench/results.md`](../../docs/bench/results.md), with the raw output); compare lines of one
table, never one session with another. Bundle size, minified and gzipped, is about 9.9 KB for `@g3deon/approvals` and 4.9 KB for its
`jcs` entry point, with no dependency and no `node:` import ([`docs/bench/size.md`](../../docs/bench/size.md)).

| Operation | Node | Bun |
|---|---:|---:|
| `jcs.parse`, 100 B of arguments | 705.9 ns | 735.9 ns |
| `JSON.parse`, the same (reads less: see below) | 246.3 ns | 83.0 ns |
| `jcs.parse`, 1.5 KB of members | 15.1 µs | 12.8 µs |
| `JSON.parse`, the same | 2.10 µs | 1.22 µs |
| `jcs.parse`, 256 KiB array of objects | 1.63 ms | 1.84 ms |
| `JSON.parse`, the same | 515.4 µs | 264.4 µs |
| `jcs.parse`, an object of 120 ASCII names | 14.5 µs | 13.4 µs |
| `jcs.parse`, an object of 120 non-ASCII names | 38.3 µs | 34.8 µs |
| `jcs.parse`, an object of 2,000 ASCII names | 253.2 µs | 202.5 µs |
| `jcs.parse`, an object of 2,000 non-ASCII names | 710.9 µs | 579.2 µs |
| `jcs.canonicalize`, 100 B of arguments | 1.15 µs | 947.8 ns |
| `jcs.canonical` of a parsed tree, 120 members in order (a plain writer: see below) | 3.93 µs | 2.23 µs |
| `argsHash`, 100 B of arguments | 2.24 µs | 2.18 µs |
| `argsHash`, 256 KiB array of objects | 3.24 ms | 3.56 ms |
| `statementChallenge` | 2.33 µs | 2.78 µs |
| `reviewApproval`, typical (339 B of arguments, 64 B of evidence) | 10.0 µs | 10.8 µs |
| `reviewApproval`, 4 KiB of arguments, 1 KiB of evidence | 75.6 µs | 80.4 µs |
| `reviewApproval`, 256 KiB of arguments (the cap) | 4.36 ms | 4.32 ms |
| `parseReceipt` | 5.59 µs | 4.81 µs |
| SHA-256 of 64 B: this | 606.3 ns | 597.1 ns |
| SHA-256 of 64 B: `node:crypto` | 291.0 ns | 125.4 ns |
| SHA-256 of 64 B: Web Crypto | 7.42 µs | 6.29 µs |
| SHA-256 of 1 MiB: this | 2.93 ms | 3.76 ms |
| SHA-256 of 1 MiB: `node:crypto` | 301.5 µs | 319.1 µs |
| SHA-256 of 1 MiB: Web Crypto | 327.4 µs | 343.5 µs |
| `escapeInvisible`, 64 KiB of ASCII | 67.4 µs | 19.0 µs |
| `escapeInvisible`, 64 KiB of visible non-ASCII | 1.01 ms | 269.5 µs |
| `escapeInvisible`, 64 KiB of invisible characters | 1.42 ms | 1.32 ms |

The strict reader is three to seven times slower than the native `JSON.parse` in Node, and seven to eleven in Bun, which is the price of one reading with a closed list of refusals
and no ambiguity; an approval parses a document once, so it costs microseconds. `JSON.parse` is not an
alternative: it accepts what this refuses. For small inputs the synchronous SHA-256 is faster than Web
Crypto, whose asynchronous call costs more than the hash; for a megabyte it loses to it, and to `node:crypto`,
by about nine to eleven times, and that is when to hash with Web Crypto. The reader's duplicate-name check
is the one that makes the reading unambiguous, so it stays whatever it costs. A name with a non-ASCII character costs about two to three
times an ASCII one, because its folding key goes through the table.

The canonical writer is benchmarked against a plain one (an array of parts, a sort of every object, the
engine's serializer for strings) on the same tree: it is faster on members and on a large array (the group
`the canonical writer against a plain one`). The same benchmark found that its own loop for strings lost to
`JSON.stringify` from about 25 characters, so `jcs.quote` uses the engine's serializer above 24
characters, where it writes the same bytes for every string the reader returns, and keeps its loop for the
short names that are most of a document. The tests check the two paths against each other on every code
point, and that the work grows linearly with the document (they fail on a quadratic name check).

**What the display's escapes cost.** Escaping the right-to-left blocks, the unassigned code points and
the spaces that a renderer may drop made `escapeInvisible` slower than it was (group `display: this
escapeInvisible against the one before the bidi and space escapes`, Node): about the same on ASCII, 1.7
times on visible non-ASCII text and 1.8 times on text with Hebrew letters. It runs once per approval, on
a document of kilobytes, so that is microseconds; it was not optimized, because nothing shows that it
matters.

## Development

```sh
bun install
bun run lint && bun run typecheck && bun run test && bun run build
bun run bench
```

`tests/` holds the vectors, the differential tests, unit tests and the security cases (prototype
pollution, every kind of invalid UTF-8, lone surrogates, limits at their edges, forged values, the
display of invisible characters); `examples/` holds the examples above, which are compiled and run by
the tests, and the README's code is checked against them.
