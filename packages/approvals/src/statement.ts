import { decodeBase64Url, encodeBase64Url, isZero, utf8 } from "./bytes.js";
import { fail, ok, type Result } from "./errors.js";
import type { Value } from "./jcs/index.js";
import { canonicalizeArgs, type JsonDocument, parse } from "./jcs/index.js";
import { redactStatement } from "./print.js";
import { sha256 } from "./sha256.js";

/**
 * The suite of a statement that requires no second factor: a WebAuthn assertion, ES256 on P-256,
 * whose challenge is {@link statementChallenge}. Any suite other than this and
 * {@link SUITE_WEBAUTHN_ES256_FACTORS} is refused.
 */
export const SUITE_WEBAUTHN_ES256 = "webauthn-es256";

/**
 * A WebAuthn assertion, ES256 on P-256, over {@link statementChallenge}, plus a proof for each second
 * factor {@link Statement.factors} requires, which the server checks. The suite and the member are
 * tied both ways: this suite exactly when the statement has factors.
 */
export const SUITE_WEBAUTHN_ES256_FACTORS = "webauthn-es256+factors";

/**
 * A one-time code sent to the person by the calling system (by email, WhatsApp or any other channel)
 * and checked by it. This package never sends, sees or stores the code. It is the only factor type
 * of the Go twin's closed list.
 */
export const FACTOR_OTP = "otp";

const MAX_FACTORS = 4;

/** The statement's "type" member. */
export const STATEMENT_TYPE = "g3deon.approvals.approval";

/**
 * The domain tags of the digests this package computes, each ending in a NUL, so a digest made for
 * one purpose is never valid for another: an approval challenge is never an arguments hash or an
 * evidence hash. The manifest tags of the Go package belong to the administrators' tool and are not
 * used here.
 */
export const TAGS = {
  args: "g3deon.approvals.v1.args\x00",
  evidence: "g3deon.approvals.v1.evidence\x00",
  approval: "g3deon.approvals.v1.approval\x00",
} as const;

const TAG_ARGS = utf8(TAGS.args);
const TAG_EVIDENCE = utf8(TAGS.evidence);
const TAG_APPROVAL = utf8(TAGS.approval);

/** The limits the Go twin enforces, so a statement either side makes is one the other accepts. */
export const LIMITS = {
  /** Arguments given to {@link argsHash}: 256 KiB of strict JSON. */
  maxArgsBytes: 256 << 10,
  /** The longest identifier (deployment, host, proposal, capability, job version, key ID). */
  maxTextBytes: 128,
  minNonceBytes: 16,
  maxNonceBytes: 64,
  hashBytes: 32,
  /** Unix seconds are whole numbers from 0 to 2^53-1, the reader's own integer ceiling. */
  maxUnix: Number.MAX_SAFE_INTEGER,
} as const;

/**
 * Larger than any statement can be (at most thirteen members, five identifiers of at most 128 bytes,
 * two hashes, a nonce, at most four factor types), and what {@link parseStatement} lets the reader
 * take: the Go twin reads a statement only inside a receipt of at most 16 KiB, so the bound here is
 * this package's own.
 */
export const MAX_STATEMENT_BYTES = 4096;

/**
 * What a person approves: this deployment, this Host, this proposal, this capability, these exact
 * arguments, this evidence and this job version, within a lifetime. Atta builds it, Host rebuilds
 * it, and the app rebuilds it a third time from what it displays; all three get the same bytes.
 */
export interface Statement {
  /**
   * {@link SUITE_WEBAUTHN_ES256}, or {@link SUITE_WEBAUTHN_ES256_FACTORS} for a statement with
   * factors; any other is refused.
   */
  readonly suite: string;
  readonly deployment: string;
  /** The ID of the Host that will execute. */
  readonly host: string;
  readonly proposal: string;
  /** For example "crm.contacts.update". */
  readonly capability: string;
  /** {@link argsHash} of the arguments: 32 bytes, never all zero. */
  readonly argsHash: Uint8Array;
  /** {@link evidenceHash} of the evidence: 32 bytes, never all zero. */
  readonly evidenceHash: Uint8Array;
  readonly jobVersion: string;
  /**
   * The second factors this approval requires besides the passkey: 1 to 4 of the known types
   * ({@link FACTOR_OTP}), sorted, each once. Left out (or empty) for none, which is what every v1
   * statement has. Non-empty only with the suite {@link SUITE_WEBAUTHN_ES256_FACTORS}, and empty only
   * with {@link SUITE_WEBAUTHN_ES256}. They are inside the challenge, so the person's passkey signs
   * that the approval needs them. {@link parseStatement} sets it only when the document has it.
   */
  readonly factors?: readonly string[] | undefined;
  /** 16 to 64 random bytes, from Atta. */
  readonly nonce: Uint8Array;
  /** Whole Unix seconds. */
  readonly issuedAt: number;
  /** Whole Unix seconds, after `issuedAt`. */
  readonly expiresAt: number;
}

/**
 * SHA-256("g3deon.approvals.v1.args\0" || canonical arguments): the arguments in canonical form, so a
 * reordered member hashes the same and a changed value does not. The arguments are at most 256 KiB of
 * strict JSON (integers only, no repeated or case-colliding names, and no null anywhere: an action
 * approved with a null in its arguments could never be executed, and Atta learns it here, before the
 * person signs). Anything else is `invalid_args`.
 */
export function argsHash(args: JsonDocument): Result<Uint8Array> {
  const canonical = canonicalizeArgs(args, LIMITS.maxArgsBytes);
  if (!canonical.ok) return canonical;
  return ok(argsDigest(canonical.value));
}

/** The hash of arguments already in canonical form, for a caller that has the canonical text in hand. */
export function argsDigest(canonicalArgs: string): Uint8Array {
  return sha256(TAG_ARGS, utf8(canonicalArgs));
}

/**
 * SHA-256("g3deon.approvals.v1.evidence\0" || evidence): the raw bytes, whatever they are (a file, a
 * JSON document), so issuer and verifier hash the same bytes.
 */
export function evidenceHash(evidence: Uint8Array): Uint8Array {
  return sha256(TAG_EVIDENCE, evidence);
}

/**
 * Whether the text follows the text rule: 1 to 128 bytes of ASCII 0x21 to 0x7E except quote and
 * backslash. It holds for every identifier of a statement, a receipt and a manifest, so none needs
 * escaping and none can hide a control or a space. A UTF-16 unit above 0x7E fails it, so the unit
 * count is the byte count.
 */
export function isValidText(text: string): boolean {
  // The types promise a string; a caller without them may pass anything, and `.length` of a number
  // is undefined, which every comparison below reads as "fine".
  if (typeof text !== "string") return false;
  if (text.length < 1 || text.length > LIMITS.maxTextBytes) return false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x21 || c > 0x7e || c === 0x22 || c === 0x5c) return false;
  }
  return true;
}

function invalid(argument: string): Result<never> {
  return fail("invalid_call", { argument });
}

function validTime(seconds: number): boolean {
  return (
    typeof seconds === "number" &&
    Number.isSafeInteger(seconds) &&
    seconds >= 0 &&
    seconds <= LIMITS.maxUnix
  );
}

/**
 * Whether a list is one a statement may carry: 1 to 4 known types, sorted, each once (Go's
 * `validFactors`). With one known type, that is exactly `["otp"]`; the rule is written in full so a
 * second type changes one constant.
 */
export function isValidFactorList(factors: readonly unknown[]): boolean {
  if (factors.length < 1 || factors.length > MAX_FACTORS) return false;
  for (let i = 0; i < factors.length; i++) {
    const t = factors[i];
    if (t !== FACTOR_OTP) return false;
    // Strings compare by UTF-16 units here and by bytes in Go: the same order for ASCII types.
    if (i > 0 && (factors[i - 1] as string) >= t) return false;
  }
  return true;
}

/**
 * A list given by a caller, read once into a copy of its own (so what is judged is what is written,
 * whatever a getter or a Proxy does on a second read), or undefined when it is not an array.
 */
export function copyList(list: unknown): unknown[] | undefined {
  if (!Array.isArray(list)) return undefined;
  const length = list.length;
  const out: unknown[] = [];
  for (let i = 0; i < length; i++) out.push(list[i]);
  return out;
}

/**
 * The statement's factors as validate judged them: none (an empty list), or the copy of a valid list.
 * Undefined when the factors break the rule or do not agree with the suite.
 */
function factorsOf(s: Statement): readonly string[] | undefined {
  const list = s.factors === undefined ? [] : copyList(s.factors);
  if (list === undefined) return undefined;
  // The suite and the member are tied both ways, so each meaning has one encoding.
  if ((s.suite === SUITE_WEBAUTHN_ES256_FACTORS) !== list.length > 0) return undefined;
  if (list.length > 0 && !isValidFactorList(list)) return undefined;
  return list as string[];
}

/**
 * The statement's rules, the ones the verifier applies, so Atta (and the app) cannot make a statement
 * Host would refuse: an unsupported suite is `unsupported_suite`; factors that break their rule or
 * disagree with the suite are `invalid_call` "Statement.Factors"; any other broken field is
 * `invalid_call` naming it as Go does ("Statement.Host"), a zero hash (a field never filled) among
 * them. On success it gives the factors it judged, the ones to write.
 */
function validate(s: Statement, lifetime = true): Result<readonly string[]> {
  if (typeof s !== "object" || s === null) return invalid("Statement");
  if (s.suite !== SUITE_WEBAUTHN_ES256 && s.suite !== SUITE_WEBAUTHN_ES256_FACTORS) {
    return fail("unsupported_suite");
  }
  const factors = factorsOf(s);
  if (factors === undefined) return invalid("Statement.Factors");
  if (!isValidText(s.deployment)) return invalid("Statement.Deployment");
  if (!isValidText(s.host)) return invalid("Statement.Host");
  if (!isValidText(s.proposal)) return invalid("Statement.Proposal");
  if (!isValidText(s.capability)) return invalid("Statement.Capability");
  if (!isValidText(s.jobVersion)) return invalid("Statement.JobVersion");
  // `instanceof Uint8Array` and not `.length`: an ArrayBuffer, a plain array or a string has a size
  // too, and encodeBase64Url would write something else than the bytes the caller meant.
  if (
    !(s.argsHash instanceof Uint8Array) ||
    s.argsHash.length !== LIMITS.hashBytes ||
    isZero(s.argsHash)
  ) {
    return invalid("Statement.ArgsHash");
  }
  if (
    !(s.evidenceHash instanceof Uint8Array) ||
    s.evidenceHash.length !== LIMITS.hashBytes ||
    isZero(s.evidenceHash)
  ) {
    return invalid("Statement.EvidenceHash");
  }
  if (
    !(s.nonce instanceof Uint8Array) ||
    s.nonce.length < LIMITS.minNonceBytes ||
    s.nonce.length > LIMITS.maxNonceBytes
  ) {
    return invalid("Statement.Nonce");
  }
  if (!validTime(s.issuedAt)) return invalid("Statement.IssuedAt");
  if (!validTime(s.expiresAt)) return invalid("Statement.ExpiresAt");
  if (lifetime && s.expiresAt <= s.issuedAt) return invalid("Statement.ExpiresAt");
  return ok(factors);
}

/** {@link statementJson}'s text for the statement validate judged, and the factors it judged. */
function writeStatement(s: Statement, factorList: readonly string[]): string {
  const factors =
    factorList.length === 0 ? "" : `"factors":[${factorList.map((f) => `"${f}"`).join(",")}],`;
  return (
    `{"argsHash":"${encodeBase64Url(s.argsHash)}","capability":"${s.capability}",` +
    `"deployment":"${s.deployment}","evidenceHash":"${encodeBase64Url(s.evidenceHash)}",` +
    `"expiresAt":${s.expiresAt},${factors}"host":"${s.host}","issuedAt":${s.issuedAt},` +
    `"jobVersion":"${s.jobVersion}","nonce":"${encodeBase64Url(s.nonce)}",` +
    `"proposal":"${s.proposal}","suite":"${s.suite}","type":"${STATEMENT_TYPE}"}`
  );
}

/**
 * The canonical text and the challenge of a statement under every rule of {@link statementJson} but
 * the lifetime's (`expiresAt` after `issuedAt`), as Go's `Statement.challenge` skips it: the review
 * compares the challenge before the time checks, which judge the lifetime themselves. Internal.
 */
export function reviewedStatement(
  s: Statement,
): Result<{ readonly json: string; readonly challenge: Uint8Array }> {
  const valid = validate(s, false);
  if (!valid.ok) return valid;
  const json = writeStatement(s, valid.value);
  return ok({ json, challenge: sha256(TAG_APPROVAL, utf8(json)) });
}

/**
 * The statement's canonical JSON, what the challenge commits to, with its members in RFC 8785 order:
 *
 *     {"argsHash":"<b64url>","capability":"...","deployment":"...","evidenceHash":"<b64url>",
 *      "expiresAt":<unix seconds>,"host":"...","issuedAt":<unix seconds>,"jobVersion":"...",
 *      "nonce":"<b64url>","proposal":"...","suite":"webauthn-es256","type":"g3deon.approvals.approval"}
 *
 * written without whitespace. A statement with factors has `"factors":["otp"]` between `expiresAt`
 * and `host` and the suite `webauthn-es256+factors`; one without has no such member, so every v1
 * statement keeps its bytes. Every name sorts in ASCII and every value needs no escape (the text
 * rule excludes quote, backslash and controls, and a factor type is one of a closed list), so the
 * document is written directly in canonical order; the tests check it equals the canonical form of
 * itself and the Go bytes.
 */
export function statementJson(s: Statement): Result<string> {
  const valid = validate(s);
  if (!valid.ok) return valid;
  return ok(writeStatement(s, valid.value));
}

/** The UTF-8 bytes of {@link statementJson} (all ASCII). */
export function statementBytes(s: Statement): Result<Uint8Array> {
  const json = statementJson(s);
  return json.ok ? ok(utf8(json.value)) : json;
}

/**
 * SHA-256("g3deon.approvals.v1.approval\0" || statement bytes): the WebAuthn challenge the person's
 * passkey signs. Deterministic and effect-free: the app recomputes it from what it displays before it
 * starts the ceremony.
 */
export function statementChallenge(s: Statement): Result<Uint8Array> {
  const bytes = statementBytes(s);
  if (!bytes.ok) return bytes;
  return ok(sha256(TAG_APPROVAL, bytes.value));
}

const STATEMENT_MEMBERS = [
  "argsHash",
  "capability",
  "deployment",
  "evidenceHash",
  "expiresAt",
  "host",
  "issuedAt",
  "jobVersion",
  "nonce",
  "proposal",
  "suite",
  "type",
] as const;

/** Present exactly when the statement requires second factors. */
const STATEMENT_OPTIONAL = ["factors"] as const;

function malformed(part: string, reason: string): Result<never> {
  return fail("malformed", { part, reason });
}

/**
 * The members of an object, by name, when it has exactly the required ones, any of the optional ones
 * and no other. The reason is the Go reader's: "Not an object", "Unknown member" (the first, in
 * document order, takes precedence) or "Missing member". The result has no prototype and only the
 * known names, so a member called `__proto__` is an unknown member and nothing else.
 */
export function membersOf<const N extends string, const O extends string = never>(
  value: Value,
  required: readonly N[],
  optional: readonly O[] = [],
):
  | { readonly members: Readonly<Record<N, Value>> & Readonly<Partial<Record<O, Value>>> }
  | { readonly reason: string } {
  if (value.kind !== "object") return { reason: "Not an object" };
  const members = Object.create(null) as Record<N, Value> & Partial<Record<O, Value>>;
  for (const member of value.members) {
    if (
      !(required as readonly string[]).includes(member.name) &&
      !(optional as readonly string[]).includes(member.name)
    ) {
      return { reason: "Unknown member" };
    }
    (members as Record<string, Value>)[member.name] = member.value;
  }
  for (const name of required) {
    if (members[name] === undefined) return { reason: "Missing member" };
  }
  return { members };
}

/** A string member that follows the text rule. */
export function textOf(
  value: Value | undefined,
): { readonly text: string } | { readonly reason: string } {
  if (value?.kind !== "string") return { reason: "Not a string" };
  if (!isValidText(value.value)) return { reason: "Invalid text" };
  return { text: value.value };
}

/** A base64url member whose decoded length is within [lo, hi]. */
export function bytesOf(
  value: Value | undefined,
  lo: number,
  hi: number,
): { readonly bytes: Uint8Array } | { readonly reason: string } {
  if (value?.kind !== "string") return { reason: "Not a string" };
  // A text that is not the one canonical spelling of some bytes (padding, the standard alphabet,
  // stray bits) is invalid whatever its length; only then is the length judged.
  const bytes = decodeBase64Url(value.value);
  if (bytes === undefined) return { reason: "Invalid base64url" };
  if (bytes.length < lo || bytes.length > hi) return { reason: "Wrong length" };
  return { bytes };
}

/**
 * Reads a statement object under the rules of {@link statementJson}, except that the suite is only
 * checked to be text (an unknown suite is the verifier's `unsupported_suite`) and that `expiresAt` is
 * not yet compared with `issuedAt` (the review does, as Go's Verify does). Every refusal is `malformed`
 * with part `statement` and a reason of the closed list, or part `json` for the reader's own.
 *
 * The rules are read in Go's order (`ParseReceipt`'s step 4) and the first one broken is the reason
 * given: the members ("Not an object", "Unknown member", "Missing member"); `factors`, when present,
 * an array of 1 to 4 known, sorted, distinct types ("Invalid factors"); the text members capability,
 * deployment, host, jobVersion, proposal and suite ("Not a string", "Invalid text"); the suite's
 * agreement with `factors` when the suite is one of the two known ones ("Suite and factors
 * disagree"); `type` ("Wrong type"); argsHash, evidenceHash, nonce ("Invalid base64url", "Wrong
 * length", "Zero hash"); issuedAt and expiresAt ("Not an integer", "Time out of range").
 */
export function readStatement(root: Value): Result<Statement> {
  const got = membersOf(root, STATEMENT_MEMBERS, STATEMENT_OPTIONAL);
  if ("reason" in got) return malformed("statement", got.reason);
  const m = got.members;
  let factors: string[] | undefined;
  if (m.factors !== undefined) {
    factors = factorsValue(m.factors);
    if (factors === undefined) return malformed("statement", "Invalid factors");
  }
  const capability = textOf(m.capability);
  if ("reason" in capability) return malformed("statement", capability.reason);
  const deployment = textOf(m.deployment);
  if ("reason" in deployment) return malformed("statement", deployment.reason);
  const host = textOf(m.host);
  if ("reason" in host) return malformed("statement", host.reason);
  const jobVersion = textOf(m.jobVersion);
  if ("reason" in jobVersion) return malformed("statement", jobVersion.reason);
  const proposal = textOf(m.proposal);
  if ("reason" in proposal) return malformed("statement", proposal.reason);
  const suite = textOf(m.suite);
  if ("reason" in suite) return malformed("statement", suite.reason);
  // The suite and the member are tied both ways; an unknown suite is the verifier's to refuse.
  if (
    (suite.text === SUITE_WEBAUTHN_ES256 && factors !== undefined) ||
    (suite.text === SUITE_WEBAUTHN_ES256_FACTORS && factors === undefined)
  ) {
    return malformed("statement", "Suite and factors disagree");
  }
  if (m.type.kind !== "string" || m.type.value !== STATEMENT_TYPE) {
    return malformed("statement", "Wrong type");
  }
  const argsHash = bytesOf(m.argsHash, LIMITS.hashBytes, LIMITS.hashBytes);
  if ("reason" in argsHash) return malformed("statement", argsHash.reason);
  // No real hash is all zero bytes: such a statement was never issued by statementJson.
  if (isZero(argsHash.bytes)) return malformed("statement", "Zero hash");
  const evidenceHash = bytesOf(m.evidenceHash, LIMITS.hashBytes, LIMITS.hashBytes);
  if ("reason" in evidenceHash) return malformed("statement", evidenceHash.reason);
  if (isZero(evidenceHash.bytes)) return malformed("statement", "Zero hash");
  const nonce = bytesOf(m.nonce, LIMITS.minNonceBytes, LIMITS.maxNonceBytes);
  if ("reason" in nonce) return malformed("statement", nonce.reason);
  // Each time is judged whole before the next, kind and then range, as Go's parser does, so a
  // document with two faults gets the reason of the first.
  if (m.issuedAt.kind !== "integer") return malformed("statement", "Not an integer");
  if (m.issuedAt.value < 0) return malformed("statement", "Time out of range");
  if (m.expiresAt.kind !== "integer") return malformed("statement", "Not an integer");
  if (m.expiresAt.value < 0) return malformed("statement", "Time out of range");
  return ok(
    redactStatement({
      suite: suite.text,
      deployment: deployment.text,
      host: host.text,
      proposal: proposal.text,
      capability: capability.text,
      argsHash: argsHash.bytes,
      evidenceHash: evidenceHash.bytes,
      jobVersion: jobVersion.text,
      // Only a statement that has the member gets the field, so a v1 statement reads as before.
      ...(factors === undefined ? {} : { factors }),
      nonce: nonce.bytes,
      issuedAt: m.issuedAt.value,
      expiresAt: m.expiresAt.value,
    }),
  );
}

/** A statement's `factors` member: an array of text that is a valid list, else undefined. */
function factorsValue(value: Value): string[] | undefined {
  if (value.kind !== "array") return undefined;
  const out: string[] = [];
  for (const item of value.items) {
    if (item.kind !== "string") return undefined;
    out.push(item.value);
  }
  return isValidFactorList(out) ? out : undefined;
}

/**
 * Reads a statement document the way the verifier does, through the strict reader and nothing else:
 * every member required and none unknown, identifiers under the text rule, hashes and the nonce in
 * their one canonical base64url spelling with their lengths, times as integers. The document is at
 * most {@link MAX_STATEMENT_BYTES} bytes.
 */
export function parseStatement(doc: JsonDocument): Result<Statement> {
  const root = parse(doc, MAX_STATEMENT_BYTES);
  if (!root.ok) return root;
  return readStatement(root.value);
}
