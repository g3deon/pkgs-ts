import { utf8 } from "./bytes.js";

/**
 * How the values this package returns print (decided by the founder on 2026-12-05: redact on print,
 * wire untouched). An approval's arguments and evidence are the action's data, a nonce is the record
 * that stops a replay and a factor proof is a credential for the approval's lifetime; none of them
 * belongs in a log. So a statement, a receipt, its assertion, a factor proof, a review and checked
 * client data print as Go's print.go prints its types: the type, the names of the action, the factor
 * types and times, and the length of every byte field or secret text, never its bytes.
 *
 * Each object this package returns gets two own, non-enumerable, unchangeable members:
 * `Symbol.for("nodejs.util.inspect.custom")`, which Node's and Bun's `util.inspect` and `console.log`
 * call (and `Bun.inspect`), and `toString`, which `String(x)` and template literals call. Nothing
 * enumerable changes and there is no `toJSON`, so `JSON.stringify`, `structuredClone`, the canonical
 * bytes and the challenge are byte for byte what they were. `Symbol.toStringTag` is not set: it would
 * change `Object.prototype.toString`, which deep-equality checks compare.
 *
 * What a member cannot reach stays with the caller: a copy (`{ ...s }`) is a plain object again, a
 * browser's developer tools show an object's members whatever it defines, and a value the caller
 * builds itself was never marked.
 */

/** The symbol Node's and Bun's `util.inspect` look up, without importing `node:util`. */
const INSPECT = Symbol.for("nodejs.util.inspect.custom");

/**
 * A string as JSON quotes it, every character outside printable ASCII escaped, so a value set by hand
 * cannot split a log line or reorder it.
 */
function quoted(text: unknown): string {
  if (typeof text !== "string") return "not text";
  let out = '"';
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 0x22) out += '\\"';
    else if (c === 0x5c) out += "\\\\";
    else if (c < 0x20 || c > 0x7e) out += `\\u${c.toString(16).padStart(4, "0")}`;
    else out += text[i];
  }
  return `${out}"`;
}

/** A byte field: its length, never its bytes. */
function size(bytes: unknown): string {
  return bytes instanceof Uint8Array ? `${bytes.length} bytes` : "not bytes";
}

/** A secret or private text (a challenge, a canonical document): its UTF-8 length. */
function textSize(text: unknown): string {
  return typeof text === "string" ? `${utf8(text).length} bytes` : "not text";
}

/** The calendar date of a day count from 1970-01-01, proleptic Gregorian (Hinnant's civil_from_days). */
function civil(days: number): readonly [number, number, number] {
  const z = days + 719468;
  const era = Math.floor(z / 146097);
  const doe = z - era * 146097;
  const yoe = Math.floor(
    (doe - Math.floor(doe / 1460) + Math.floor(doe / 36524) - Math.floor(doe / 146096)) / 365,
  );
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
  const mp = Math.floor((5 * doy + 2) / 153);
  const day = doy - Math.floor((153 * mp + 2) / 5) + 1;
  const month = mp < 10 ? mp + 3 : mp - 9;
  return [yoe + era * 400 + (month <= 2 ? 1 : 0), month, day];
}

const two = (n: number): string => String(n).padStart(2, "0");

/**
 * A time in UTC, whole seconds, as Go's time formatting prints it (RFC 3339): a year has at least
 * four digits and all of them past 9999 (10000-01-01T00:00:00Z), as Go writes it. Every safe integer
 * from 0 is exact (the arithmetic stays below 2^53); a negative time, which no parsed value holds, is
 * the number.
 */
function seconds(time: unknown): string {
  if (typeof time !== "number" || !Number.isSafeInteger(time)) return "not a time";
  if (time < 0) return String(time);
  const sod = time % 86400;
  const [y, m, d] = civil((time - sod) / 86400);
  return (
    `${String(y).padStart(4, "0")}-${two(m)}-${two(d)}T` +
    `${two(Math.floor(sod / 3600))}:${two(Math.floor(sod / 60) % 60)}:${two(sod % 60)}Z`
  );
}

/** A whole number, or a note that it is not one. */
function count(n: unknown): string {
  return typeof n === "number" && Number.isSafeInteger(n) ? String(n) : "not a number";
}

/**
 * A factor type in a list: bare when it follows the text rule (1 to 128 bytes of ASCII 0x21 to 0x7E
 * but quote and backslash), as the known types do, quoted otherwise, as Go's print.go does.
 */
function token(type: unknown): string {
  return typeof type === "string" && /^[!#-[\]-~]{1,128}$/.test(type) ? type : quoted(type);
}

/** A list of factor types, in the order given. */
function types(list: unknown): string {
  return Array.isArray(list) ? `[${list.map(token).join(", ")}]` : "not a list";
}

/** Gives `value` its printed form, as two own, non-enumerable, unchangeable members. */
function redact<T extends object>(value: T, describe: (value: T) => string): T {
  const print = (): string => describe(value);
  Object.defineProperty(value, INSPECT, { value: print });
  Object.defineProperty(value, "toString", { value: print });
  return value;
}

/** The members a description reads, each of any type: a caller may have changed one by hand. */
interface Fields {
  readonly suite?: unknown;
  readonly deployment?: unknown;
  readonly host?: unknown;
  readonly proposal?: unknown;
  readonly capability?: unknown;
  readonly jobVersion?: unknown;
  readonly factors?: unknown;
  readonly nonce?: unknown;
  readonly issuedAt?: unknown;
  readonly expiresAt?: unknown;
  readonly keyId?: unknown;
  readonly statement?: unknown;
  readonly webauthn?: unknown;
  readonly authenticatorData?: unknown;
  readonly clientDataJSON?: unknown;
  readonly signature?: unknown;
  readonly type?: unknown;
  readonly proof?: unknown;
  readonly challenge?: unknown;
  readonly canonical?: unknown;
  readonly display?: unknown;
  readonly args?: unknown;
  readonly lifetimeSeconds?: unknown;
  readonly secondsLeft?: unknown;
  readonly origin?: unknown;
}

function describeStatement(s: Fields): string {
  const factors =
    Array.isArray(s.factors) && s.factors.length > 0 ? `, factors: ${types(s.factors)}` : "";
  return (
    `approvals.Statement{suite: ${quoted(s.suite)}, deployment: ${quoted(s.deployment)}, ` +
    `host: ${quoted(s.host)}, proposal: ${quoted(s.proposal)}, ` +
    `capability: ${quoted(s.capability)}, jobVersion: ${quoted(s.jobVersion)}${factors}, ` +
    `nonce: ${size(s.nonce)}, issuedAt: ${seconds(s.issuedAt)}, expiresAt: ${seconds(s.expiresAt)}}`
  );
}

function describeAssertionFields(a: unknown): string {
  const f: Fields = typeof a === "object" && a !== null ? (a as Fields) : {};
  return (
    `{authenticatorData: ${size(f.authenticatorData)}, clientDataJSON: ${size(f.clientDataJSON)}, ` +
    `signature: ${size(f.signature)}}`
  );
}

function describeProof(p: Fields): string {
  return `approvals.FactorProof{type: ${quoted(p.type)}, proof: ${size(p.proof)}}`;
}

function describeReceipt(r: Fields): string {
  const statement =
    typeof r.statement === "object" && r.statement !== null
      ? describeStatement(r.statement as Fields)
      : "not a statement";
  let out =
    `approvals.Receipt{keyId: ${quoted(r.keyId)}, statement: ${statement}, ` +
    `webauthn: ${describeAssertionFields(r.webauthn)}`;
  if (Array.isArray(r.factors) && r.factors.length > 0) {
    const parts = r.factors.map((p: unknown) => {
      const f: Fields = typeof p === "object" && p !== null ? (p as Fields) : {};
      return `${token(f.type)}: ${size(f.proof)}`;
    });
    out += `, factors: [${parts.join(", ")}]`;
  }
  return `${out}}`;
}

function describeTexts(name: string, t: unknown): string {
  const f: Fields = typeof t === "object" && t !== null ? (t as Fields) : {};
  return `${name}{statement: ${textSize(f.statement)}, args: ${textSize(f.args)}}`;
}

function describeReview(v: Fields): string {
  const statement =
    typeof v.statement === "object" && v.statement !== null
      ? describeStatement(v.statement as Fields)
      : "not a statement";
  return (
    `approvals.ApprovalReview{statement: ${statement}, challenge: ${size(v.challenge)}, ` +
    `${describeTexts("canonical: ", v.canonical)}, ${describeTexts("display: ", v.display)}, ` +
    `lifetimeSeconds: ${count(v.lifetimeSeconds)}, secondsLeft: ${count(v.secondsLeft)}}`
  );
}

function describeClientData(c: Fields): string {
  return (
    `approvals.ClientData{type: ${quoted(c.type)}, challenge: ${textSize(c.challenge)}, ` +
    `origin: ${quoted(c.origin)}}`
  );
}

/** A statement this package parsed, marked to print redacted. */
export function redactStatement<T extends object>(s: T): T {
  return redact(s, (v) => describeStatement(v as Fields));
}

/** A factor proof, marked to print its type and length. */
export function redactProof<T extends object>(p: T): T {
  return redact(p, (v) => describeProof(v as Fields));
}

/** A receipt's assertion, marked to print its lengths. */
export function redactAssertion<T extends object>(a: T): T {
  return redact(a, (v) => `approvals.Assertion${describeAssertionFields(v)}`);
}

/** A receipt, marked to print redacted; its statement, assertion and proofs are marked by the caller. */
export function redactReceipt<T extends object>(r: T): T {
  return redact(r, (v) => describeReceipt(v as Fields));
}

/** A review, marked to print redacted, and its canonical and display texts as lengths. */
export function redactReview<T extends { readonly canonical: object; readonly display: object }>(
  review: T,
): T {
  redact(review.canonical, (v) => describeTexts("approvals.ApprovalReview.canonical", v));
  redact(review.display, (v) => describeTexts("approvals.ApprovalReview.display", v));
  return redact(review, (v) => describeReview(v as unknown as Fields));
}

/** Checked client data, marked to print its challenge as a length. */
export function redactClientData<T extends object>(c: T): T {
  return redact(c, (v) => describeClientData(v as Fields));
}
