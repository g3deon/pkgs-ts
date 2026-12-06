import { isWellFormed, utf8 } from "../bytes.js";
import { fail, ok, type Result } from "../errors.js";
import { canonical } from "./canonical.js";
import { type JsonReason, readDocument, type Value } from "./reader.js";

/** A document: its bytes, or its text (which must be well-formed Unicode: no unpaired surrogate). */
export type JsonDocument = Uint8Array | string;

const PART_JSON = "json";

type Bytes = { readonly bytes: Uint8Array } | { readonly reason: JsonReason };

/**
 * The bytes of a document, within the caller's limit. The limit is checked before anything is read,
 * so no work is done on a document over it. A text with an unpaired surrogate has no UTF-8 form; it
 * is refused as invalid UTF-8, never encoded as U+FFFD, which would be a document the caller did not
 * write.
 */
function bytesOf(doc: JsonDocument, maxBytes: number): Bytes {
  if (typeof doc !== "string") {
    return doc.length > maxBytes ? { reason: "Too long" } : { bytes: doc };
  }
  // A UTF-16 unit is at least one UTF-8 byte, so a text longer than the limit in units is too long.
  if (doc.length > maxBytes) return { reason: "Too long" };
  if (!isWellFormed(doc)) return { reason: "Invalid UTF-8" };
  const bytes = utf8(doc);
  return bytes.length > maxBytes ? { reason: "Too long" } : { bytes };
}

function validLimit(maxBytes: number): boolean {
  return Number.isSafeInteger(maxBytes) && maxBytes >= 0;
}

function isDocument(doc: unknown): doc is JsonDocument {
  return typeof doc === "string" || Object.prototype.toString.call(doc) === "[object Uint8Array]";
}

type Read =
  | { readonly value: Value }
  | { readonly reason: JsonReason }
  | { readonly call: "maxBytes" | "doc" };

function read(doc: JsonDocument, maxBytes: number): Read {
  // A limit that is not a non-negative integer (NaN compares false with everything) would switch the
  // bound off: that is a call bug, not a refusal of the document.
  if (!validLimit(maxBytes)) return { call: "maxBytes" };
  if (!isDocument(doc)) return { call: "doc" };
  const got = bytesOf(doc, maxBytes);
  if ("reason" in got) return got;
  const reading = readDocument(got.bytes);
  return typeof reading === "string" ? { reason: reading } : { value: reading };
}

function malformed(reason: JsonReason): Result<never> {
  return fail("malformed", { part: PART_JSON, reason });
}

/**
 * Reads a document with the strict reader (RFC 8259's grammar and the I-JSON subset of RFC 7493) and
 * returns its tree, or `malformed` with part `json` and one reason of the closed list. Besides the
 * grammar it refuses what has two readings: a byte order mark, invalid UTF-8, a lone surrogate, a
 * control character or noncharacter in a string, a repeated name, two names that differ only under
 * Unicode simple case folding, a number that is not an integer within plus or minus 2^53-1, and
 * nesting beyond 32 containers.
 *
 * `maxBytes` is the caller's own limit on the document's size in UTF-8 bytes.
 */
export function parse(doc: JsonDocument, maxBytes: number): Result<Value> {
  const got = read(doc, maxBytes);
  if ("call" in got) return fail("invalid_call", { argument: got.call });
  if ("reason" in got) return malformed(got.reason);
  return ok(got.value);
}

/**
 * The RFC 8785 form of an accepted document, as the text the RFC defines. A document the reader
 * refuses is `malformed`, part `json`.
 */
export function canonicalize(doc: JsonDocument, maxBytes: number): Result<string> {
  const got = read(doc, maxBytes);
  if ("call" in got) return fail("invalid_call", { argument: got.call });
  if ("reason" in got) return malformed(got.reason);
  return ok(canonical(got.value));
}

/** The UTF-8 bytes of {@link canonicalize}'s text: what a digest is made over. */
export function canonicalizeBytes(doc: JsonDocument, maxBytes: number): Result<Uint8Array> {
  const text = canonicalize(doc, maxBytes);
  return text.ok ? ok(utf8(text.value)) : text;
}

/**
 * {@link canonicalize} for the caller's own arguments: the same rules, but a refusal is
 * `invalid_args` (the arguments are the caller's to fix, not a received document), and null anywhere
 * is refused too (reason "Null"): arguments the executor could not decode must never be approved.
 */
export function canonicalizeArgs(doc: JsonDocument, maxBytes: number): Result<string> {
  const got = read(doc, maxBytes);
  if ("call" in got) return fail("invalid_call", { argument: got.call });
  if ("reason" in got) return fail("invalid_args", { reason: got.reason });
  if (hasNull(got.value)) return fail("invalid_args", { reason: "Null" });
  return ok(canonical(got.value));
}

/** Whether null appears anywhere in the tree, in a value or inside any container. */
export function hasNull(value: Value): boolean {
  switch (value.kind) {
    case "null":
      return true;
    case "array":
      return value.items.some(hasNull);
    case "object":
      return value.members.some((member) => hasNull(member.value));
    default:
      return false;
  }
}

/**
 * The member of an object with exactly this name, compared exactly and never folded: within one
 * accepted object no two names are equal under folding, so there is at most one reading of a name.
 * `undefined` for a value that is not an object or has no such member.
 */
export function lookup(value: Value, name: string): Value | undefined {
  if (value.kind !== "object") return undefined;
  for (const member of value.members) {
    if (member.name === name) return member.value;
  }
  return undefined;
}
