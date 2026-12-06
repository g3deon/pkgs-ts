import { createHash, webcrypto } from "node:crypto";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { ApprovalsError, argsHash, jcs, TAGS } from "../../src/index.js";
import type { Value } from "../../src/jcs/index.js";
import { sha256 } from "../../src/sha256.js";
import {
  collisionArb,
  docBytesArb,
  fuzzRuns,
  fuzzTimeout,
  isWellFormed,
  jsonTextArb,
  NAME_POOL,
  params,
  utf8,
} from "./arbitraries.js";

const RUNS = fuzzRuns();
const TIMEOUT = fuzzTimeout(RUNS);
const MAX = 1 << 20;

const REASONS = new Set([
  "Too long",
  "Byte order mark",
  "Syntax",
  "Invalid UTF-8",
  "Lone surrogate",
  "Control character",
  "Noncharacter",
  "Duplicate name",
  "Case-colliding name",
  "Not an integer",
  "Number out of range",
  "Too deep",
  "Trailing text",
]);

const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** The text of bytes that are valid UTF-8, or undefined. */
function textOf(bytes: Uint8Array): string | undefined {
  try {
    return decoder.decode(bytes);
  } catch {
    return undefined;
  }
}

/**
 * An independent canonicalizer for the safe subset: a document JSON.parse reads as the strict reader
 * does (the reader accepted it, so it holds no repeated name, no float and nothing out of range).
 * Members in UTF-16 order, strings as JSON.stringify writes them (RFC 8785 3.2.2.2 for well-formed
 * text), integers in decimal. It shares no code with src/jcs.
 */
function miniCanonical(v: unknown): string {
  if (v === null) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new Error("not in the safe subset");
    return Object.is(v, -0) ? "0" : String(v);
  }
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(miniCanonical).join(",")}]`;
  const o = v as Record<string, unknown>;
  const keys = Object.keys(o).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${keys.map((k) => `${JSON.stringify(k)}:${miniCanonical(o[k])}`).join(",")}}`;
}

function everyObject(v: Value, check: (names: readonly string[]) => void): void {
  if (v.kind === "array") for (const item of v.items) everyObject(item, check);
  if (v.kind === "object") {
    check(v.members.map((m) => m.name));
    for (const m of v.members) everyObject(m.value, check);
  }
}

function hasNull(v: Value): boolean {
  if (v.kind === "null") return true;
  if (v.kind === "array") return v.items.some(hasNull);
  if (v.kind === "object") return v.members.some((m) => hasNull(m.value));
  return false;
}

const protoSnapshot = () => Object.getOwnPropertyNames(Object.prototype).sort().join(",");

describe("jcs under fuzzing", () => {
  it(
    "parse never throws: it returns a value or a malformed refusal from the closed list",
    () => {
      fc.assert(
        fc.property(docBytesArb, (doc) => {
          let got: ReturnType<typeof jcs.parse> | undefined;
          expect(() => {
            got = jcs.parse(doc, MAX);
          }).not.toThrow();
          if (got === undefined || got.ok) return;
          expect(got.error).toBeInstanceOf(ApprovalsError);
          expect(got.error.kind).toBe("malformed");
          expect(got.error.part).toBe("json");
          expect(REASONS.has(got.error.reason ?? "")).toBe(true);
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "parse never throws on arbitrary bytes and arbitrary JS strings",
    () => {
      fc.assert(
        fc.property(
          fc.oneof(fc.uint8Array({ maxLength: 256 }), fc.string({ unit: "binary", maxLength: 64 })),
          (doc) => {
            const got = jcs.parse(doc, MAX);
            if (!got.ok) expect(REASONS.has(got.error.reason ?? "")).toBe(true);
            const args = jcs.canonicalizeArgs(doc, MAX);
            if (!args.ok) expect(args.error.kind).toBe("invalid_args");
          },
        ),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "a well-formed text and its UTF-8 bytes read the same",
    () => {
      fc.assert(
        fc.property(jsonTextArb, (text) => {
          fc.pre(isWellFormed(text));
          const a = jcs.canonicalize(text, MAX);
          const b = jcs.canonicalize(utf8(text), MAX);
          expect(a.ok).toBe(b.ok);
          if (a.ok && b.ok) expect(a.value).toBe(b.value);
          if (!a.ok && !b.ok) expect(a.error.message).toBe(b.error.message);
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "accepted: canonical is idempotent, parses again to itself, sorts names by UTF-16 units",
    () => {
      fc.assert(
        fc.property(docBytesArb, (doc) => {
          const first = jcs.canonicalize(doc, MAX);
          if (!first.ok) return;
          const again = jcs.canonicalize(first.value, MAX);
          expect(again.ok).toBe(true);
          if (!again.ok) return;
          expect(again.value).toBe(first.value);
          const bytes = jcs.canonicalizeBytes(doc, MAX);
          expect(bytes.ok && new TextDecoder().decode(bytes.value)).toBe(first.value);
          const tree = jcs.parse(first.value, MAX);
          expect(tree.ok).toBe(true);
          if (!tree.ok) return;
          everyObject(tree.value, (names) => {
            for (let i = 1; i < names.length; i++) {
              expect((names[i - 1] as string) < (names[i] as string)).toBe(true);
            }
          });
          // The canonical text is never longer than what was read, and is all well-formed.
          expect(utf8(first.value).length).toBeLessThanOrEqual(doc.length);
          expect(isWellFormed(first.value)).toBe(true);
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "canonical agrees with an independent canonicalizer built on JSON.parse (safe subset)",
    () => {
      let compared = 0;
      fc.assert(
        fc.property(fc.oneof(jsonTextArb.map(utf8), docBytesArb), (doc) => {
          const got = jcs.canonicalize(doc, MAX);
          if (!got.ok) return;
          const text = textOf(doc);
          expect(text).toBeDefined();
          const mine = miniCanonical(JSON.parse(text as string));
          expect(got.value).toBe(mine);
          compared++;
        }),
        params(RUNS),
      );
      // The generators must reach the safe subset often enough for this to mean something.
      expect(compared).toBeGreaterThan(RUNS / 20);
    },
    TIMEOUT,
  );

  it(
    "names that collide exactly, after an escape or under folding are refused, never kept twice",
    () => {
      fc.assert(
        fc.property(collisionArb, (text) => {
          const got = jcs.parse(utf8(text), MAX);
          if (!got.ok) return;
          // Accepted: no two names of one object may be equal, even as JSON.parse would read them.
          everyObject(got.value, (names) => {
            expect(new Set(names).size).toBe(names.length);
          });
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "prototype names are names: Object.prototype is never touched",
    () => {
      const before = protoSnapshot();
      fc.assert(
        fc.property(
          fc.array(
            fc.tuple(
              fc.constantFrom(...NAME_POOL.filter((n) => /^[_a-zA-Z]/.test(n))),
              jsonTextArb,
            ),
            { minLength: 1, maxLength: 5 },
          ),
          (members) => {
            const doc = `{${members.map(([n, v]) => `${JSON.stringify(n)}:{${JSON.stringify(n)}:${v}}`).join(",")}}`;
            const got = jcs.parse(doc, MAX);
            jcs.canonicalize(doc, MAX);
            jcs.canonicalizeArgs(doc, MAX);
            if (got.ok) {
              const first = members[0]?.[0] as string;
              expect(jcs.lookup(got.value, first)).toBeDefined();
              expect(jcs.lookup(got.value, "__nope__")).toBeUndefined();
            }
            expect(protoSnapshot()).toBe(before);
            expect(({} as { polluted?: unknown }).polluted).toBeUndefined();
          },
        ),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "a limit below the document's size refuses it as Too long, at or above it changes nothing",
    () => {
      fc.assert(
        fc.property(docBytesArb, fc.nat(64), (doc, slack) => {
          const full = jcs.canonicalize(doc, MAX);
          const exact = jcs.canonicalize(doc, doc.length + slack);
          expect(exact.ok).toBe(full.ok);
          if (exact.ok && full.ok) expect(exact.value).toBe(full.value);
          if (doc.length > 0) {
            const short = jcs.parse(doc, doc.length - 1);
            expect(!short.ok && short.error.reason).toBe("Too long");
          }
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "canonicalizeArgs refuses exactly what canonicalize refuses, plus null anywhere",
    () => {
      fc.assert(
        fc.property(docBytesArb, (doc) => {
          const plain = jcs.canonicalize(doc, MAX);
          const args = jcs.canonicalizeArgs(doc, MAX);
          if (!plain.ok) {
            expect(!args.ok && args.error.kind).toBe("invalid_args");
            expect(!args.ok && args.error.reason).toBe(plain.error.reason);
            return;
          }
          const tree = jcs.parse(doc, MAX);
          const withNull = tree.ok && hasNull(tree.value);
          expect(args.ok).toBe(!withNull);
          if (args.ok) expect(args.value).toBe(plain.value);
          else expect(args.error.reason).toBe("Null");
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "argsHash equals Web Crypto SHA-256(tag || canonical)",
    async () => {
      const tag = utf8(TAGS.args);
      await fc.assert(
        fc.asyncProperty(docBytesArb, async (doc) => {
          const canonical = jcs.canonicalizeArgs(doc, 256 << 10);
          const hash = argsHash(doc);
          expect(hash.ok).toBe(canonical.ok);
          if (!canonical.ok || !hash.ok) return;
          const body = utf8(canonical.value);
          const input = new Uint8Array(tag.length + body.length);
          input.set(tag, 0);
          input.set(body, tag.length);
          const want = new Uint8Array(await webcrypto.subtle.digest("SHA-256", input));
          expect(Buffer.from(hash.value).toString("hex")).toBe(Buffer.from(want).toString("hex"));
        }),
        params(Math.max(100, Math.floor(RUNS / 4))),
      );
    },
    TIMEOUT,
  );

  it(
    "sha256 equals node:crypto on random lengths and random splits into parts",
    () => {
      fc.assert(
        fc.property(
          fc.uint8Array({ maxLength: 1100 }),
          fc.array(fc.nat(), { maxLength: 5 }),
          (data, cuts) => {
            const points = [...new Set(cuts.map((c) => c % (data.length + 1)))].sort(
              (a, b) => a - b,
            );
            const parts: Uint8Array[] = [];
            let at = 0;
            for (const p of points) {
              parts.push(data.subarray(at, p));
              at = p;
            }
            parts.push(data.subarray(at));
            const want = createHash("sha256").update(data).digest("hex");
            expect(Buffer.from(sha256(...parts)).toString("hex")).toBe(want);
          },
        ),
        params(RUNS),
      );
    },
    TIMEOUT,
  );
});
