import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  argsHash,
  escapeInvisible,
  evidenceHash,
  jcs,
  reviewApproval,
  type Statement,
  statementChallenge,
  statementJson,
} from "../../src/index.js";
import {
  BIDI_POOL,
  charArb,
  fuzzRuns,
  fuzzTimeout,
  nameArb,
  OPAQUE_POOL,
  params,
  textArb,
} from "./arbitraries.js";

const RUNS = fuzzRuns();
const TIMEOUT = fuzzTimeout(RUNS);
const MAX = 1 << 20;

/** A JS value whose strings and names come from the adversarial pools. */
const valueArb: fc.Arbitrary<unknown> = fc.letrec<{ v: unknown }>((tie) => ({
  v: fc.oneof(
    { depthSize: "small" },
    { weight: 4, arbitrary: textArb },
    { weight: 1, arbitrary: fc.integer() },
    { weight: 1, arbitrary: fc.boolean() },
    { weight: 2, arbitrary: fc.array(tie("v"), { maxLength: 4 }) },
    {
      weight: 3,
      arbitrary: fc
        .array(fc.tuple(nameArb, tie("v")), { maxLength: 4 })
        .map((entries) => Object.fromEntries(entries)),
    },
  ),
})).v;

/** The canonical text of a generated document the reader accepts. */
const canonicalArb: fc.Arbitrary<string> = valueArb
  .map((v) => jcs.canonicalize(JSON.stringify(v), MAX))
  .filter((r) => r.ok)
  .map((r) => (r.ok ? r.value : ""));

/** A canonical document that holds at least one character of `pool` in a string. */
function withOneOf(pool: readonly string[]): fc.Arbitrary<string> {
  return fc
    .tuple(textArb, fc.constantFrom(...pool), textArb, nameArb, valueArb)
    .map(([a, bad, b, name, rest]) =>
      jcs.canonicalize(JSON.stringify({ [name]: `${a}${bad}${b}`, z: rest }), MAX),
    )
    .filter((r) => r.ok)
    .map((r) => (r.ok ? r.value : ""));
}

// The set the display documents it escapes: Cc, Cf, Zl, Zp, Zs other than U+0020, Co,
// Default_Ignorable_Code_Point and U+2800.
const DOCUMENTED =
  /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Zs}\p{Co}\p{Default_Ignorable_Code_Point}\u{2800}]/u;
const isDocumented = (ch: string): boolean => ch !== " " && DOCUMENTED.test(ch);

// Strong right-to-left letters and Arabic-Indic digits, which a renderer reorders.
const RTL =
  /[\p{Script=Hebrew}\p{Script=Arabic}\p{Script=Syriac}\p{Script=Thaana}\p{Script=Nko}\p{Script=Adlam}\p{Script=Cypriot}\u0660-\u0669\u06f0-\u06f9]/u;
const OPAQUE = /[\ufffc\p{Cn}]| {2}/u;

function rawChars(display: string): string[] {
  return [...display];
}

/** A request whose statement matches its arguments and evidence, so the review accepts it. */
// What the app knows about the action `requestFor` builds.
const EXPECTED = {
  deployment: "d",
  host: "h",
  proposal: "p",
  capability: "c.x",
  jobVersion: "1",
} as const;

function requestFor(args: string, now: number) {
  const hash = argsHash(args);
  if (!hash.ok) return undefined;
  const evidence = new Uint8Array([1, 2, 3]);
  const s: Statement = {
    suite: "webauthn-es256",
    deployment: "d",
    host: "h",
    proposal: "p",
    capability: "c.x",
    argsHash: hash.value,
    evidenceHash: evidenceHash(evidence),
    jobVersion: "1",
    nonce: new Uint8Array(16).fill(9),
    issuedAt: now - 10,
    expiresAt: now + 60,
  };
  const json = statementJson(s);
  const challenge = statementChallenge(s);
  if (!json.ok || !challenge.ok) return undefined;
  return { statement: json.value, args, evidence, challenge: challenge.value };
}

describe("the display (M-5) under fuzzing", () => {
  it(
    "the display parses with the strict reader to the very same canonical document",
    () => {
      fc.assert(
        fc.property(canonicalArb, (canonical) => {
          const display = escapeInvisible(canonical);
          const back = jcs.canonicalize(display, MAX);
          expect(back.ok).toBe(true);
          if (back.ok) expect(back.value).toBe(canonical);
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "injective: distinct canonical documents never share a display",
    () => {
      fc.assert(
        fc.property(canonicalArb, canonicalArb, (a, b) => {
          fc.pre(a !== b);
          expect(escapeInvisible(a)).not.toBe(escapeInvisible(b));
        }),
        params(RUNS),
      );
      // The near misses: one character changed for a look-alike invisible one.
      fc.assert(
        fc.property(textArb, charArb, charArb, textArb, (pre, x, y, post) => {
          fc.pre(x !== y);
          const a = jcs.canonicalize(JSON.stringify([pre + x + post]), MAX);
          const b = jcs.canonicalize(JSON.stringify([pre + y + post]), MAX);
          fc.pre(a.ok && b.ok);
          if (a.ok && b.ok) expect(escapeInvisible(a.value)).not.toBe(escapeInvisible(b.value));
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "no character of the documented escape set ever appears raw",
    () => {
      fc.assert(
        fc.property(canonicalArb, (canonical) => {
          const raw = rawChars(escapeInvisible(canonical)).filter(isDocumented);
          expect(raw).toEqual([]);
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "escapeInvisible is idempotent and only ever adds \\uXXXX escapes",
    () => {
      fc.assert(
        fc.property(textArb, (text) => {
          const once = escapeInvisible(text);
          expect(escapeInvisible(once)).toBe(once);
          expect(once.replace(/\\u[0-9a-f]{4}/g, "").length).toBeLessThanOrEqual(text.length);
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "no strong right-to-left letter or Arabic-Indic digit appears raw (A1)",
    () => {
      fc.assert(
        fc.property(withOneOf(BIDI_POOL), (canonical) => {
          const raw = rawChars(escapeInvisible(canonical)).filter((c) => RTL.test(c));
          expect(raw).toEqual([]);
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "no U+FFFC, unassigned code point or run of spaces appears raw (A2)",
    () => {
      fc.assert(
        fc.property(withOneOf(OPAQUE_POOL), (canonical) => {
          expect(OPAQUE.test(escapeInvisible(canonical))).toBe(false);
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "reviewApproval shows escapeInvisible of the canonical arguments, which parse back to them",
    () => {
      const now = 1_800_000_000;
      fc.assert(
        fc.property(canonicalArb, (canonical) => {
          const request = requestFor(canonical, now);
          fc.pre(request !== undefined);
          if (request === undefined) return;
          const review = reviewApproval(request, { now, expect: EXPECTED });
          expect(review.ok).toBe(true);
          if (!review.ok) return;
          expect(review.value.canonical.args).toBe(canonical);
          expect(review.value.display.args).toBe(escapeInvisible(canonical));
          expect(rawChars(review.value.display.args).filter(isDocumented)).toEqual([]);
          const back = jcs.canonicalize(review.value.display.args, MAX);
          expect(back.ok && back.value).toBe(canonical);
          expect(review.value.display.statement).toBe(review.value.canonical.statement);
        }),
        params(Math.max(100, Math.floor(RUNS / 2))),
      );
    },
    TIMEOUT,
  );

  it(
    "reviewApproval's display holds no raw right-to-left letter (A1, end to end)",
    () => {
      const now = 1_800_000_000;
      fc.assert(
        fc.property(withOneOf(BIDI_POOL), (canonical) => {
          const request = requestFor(canonical, now);
          fc.pre(request !== undefined);
          if (request === undefined) return;
          const review = reviewApproval(request, { now, expect: EXPECTED });
          expect(review.ok).toBe(true);
          if (review.ok) expect(RTL.test(review.value.display.args)).toBe(false);
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );
});
