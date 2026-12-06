/**
 * Generators shared by the fast-check suites and the live Go differential driver (diff.ts). They are
 * built to land on the edges of the strict reader and the display: names that collide after an
 * escape or under case folding, lone and paired surrogates, noncharacters, BOMs, every spelling a
 * number can have, deep nesting, prototype names, and text heavy in invisible and bidirectional
 * characters.
 */
import fc from "fast-check";
import type { Statement } from "../../src/index.js";

/** How many runs a property makes: FUZZ_RUNS, or about a thousand so `bun run check` stays fast. */
export function fuzzRuns(fallback = 1000): number {
  const { FUZZ_RUNS: raw } = process.env;
  const n = raw === undefined ? Number.NaN : Number(raw);
  return Number.isSafeInteger(n) && n > 0 ? n : fallback;
}

/** A per-test timeout that grows with the run count (vitest's default is 5 s). */
export function fuzzTimeout(runs: number, msPerRun = 2): number {
  return 30_000 + runs * msPerRun;
}

/** fast-check parameters: the run count, and a seed from FUZZ_SEED when one is to be replayed. */
export function params(runs: number): fc.Parameters<unknown> {
  const { FUZZ_SEED } = process.env;
  const seed = FUZZ_SEED === undefined ? undefined : Number(FUZZ_SEED);
  return seed === undefined || Number.isNaN(seed) ? { numRuns: runs } : { numRuns: runs, seed };
}

export const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

/** Whether a string has no unpaired surrogate (String.prototype.isWellFormed is ES2024). */
export function isWellFormed(s: string): boolean {
  return !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(s);
}

// --- characters ---

/** Characters the display must escape (the documented set) or that a renderer may misdraw. */
export const INVISIBLE_POOL: readonly string[] = [
  "\u0000",
  "\u0007",
  "\u0008",
  "\t",
  "\n",
  "\r",
  "\u001b",
  "\u001f",
  "\u007f",
  "\u0080",
  "\u0085",
  "\u009f",
  "\u00a0", // no-break space
  "\u00ad", // soft hyphen
  "\u034f", // combining grapheme joiner
  "\u061c", // Arabic letter mark
  "\u115f", // Hangul choseong filler
  "\u1160",
  "\u1680", // ogham space
  "\u180e", // Mongolian vowel separator
  "\u2000",
  "\u2007",
  "\u200a",
  "\u200b", // zero width space
  "\u200c",
  "\u200d",
  "\u200e", // LRM
  "\u200f", // RLM
  "\u2028",
  "\u2029",
  "\u202a", // LRE
  "\u202b", // RLE
  "\u202c", // PDF
  "\u202d", // LRO
  "\u202e", // RLO
  "\u202f",
  "\u205f",
  "\u2060", // word joiner
  "\u2061",
  "\u2064",
  "\u2066", // LRI
  "\u2067", // RLI
  "\u2068", // FSI
  "\u2069", // PDI
  "\u206a",
  "\u206f",
  "\u2800", // blank Braille
  "\u3000",
  "\u3164", // Hangul filler
  "\ue000", // private use
  "\uf8ff",
  "\ufe00", // VS1
  "\ufe0f", // VS16
  "\ufeff", // BOM / ZWNBSP
  "\uffa0", // halfwidth Hangul filler
  "\ufff9", // interlinear annotation anchor
  "\ufffb",
  "\u{1d173}", // musical symbol begin beam (Cf)
  "\u{e0001}", // language tag
  "\u{e0020}", // tag space
  "\u{e007f}", // cancel tag
  "\u{e0100}", // VS17
  "\u{e01ef}",
  "\u{f0000}", // plane 15 private use
  "\u{10fffd}",
];

/** Strong right-to-left letters and Arabic-Indic digits: drawn reordered (known finding A1). */
export const BIDI_POOL: readonly string[] = [
  "\u05d0", // Hebrew alef
  "\u05ea",
  "\u0627", // Arabic alef
  "\u0628",
  "\u0645",
  "\u0660", // Arabic-Indic digit zero
  "\u0661",
  "\u0669",
  "\u06f0", // extended Arabic-Indic digits
  "\u06f9",
  "\u0710", // Syriac
  "\u0780", // Thaana
  "\u07ca", // NKo
  "\ufb1d", // Hebrew presentation form
  "\ufe70", // Arabic presentation form
  "\u{10800}", // Cypriot (RTL)
  "\u{1e900}", // Adlam
];

/** U+FFFC, unassigned code points and runs of plain spaces (known finding A2). */
export const OPAQUE_POOL: readonly string[] = [
  "\ufffc", // object replacement character
  "\u0378", // unassigned
  "\u0380",
  "\u08b5",
  "\u{2fa1e}",
  "\u{3134b}", // past CJK extension G (unassigned in Unicode 15)
  "\u{e0080}", // unassigned in the tags block
  "\u{1fbfa}",
  "  ",
  "        ",
];

/** Ordinary text, Latin, case-folding traps and astral symbols. */
export const PLAIN_POOL: readonly string[] = [
  "a",
  "A",
  "z",
  "0",
  "9",
  " ",
  '"',
  "\\",
  "/",
  "<",
  "&",
  "\u00e9",
  "e\u0301",
  "\u212a", // Kelvin sign
  "k",
  "K",
  "\u017f", // long s
  "s",
  "\u00df",
  "\u1e9e",
  "\u03c3",
  "\u03c2",
  "\u03a3",
  "\u0130",
  "\u0131",
  "\u4e2d",
  "\u{1f600}",
  "\u{1f468}\u200d\u{1f469}", // ZWJ sequence
  "\u0430", // Cyrillic a
];

/** Noncharacters: refused by the reader, in raw UTF-8 and as escapes. */
export const NONCHARACTERS: readonly number[] = [
  0xfdd0, 0xfdef, 0xfffe, 0xffff, 0x1fffe, 0x1ffff, 0x2fffe, 0xefffe, 0xeffff, 0x10fffe, 0x10ffff,
];

const pick = <T>(pool: readonly T[]): fc.Arbitrary<T> => fc.constantFrom(...pool);

/** One piece of text: mostly adversarial characters, sometimes arbitrary well-formed ones. */
export const charArb: fc.Arbitrary<string> = fc.oneof(
  { weight: 4, arbitrary: pick(INVISIBLE_POOL) },
  { weight: 2, arbitrary: pick(BIDI_POOL) },
  { weight: 2, arbitrary: pick(OPAQUE_POOL) },
  { weight: 4, arbitrary: pick(PLAIN_POOL) },
  { weight: 2, arbitrary: fc.string({ unit: "grapheme", maxLength: 2 }) },
  { weight: 1, arbitrary: fc.string({ unit: "binary", maxLength: 2 }) },
);

/** A well-formed string (no lone surrogate) built from the pools. */
export const textArb: fc.Arbitrary<string> = fc
  .array(charArb, { maxLength: 8 })
  .map((parts) => parts.join(""))
  .filter(isWellFormed);

/** A string as a JSON string literal, spelled in one of several equivalent ways. */
export function jsonStringLiteral(s: string, style: number): string {
  let out = '"';
  for (const ch of s) {
    const cp = ch.codePointAt(0) as number;
    const units = ch.length === 2 ? [ch.charCodeAt(0), ch.charCodeAt(1)] : [cp];
    const esc = units.map((u) => `\\u${u.toString(16).padStart(4, "0")}`);
    if (cp === 0x22) out += '\\"';
    else if (cp === 0x5c) out += "\\\\";
    else if (cp < 0x20) out += style === 3 && cp === 0x0a ? "\\n" : esc.join("");
    else if (style === 1 && cp < 0x7f) out += esc.join("").toUpperCase().replace(/\\U/g, "\\u");
    else if (style === 2 && cp >= 0x7f) out += esc.join("");
    else if (style === 4 && cp === 0x2f) out += "\\/";
    else out += ch;
  }
  return `${out}"`;
}

// --- numbers ---

export const NUMBER_POOL: readonly string[] = [
  "0",
  "-0",
  "1",
  "-1",
  "00",
  "01",
  "-01",
  "1.0",
  "1.5",
  "0.0",
  "-0.0",
  "1e2",
  "1E2",
  "1e+2",
  "1e-2",
  "1E0",
  "0e0",
  "9007199254740991",
  "-9007199254740991",
  "9007199254740992",
  "-9007199254740992",
  "9007199254740993",
  "18014398509481984",
  "1000000000000000",
  "9999999999999999",
  "10000000000000000",
  "99999999999999999999",
  "123456789012345678901234567890",
  "1.7976931348623157e308",
  "5e-324",
  "-",
  "+1",
  ".5",
  "1.",
  "0x10",
  "Infinity",
  "NaN",
  "1_000",
];

const intArb = fc.oneof(
  fc.integer({ min: -1000, max: 1000 }),
  fc.maxSafeInteger(),
  fc.constantFrom(Number.MAX_SAFE_INTEGER, -Number.MAX_SAFE_INTEGER, 2 ** 31, -(2 ** 31), 2 ** 32),
);

export const numberTextArb: fc.Arbitrary<string> = fc.oneof(
  { weight: 3, arbitrary: intArb.map(String) },
  { weight: 2, arbitrary: pick(NUMBER_POOL) },
  { weight: 1, arbitrary: fc.double().map((d) => JSON.stringify(d) ?? "0") },
);

// --- names ---

export const NAME_POOL: readonly string[] = [
  "a",
  "A",
  "b",
  "amount",
  "Amount",
  "AMOUNT",
  "k",
  "K",
  "\u212a",
  "s",
  "S",
  "\u017f",
  "\u00df",
  "\u1e9e",
  "\u01c4",
  "\u01c5",
  "\u01c6",
  "\u03c3",
  "\u03a3",
  "\u03c2",
  "\u0130",
  "\u0131",
  "i",
  "I",
  "\u2126",
  "\u03c9",
  "\u00e9",
  "e\u0301",
  "",
  "1",
  "01",
  "\u{1f600}",
  "__proto__",
  "constructor",
  "toString",
  "valueOf",
  "hasOwnProperty",
  "prototype",
  "__defineGetter__",
  "\u0000",
  "\u202e",
  "\u200b",
  "\u2028",
  // Case pairs Unicode added after 15.0 (finding F1: Go 1.26's tables, the fold table's until it was
  // regenerated with Go 1.27): they tell a drift between the table and the Go toolchain.
  "\u1c89", // Cyrillic capital TJE (16.0) and its small letter
  "\u1c8a",
  "\ua7cb", // Latin capital ramshorn (16.0), small U+0264
  "\u0264",
  "\ua7dc", // Latin capital lambda with stroke (16.0), small U+019B
  "\u019b",
  "\u{10d50}", // Garay capital (16.0) and small
  "\u{10d70}",
  "\ua7ce", // Unicode 17.0 Latin additions
  "\ua7cf",
];

export const nameArb: fc.Arbitrary<string> = fc.oneof(
  { weight: 4, arbitrary: pick(NAME_POOL) },
  { weight: 1, arbitrary: textArb },
);

// --- documents ---

const WS = ["", "", "", " ", "\n", "\t", "\r\n", "  "];
const wsArb = pick(WS);

/** The text of a JSON-ish document: valid JSON most of the time, with the reader's edge cases in it. */
export const jsonTextArb: fc.Arbitrary<string> = fc.letrec<{ value: string }>((tie) => ({
  value: fc.oneof(
    { depthSize: "small", withCrossShrink: true },
    { weight: 2, arbitrary: numberTextArb },
    {
      weight: 3,
      arbitrary: fc.tuple(textArb, fc.nat(4)).map(([s, st]) => jsonStringLiteral(s, st)),
    },
    { weight: 1, arbitrary: pick(["true", "false", "null", "nul", "True", "tru"]) },
    {
      weight: 2,
      arbitrary: fc
        .tuple(fc.array(tie("value"), { maxLength: 5 }), wsArb, wsArb)
        .map(([items, a, b]) => `[${a}${items.join(`,${b}`)}${a}]`),
    },
    {
      weight: 3,
      arbitrary: fc
        .tuple(fc.array(fc.tuple(nameArb, fc.nat(4), tie("value")), { maxLength: 6 }), wsArb, wsArb)
        .map(
          ([members, a, b]) =>
            `{${a}${members.map(([n, st, v]) => `${jsonStringLiteral(n, st)}${b}:${b}${v}`).join(`,${a}`)}${a}}`,
        ),
    },
  ),
})).value;

/** Nesting at and around the reader's limit of 32 containers. */
export const deepArb: fc.Arbitrary<string> = fc
  .tuple(fc.integer({ min: 28, max: 36 }), fc.boolean(), jsonTextArb)
  .map(([depth, objects, core]) => {
    let out = core;
    for (let i = 0; i < depth; i++) out = objects && i % 2 ? `{"k${i}":${out}}` : `[${out}]`;
    return out;
  });

/** Objects whose names repeat exactly, after an escape, or under simple case folding. */
export const collisionArb: fc.Arbitrary<string> = fc
  .tuple(pick(NAME_POOL), pick(NAME_POOL), fc.nat(4), fc.nat(4), jsonTextArb, fc.nat(12))
  .map(([a, b, s1, s2, v, filler]) => {
    const fill = Array.from({ length: filler }, (_, i) => `"f${i}":${i}`);
    const members = [`${jsonStringLiteral(a, s1)}:1`, ...fill, `${jsonStringLiteral(b, s2)}:${v}`];
    return `{${members.join(",")}}`;
  });

/** Lone surrogates, noncharacters and other code points the reader refuses, raw or escaped. */
export const unicodeEdgeArb: fc.Arbitrary<string> = fc
  .tuple(
    pick([
      "\\ud800",
      "\\udfff",
      "\\ud800\\u0041",
      "\\udc00\\ud800",
      "\\ud83d\\ude00",
      "\\ud83d",
      "\\uDBFF\\uDFFF",
      "\\uD83F\\uDFFE",
      "\\ufdd0",
      "\\uFFFE",
      "\\uffff",
      "\\uFEFF",
      "\\u0000",
      "\\u001F",
      "\\u007f",
      "\\u2028",
      "\\x41",
      "\\u12",
      "\\u12G4",
      "\\'",
      "\\a",
      ...NONCHARACTERS.map((c) => String.fromCodePoint(c)),
    ]),
    textArb,
  )
  .map(
    ([edge, text]) =>
      `{"v":"${[...text].filter((c) => c >= " " && c !== '"' && c !== "\\").join("")}${edge}"}`,
  );

/** A UTF-8 document from text, with a BOM or a bad byte sequence put in now and then. */
export const RAW_BYTES: readonly (readonly number[])[] = [
  [0xef, 0xbb, 0xbf], // BOM
  [0xc0, 0xaf], // overlong
  [0xe0, 0x80, 0xaf],
  [0xed, 0xa0, 0x80], // encoded surrogate
  [0xed, 0xbf, 0xbf],
  [0xf4, 0x90, 0x80, 0x80], // above U+10FFFF
  [0xf8, 0x88, 0x80, 0x80, 0x80],
  [0x80],
  [0xbf],
  [0xc2],
  [0xe2, 0x82], // truncated
  [0xef, 0xbf, 0xbe], // U+FFFE
  [0xef, 0xbf, 0xbf], // U+FFFF
  [0xef, 0xb7, 0x90], // U+FDD0
  [0xf0, 0x9f, 0xbf, 0xbe], // U+1FFFE
  [0xf4, 0x8f, 0xbf, 0xbf], // U+10FFFF
  [0x00],
  [0x22],
  [0x5c],
  [0x7b],
  [0x5d],
  [0x2c],
];

/** Applies a few byte mutations: flip, insert an interesting sequence, delete, duplicate a slice. */
export const mutationsArb: fc.Arbitrary<readonly (readonly [number, number, number])[]> = fc.array(
  fc.tuple(fc.nat(5), fc.nat(), fc.nat()),
  { minLength: 1, maxLength: 4 },
);

export function mutate(
  bytes: Uint8Array,
  ops: readonly (readonly [number, number, number])[],
): Uint8Array {
  let b = Array.from(bytes);
  for (const [kind, x, y] of ops) {
    const at = b.length === 0 ? 0 : x % (b.length + 1);
    switch (kind) {
      case 0: // flip one bit
        if (b.length > 0) b[at % b.length] = ((b[at % b.length] as number) ^ (1 << (y % 8))) & 0xff;
        break;
      case 1: // insert an interesting sequence
        b.splice(at, 0, ...(RAW_BYTES[y % RAW_BYTES.length] as number[]));
        break;
      case 2: // delete a run
        b.splice(at, 1 + (y % 4));
        break;
      case 3: {
        // duplicate a slice
        const len = 1 + (y % 16);
        b.splice(at, 0, ...b.slice(at, at + len));
        break;
      }
      case 4: // set a byte to anything
        if (b.length > 0) b[at % b.length] = y & 0xff;
        break;
      default: // truncate
        b = b.slice(0, at);
    }
  }
  return Uint8Array.from(b);
}

/** Every kind of document the jcs properties and the differential run on, as bytes. */
export const docBytesArb: fc.Arbitrary<Uint8Array> = fc.oneof(
  { weight: 4, arbitrary: jsonTextArb.map(utf8) },
  { weight: 1, arbitrary: deepArb.map(utf8) },
  { weight: 2, arbitrary: collisionArb.map(utf8) },
  { weight: 2, arbitrary: unicodeEdgeArb.map(utf8) },
  {
    weight: 3,
    arbitrary: fc.tuple(jsonTextArb, mutationsArb).map(([t, m]) => mutate(utf8(t), m)),
  },
  { weight: 1, arbitrary: fc.uint8Array({ maxLength: 64 }) },
  {
    weight: 1,
    arbitrary: jsonTextArb.map((t) => Uint8Array.from([0xef, 0xbb, 0xbf, ...utf8(t)])),
  },
);

// --- statements ---

/** A text under the statement's rule: 1 to 128 bytes of 0x21-0x7E except quote and backslash. */
export const identifierArb: fc.Arbitrary<string> = fc.string({
  unit: fc
    .integer({ min: 0x21, max: 0x7e })
    .filter((c) => c !== 0x22 && c !== 0x5c)
    .map((c) => String.fromCharCode(c)),
  minLength: 1,
  maxLength: 128,
});

const hashArb = fc
  .uint8Array({ minLength: 32, maxLength: 32 })
  .filter((b) => b.some((x) => x !== 0));

/** A statement every field of which is valid. */
export const statementArb: fc.Arbitrary<Statement> = fc
  .record({
    deployment: identifierArb,
    host: identifierArb,
    proposal: identifierArb,
    capability: identifierArb,
    jobVersion: identifierArb,
    argsHash: hashArb,
    evidenceHash: hashArb,
    nonce: fc.uint8Array({ minLength: 16, maxLength: 64 }),
    issuedAt: fc.oneof(
      fc.integer({ min: 0, max: 4_000_000_000 }),
      fc.integer({ min: 0, max: Number.MAX_SAFE_INTEGER - 1 }),
    ),
    lifetime: fc.oneof(fc.integer({ min: 1, max: 900 }), fc.integer({ min: 1, max: 2 ** 40 })),
  })
  .map(({ lifetime, ...s }) => ({
    suite: "webauthn-es256",
    ...s,
    expiresAt: Math.min(s.issuedAt + lifetime, Number.MAX_SAFE_INTEGER),
  }))
  .filter((s) => s.expiresAt > s.issuedAt);

/** A text that breaks the statement's text rule. */
export const badIdentifierArb: fc.Arbitrary<string> = fc.oneof(
  fc.constant(""),
  fc.constantFrom(" ", '"', "\\", "\u007f", "\u00e9", "a b", "x\n", "\u0000"),
  identifierArb.map((s) => s.padEnd(129, "x")),
  fc
    .tuple(identifierArb, pick([...INVISIBLE_POOL, " ", '"', "\\", "\u00e9"]))
    .map(([s, c]) => s + c),
);

/** A valid statement that requires the one-time code: the factors suite and `["otp"]`. */
export const factorStatementArb: fc.Arbitrary<Statement> = statementArb.map((s) => ({
  ...s,
  suite: "webauthn-es256+factors",
  factors: ["otp"],
}));

/** A valid statement, with or without second factors. */
export const anyStatementArb: fc.Arbitrary<Statement> = fc.oneof(
  { weight: 2, arbitrary: statementArb },
  { weight: 1, arbitrary: factorStatementArb },
);

/** A factor list a statement or an expectation may be handed: valid, broken, or of another type. */
export const factorListArb: fc.Arbitrary<unknown> = fc.oneof(
  fc.constant(undefined),
  fc.constant(["otp"]),
  fc.constant([]),
  fc.constantFrom(["otp", "otp"], ["OTP"], ["sms"], [""], ["otp", "sms"], ["a", "otp"], ["otp "]),
  fc.array(fc.constantFrom("otp", "sms", "OTP", ""), { minLength: 0, maxLength: 6 }),
  fc.array(fc.string({ maxLength: 4 }), { maxLength: 3 }),
);

/**
 * A client data member name near one of the five names the checks read: another case, a Unicode
 * spelling that folds to it, underscores and dashes, or a character that makes it another name.
 */
export const clientDataNameArb: fc.Arbitrary<string> = fc
  .tuple(
    fc.constantFrom("type", "challenge", "origin", "crossOrigin", "topOrigin", "extra"),
    fc.array(fc.nat(6), { maxLength: 4 }),
    fc.nat(1 << 16),
  )
  .map(([name, edits, seed]) => {
    let out: string = name;
    for (const [i, edit] of edits.entries()) {
      const at = (seed + i * 7) % (out.length + 1);
      const insert = (s: string) => out.slice(0, at) + s + out.slice(at);
      switch (edit) {
        case 0:
          out = out.toUpperCase();
          break;
        case 1:
          out = out.replace(/s/, "\u017f").replace(/k/i, "\u212a");
          break;
        case 2:
          out = insert("_");
          break;
        case 3:
          out = insert("-");
          break;
        case 4:
          out = insert(["", " ", ".", "2", "\u200b", "\u0131", "\u0130"][seed % 7] as string);
          break;
        case 5:
          out = out.charAt(0).toUpperCase() + out.slice(1);
          break;
        default:
          out = out.toLowerCase();
      }
    }
    return out;
  });
