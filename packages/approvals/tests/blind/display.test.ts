// Blind tests of what is displayed (security review M-5), from the README ("What is displayed", "Security
// considerations": show the canonical document escaped), types/display.d.ts (the classes escaped) and
// spec/2026-12-04-approvals-security-review.md M-5 and the design's residual risk 2: control, format and
// bidirectional characters escaped visibly in names and values; a person must not see one thing and sign
// another.

import {
  argsHash,
  escapeInvisible,
  evidenceHash,
  type Result,
  reviewApproval,
  type Statement,
  SUITE_WEBAUTHN_ES256,
  statementChallenge,
  statementJson,
} from "@g3deon/approvals";
import { canonicalize } from "@g3deon/approvals/jcs";
import { describe, expect, it } from "vitest";

const LIMIT = 1 << 16;
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const T = 1764699880;

function must<T>(r: Result<T>): T {
  if (!r.ok) throw new Error(`unexpected refusal: ${r.error.message}`);
  return r.value;
}

const hex4 = (unit: number): string => unit.toString(16).padStart(4, "0");
const cpName = (cp: number): string => `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;

/** The JSON escape text of every UTF-16 unit of a string (lowercase hex). */
function jsonEscapes(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) out += `\\u${hex4(s.charCodeAt(i))}`;
  return out;
}

/**
 * The canonical text of a document and its display, after checking the display's one hard property:
 * it is still JSON that the strict reader reads as the very same value (so nothing is lost, and two
 * different documents can never share a display).
 */
function shown(doc: string): { canonical: string; display: string } {
  const canonical = must(canonicalize(doc, LIMIT));
  const display = escapeInvisible(canonical);
  const back = canonicalize(display, LIMIT);
  expect(back.ok, `display of ${JSON.stringify(canonical)} is not strict JSON`).toBe(true);
  if (back.ok) expect(back.value, `display of ${JSON.stringify(canonical)}`).toBe(canonical);
  return { canonical, display };
}

/** Checks that a code point is escaped visibly in a name and in a value. */
function expectEscaped(cp: number): void {
  const ch = String.fromCodePoint(cp);
  const esc = jsonEscapes(ch);
  const { display } = shown(`{"n${esc}":"v${esc}"}`);
  expect(display.includes(ch), `${cpName(cp)} raw in display ${JSON.stringify(display)}`).toBe(
    false,
  );
  // Each UTF-16 unit as a JSON escape, case of the hex digits left open.
  const pattern = new RegExp(esc.replaceAll("\\", "\\\\"), "gi");
  expect(
    display.match(pattern)?.length ?? 0,
    `${cpName(cp)} not escaped twice in ${JSON.stringify(display)}`,
  ).toBe(2);
}

describe("blind: escapeInvisible \u2014 the classes escaped (README 'What is displayed', types/display.d.ts)", () => {
  it("blind: visible text is left exactly as it is", () => {
    for (const doc of [
      `{"amount":12345,"currency":"USD","note":"refund for order #42 (a/b) <ok> & ~!"}`,
      `{"name":"Jos\u00e9 \u00d1o\u00f1o","city":"\u4e2d\u6587","emoji":"\u{1F600}","cyr":"\u0430\u0431\u0432"}`,
      `{"a":"x y z","b":"lead","c":"trail"}`,
      `{"esc":"\\\\u202e is text, not an override","q":"\\"quoted\\""}`,
    ]) {
      const { canonical, display } = shown(doc);
      expect(display).toBe(canonical);
    }
    expect(escapeInvisible("plain ASCII text ~!@#$%^&*()")).toBe("plain ASCII text ~!@#$%^&*()");
  });

  it("blind: controls (Cc) are never shown raw \u2014 C0, DEL and C1 \u2014 in names and values", () => {
    for (let cp = 0; cp <= 0x1f; cp++) {
      const { display } = shown(
        `{"n${jsonEscapes(String.fromCharCode(cp))}":"v${jsonEscapes(String.fromCharCode(cp))}"}`,
      );
      expect(display.includes(String.fromCharCode(cp)), cpName(cp)).toBe(false);
    }
    for (const cp of [0x7f, 0x80, 0x85, 0x8d, 0x9b, 0x9f]) expectEscaped(cp);
  });

  it("blind: format characters (Cf) are escaped: bidi controls, marks, joiners, BOM, soft hyphen", () => {
    const bidi = [
      0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069, 0x200e, 0x200f,
      0x061c,
    ];
    const other = [
      0x200b, 0x200c, 0x200d, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff, 0x00ad, 0x180e,
      0xfff9, 0xfffb, 0x110bd, 0x1d173,
    ];
    for (const cp of [...bidi, ...other]) expectEscaped(cp);
  });

  it("blind: tag characters (U+E0000 block) are escaped as both UTF-16 units", () => {
    for (const cp of [0xe0001, 0xe0020, 0xe0041, 0xe0067, 0xe007f]) expectEscaped(cp);
    // A flag-like tag sequence hidden after a visible letter.
    const hidden = `a${String.fromCodePoint(0xe0067, 0xe0062, 0xe0065, 0xe006e, 0xe0067, 0xe007f)}`;
    const { display } = shown(`{"x":"${jsonEscapes(hidden)}"}`);
    expect(/[\u{E0000}-\u{E007F}]/u.test(display)).toBe(false);
  });

  it("blind: line and paragraph separators U+2028 and U+2029 are escaped", () => {
    expectEscaped(0x2028);
    expectEscaped(0x2029);
    const { canonical, display } = shown(`{"memo":"line one\u2028DELETE ALL\u2029end"}`);
    expect(canonical).toContain("\u2028"); // RFC 8785 keeps it as is
    expect(display).not.toContain("\u2028");
    expect(display).not.toContain("\u2029");
  });

  it("blind: every space other than U+0020 is escaped; runs of U+0020 are kept exactly", () => {
    for (const cp of [
      0x00a0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008,
      0x2009, 0x200a, 0x202f, 0x205f, 0x3000,
    ]) {
      expectEscaped(cp);
    }
    // A renderer that collapses runs (HTML white-space: normal) draws five spaces as one, so a run is
    // shown as escapes (A2); a single space between words stays a space.
    const one = shown(`{"to":"Ana Lopez"}`).display;
    const five = shown(`{"to":"Ana     Lopez"}`).display;
    expect(one).toBe(`{"to":"Ana Lopez"}`);
    expect(five).toBe(`{"to":"Ana${"\\u0020".repeat(5)}Lopez"}`);
    // A space at the edge of a value or of a name is escaped too.
    expect(shown(`{" a":" b "}`).display).toBe(`{"\\u0020a":"\\u0020b\\u0020"}`);
    // A value padded with no-break spaces to push the real text off screen is visibly padded.
    const padded = shown(`{"to":"Ana${"\u00a0".repeat(40)}(and 500 others)"}`).display;
    expect(padded).not.toContain("\u00a0");
  });

  it("blind: private-use, default-ignorable, variation selectors, Hangul fillers and the blank Braille cell are escaped", () => {
    const privateUse = [0xe000, 0xf8ff, 0xf0000, 0xffffd, 0x100000, 0x10fffd];
    const ignorable = [
      0x034f, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x3164, 0xffa0, 0xfe00, 0xfe0f, 0xe0100, 0xe01ef,
      0x1bca0,
    ];
    for (const cp of [...privateUse, ...ignorable, 0x2800]) expectEscaped(cp);
  });

  it("blind: U+FFFC (object replacement character) is escaped", () => {
    // ambiguity: U+FFFC is So, not one of the documented classes; it is drawn as a box by some renderers
    // and replaced by an embedded object (or nothing) by others. Stricter reading of M-5: escape it.
    expectEscaped(0xfffc);
  });
});

describe("blind: the display is unambiguous (M-5: never see one thing and sign another)", () => {
  it("blind: an escape in the display never collides with a backslash typed in the text", () => {
    const real = shown(`{"a":"\\u200b"}`); // the value is one ZERO WIDTH SPACE
    const typed = shown(`{"a":"\\\\u200b"}`); // the value is the six characters \u200b
    expect(real.display).not.toBe(typed.display);
    expect(typed.display).toBe(typed.canonical);
    expect(typed.display).toBe(`{"a":"\\\\u200b"}`);
    const rlo = shown(`{"a":"\\u202e"}`);
    const rloTyped = shown(`{"a":"\\\\u202E"}`);
    expect(rlo.display).not.toBe(rloTyped.display);
  });

  it("blind: documents that differ only by an invisible character never display alike", () => {
    const docs = [
      `{"amount":1}`,
      `{"amount\u200b":1}`,
      `{"\u200bamount":1}`,
      `{"amount\u00ad":1}`,
      `{"amount":1,"amount\u200b":2}`,
      `{"amount":1,"amount\u2060":2}`,
      `{"to":"Ana"}`,
      `{"to":"Ana\u200d"}`,
      `{"to":"Ana\u2066"}`,
      `{"to":"Ana\u2067"}`,
      `{"to":"A\u00a0na"}`,
      `{"to":"A na"}`,
      `{"to":"A\u3000na"}`,
      `{"to":"Ana\ufe0f"}`,
      `{"to":"Ana\ufe0e"}`,
      `{"to":"Ana\u{E0041}"}`,
      `{"to":"Ana\u{E0042}"}`,
      `{"to":"Ana\u2028"}`,
      `{"to":"Ana\u2029"}`,
      `{"to":"Ana\u007f"}`,
    ];
    const displays = new Map<string, string>();
    for (const doc of docs) {
      const { canonical, display } = shown(doc);
      const clash = displays.get(display);
      expect(
        clash,
        `${JSON.stringify(canonical)} displays like ${JSON.stringify(clash)}`,
      ).toBeUndefined();
      displays.set(display, canonical);
    }
  });

  it("blind: a right-to-left override in a name or value cannot make the shown text read as another", () => {
    // "pay 10" followed by RLO and reversed text renders as something else when drawn raw.
    const { display } = shown(`{"amount\u202e":"01\u202d","note":"\u202egnp.exe"}`);
    expect(/[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]/.test(display)).toBe(false);
    expect(display.match(/\\u202e/gi)?.length).toBe(2);
    expect(display.match(/\\u202d/gi)?.length).toBe(1);
  });

  it("blind: review.display escapes the arguments while canonical keeps them raw and the hash is over the raw bytes", () => {
    const args = `{"note":"refund \u202e01$ ot","to\u200b":"Ana\u00a0","memo":"a\u2028b"}`;
    const evidence = enc("evidence");
    const statement: Statement = {
      suite: SUITE_WEBAUTHN_ES256,
      deployment: "mejia-prod",
      host: "host_01",
      proposal: "p_123",
      capability: "crm.payments.refund",
      argsHash: must(argsHash(args)),
      evidenceHash: evidenceHash(evidence),
      jobVersion: "7",
      nonce: new Uint8Array(16).fill(7),
      issuedAt: T,
      expiresAt: T + 120,
    };
    const r = must(
      reviewApproval(
        {
          statement: must(statementJson(statement)),
          args,
          evidence,
          challenge: must(statementChallenge(statement)),
        },
        {
          now: T,
          expect: {
            deployment: "mejia-prod",
            host: "host_01",
            proposal: "p_123",
            capability: "crm.payments.refund",
            jobVersion: "7",
          },
        },
      ),
    );
    expect(r.canonical.args).toContain("\u202e");
    expect(r.canonical.args).toContain("\u200b");
    for (const ch of ["\u202e", "\u200b", "\u00a0", "\u2028"])
      expect(r.display.args.includes(ch), cpName(ch.charCodeAt(0))).toBe(false);
    expect(must(canonicalize(r.display.args, LIMIT))).toBe(r.canonical.args);
    expect(r.display.args).toBe(escapeInvisible(r.canonical.args));
    expect(r.display.statement).toBe(r.canonical.statement);
    // Escaping is for the eyes only: the hash is over the canonical (raw) text.
    expect(Array.from(must(argsHash(r.canonical.args)))).toEqual(Array.from(statement.argsHash));
    expect(Array.from(must(argsHash(r.display.args)))).toEqual(Array.from(statement.argsHash));
  });
});

// --- bidirectional reordering of JSON punctuation -----------------------------------------------------

type Bidi = "L" | "R" | "AL" | "EN" | "AN" | "ES" | "ET" | "CS" | "WS" | "ON";

/** The bidi class of the few characters these tests use (UAX #9 / UnicodeData), L for other letters. */
function bidiClass(cp: number): Bidi {
  if (cp >= 0x30 && cp <= 0x39) return "EN";
  if (cp >= 0x6f0 && cp <= 0x6f9) return "EN";
  if (cp >= 0x660 && cp <= 0x669) return "AN";
  if (cp === 0x2b || cp === 0x2d) return "ES";
  if (cp === 0x23 || cp === 0x24 || cp === 0x25) return "ET";
  if (cp === 0x2c || cp === 0x2e || cp === 0x2f || cp === 0x3a) return "CS";
  if (cp === 0x20) return "WS";
  if (cp >= 0x590 && cp <= 0x5ff) return "R";
  if (cp >= 0xfb1d && cp <= 0xfb4f) return "R";
  if (cp >= 0x600 && cp <= 0x6ff) return "AL";
  if (cp >= 0xfb50 && cp <= 0xfdff) return "AL";
  if ((cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a) || cp > 0x7f) return "L";
  return "ON";
}

/**
 * Resolved embedding levels in a left-to-right paragraph, by UAX #9 rules W2\u2013W7, N1\u2013N2 and I1, for text
 * without explicit embeddings, isolates or non-spacing marks (the display escapes those).
 */
function resolvedLevels(text: string): number[] {
  const t: Bidi[] = Array.from(text, (c) => bidiClass(c.codePointAt(0) ?? 0));
  const n = t.length;
  let strong: Bidi = "L";
  for (let i = 0; i < n; i++) {
    const c = t[i];
    if (c === "L" || c === "R" || c === "AL") strong = c;
    else if (c === "EN" && strong === "AL") t[i] = "AN"; // W2
  }
  for (let i = 0; i < n; i++) if (t[i] === "AL") t[i] = "R"; // W3
  for (let i = 1; i + 1 < n; i++) {
    const p = t[i - 1];
    const c = t[i];
    const x = t[i + 1];
    if ((c === "ES" || c === "CS") && p === "EN" && x === "EN")
      t[i] = "EN"; // W4
    else if (c === "CS" && p === "AN" && x === "AN") t[i] = "AN";
  }
  for (let i = 0; i < n; i++) {
    if (t[i] !== "ET") continue;
    let j = i;
    while (j < n && t[j] === "ET") j++;
    if ((i > 0 && t[i - 1] === "EN") || (j < n && t[j] === "EN"))
      for (let k = i; k < j; k++) t[k] = "EN"; // W5
    i = j - 1;
  }
  for (let i = 0; i < n; i++) if (t[i] === "ES" || t[i] === "ET" || t[i] === "CS") t[i] = "ON"; // W6
  strong = "L";
  for (let i = 0; i < n; i++) {
    const c = t[i];
    if (c === "L" || c === "R") strong = c;
    else if (c === "EN" && strong === "L") t[i] = "L"; // W7
  }
  const dir = (c: Bidi | undefined): "L" | "R" => (c === "L" || c === undefined ? "L" : "R");
  for (let i = 0; i < n; i++) {
    if (t[i] !== "ON" && t[i] !== "WS") continue;
    let j = i;
    while (j < n && (t[j] === "ON" || t[j] === "WS")) j++;
    const before = i === 0 ? "L" : dir(t[i - 1]);
    const after = j === n ? "L" : dir(t[j]);
    const resolved: Bidi = before === after ? before : "L"; // N1, else N2 (embedding level 0)
    for (let k = i; k < j; k++) t[k] = resolved;
    i = j - 1;
  }
  return t.map((c) => (c === "L" ? 0 : c === "R" ? 1 : 2)); // I1
}

/** Whether some JSON punctuation outside string contents would be drawn out of its logical place. */
function punctuationReordered(display: string): boolean {
  const chars = Array.from(display);
  const levels = resolvedLevels(display);
  let inString = false;
  let escaped = false;
  for (let i = 0; i < chars.length; i++) {
    const c = chars[i];
    let structural = false;
    if (inString) {
      if (escaped) escaped = false;
      else if (c === "\\") escaped = true;
      else if (c === '"') {
        inString = false;
        structural = true;
      }
    } else {
      structural = true;
      if (c === '"') inString = true;
    }
    if (structural && (levels[i] ?? 0) !== 0) return true;
  }
  return false;
}

describe("blind: right-to-left letters next to digits and JSON punctuation (M-5, stricter reading)", () => {
  it("blind: (oracle self-check) the bidi oracle flags only text whose punctuation would be reordered", () => {
    expect(punctuationReordered(`["\u05d0",1]`)).toBe(true); // drawn as ["1,"\u05d0]
    expect(punctuationReordered(`{"\u05d0":1}`)).toBe(true); // drawn as {"1:"\u05d0}
    expect(punctuationReordered(`["\u0627","\u0661"]`)).toBe(true);
    expect(punctuationReordered(`{"a":"\u05d0","b":"\u05d1"}`)).toBe(false);
    expect(punctuationReordered(`{"amount":100,"to":"\u05d0\u05d1\u05d2"}`)).toBe(false);
    expect(punctuationReordered(`{"a":"x","b":1}`)).toBe(false);
    expect(punctuationReordered(`["\\u05d0",1]`)).toBe(false); // an escaped letter is weak no more
  });

  // ambiguity: the README escapes invisible characters only and says lookalikes are out of reach; it does
  // not say what happens to visible right-to-left letters, which the Unicode bidi algorithm reorders together
  // with adjacent digits and JSON punctuation (`["\u05d0",1]` is drawn as `["1,"\u05d0]`, `{"\u05d0":1}` as `{"1:"\u05d0}`). The
  // security review's M-5 asks that a person never see one thing and sign another, so the stricter reading
  // is that the display keeps every JSON token outside string contents in its logical place.
  it("blind: Hebrew letters next to digits and JSON punctuation cannot reorder the shown document", () => {
    for (const doc of [
      `{"\u05d0":1}`,
      `["\u05d0",1]`,
      `{"to":["\u05d0\u05d1",100,"\u05d2"]}`,
      `{"\u05e1\u05db\u05d5\u05dd":500,"\u05dc":"\u05d1"}`,
    ]) {
      const { display } = shown(doc);
      expect(punctuationReordered(display), `display ${JSON.stringify(display)}`).toBe(false);
    }
  });

  it("blind: Arabic letters next to Arabic-Indic or ASCII digits cannot reorder the shown document", () => {
    for (const doc of [
      `["\u0627","\u0661"]`,
      `{"\u0628":"\u0662\u0663"}`,
      `{"\u0645\u0628\u0644\u063a":250}`,
      `["\u0627",7,"\u0628"]`,
    ]) {
      const { display } = shown(doc);
      expect(punctuationReordered(display), `display ${JSON.stringify(display)}`).toBe(false);
    }
  });
});
