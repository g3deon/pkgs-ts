// Blind tests of the RFC 8785 canonical form, from spec/jcs-doc.go (Canonicalize), the README ("The strict
// reader and the integer policy": canonical, tree, __proto__) and RFC 8785 \u00a73.2.2.2 / \u00a73.2.3 as quoted in
// spec/2026-12-04-approvals-security-review.md \u00a78.

import { argsHash, type Result } from "@g3deon/approvals";
import {
  canonical,
  canonicalize,
  canonicalizeArgs,
  canonicalizeBytes,
  lookup,
  parse,
  quote,
} from "@g3deon/approvals/jcs";
import { describe, expect, it } from "vitest";

const LIMIT = 1 << 16;
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);

function must<T>(r: Result<T>): T {
  if (!r.ok) throw new Error(`unexpected refusal: ${r.error.message}`);
  return r.value;
}

const canon = (doc: string): string => must(canonicalize(doc, LIMIT));

describe("blind: canonical form (RFC 8785)", () => {
  it("blind: the README example \u2014 members sorted recursively, whitespace dropped, arrays kept", () => {
    expect(canon(` {"b": 2, "a": {"y": 1, "x": [true, null]}} `)).toBe(
      `{"a":{"x":[true,null],"y":1},"b":2}`,
    );
    expect(canon(`{"b":[{"d":1,"c":2},3,1],"a":{"z":{"y":0,"x":0}}}`)).toBe(
      `{"a":{"z":{"x":0,"y":0}},"b":[{"c":2,"d":1},3,1]}`,
    );
  });

  it("blind: RFC 8785 \u00a73.2.3 sorting example (string values only), by UTF-16 code units", () => {
    const doc =
      `{"\\u20ac":"Euro Sign","\\r":"Carriage Return","\\ufb33":"Hebrew Letter Dalet With Dagesh",` +
      `"1":"One","\\ud83d\\ude00":"Emoji: Grinning Face","\\u0080":"Control",` +
      `"\\u00f6":"Latin Small Letter O With Diaeresis"}`;
    const want =
      `{"\\r":"Carriage Return","1":"One","\u0080":"Control",` +
      `"\u00f6":"Latin Small Letter O With Diaeresis","\u20ac":"Euro Sign",` +
      `"\u{1F600}":"Emoji: Grinning Face","\ufb33":"Hebrew Letter Dalet With Dagesh"}`;
    expect(canon(doc)).toBe(want);
  });

  it("blind: U+1F600 sorts before U+FB33, and U+10000 before U+E000 (UTF-16 order, not code point order)", () => {
    expect(canon(`{"\ufb33":1,"\u{1F600}":2}`)).toBe(`{"\u{1F600}":2,"\ufb33":1}`);
    expect(canon(`{"\ue000":1,"\u{10000}":2}`)).toBe(`{"\u{10000}":2,"\ue000":1}`);
    // Code point order would put U+FFFD before U+10000; UTF-16 order puts the surrogate pair (D800) first.
    expect(canon(`{"\ufffd":1,"\u{10000}":2,"z":3}`)).toBe(`{"z":3,"\u{10000}":2,"\ufffd":1}`);
  });

  it("blind: strings are escaped exactly as RFC 8785 \u00a73.2.2.2, in values and in names", () => {
    const doc = `"\\u0008\\u0009\\u000A\\u000c\\u000D\\u0000\\u0001\\u001F\\u000b\\u0022\\u005C\\/\\u007F\\u00e9\\u2028\\u20AC"`;
    const want = `"\\b\\t\\n\\f\\r\\u0000\\u0001\\u001f\\u000b\\"\\\\/\u007f\u00e9\u2028\u20ac"`;
    expect(canon(doc)).toBe(want);
    expect(canon(`{"\\u000a":1,"\\u0041\\/":2}`)).toBe(`{"\\n":1,"A/":2}`);
    // quote(): the same rules, on the short-string path and on the long one (over 24 characters).
    expect(quote(`a"b\\c\u0001\u001f\b\t\n\f\r\u007f/\u2028\u00e9`)).toBe(
      `"a\\"b\\\\c\\u0001\\u001f\\b\\t\\n\\f\\r\u007f/\u2028\u00e9"`,
    );
    const long = `${"x".repeat(30)}\u0001\u007f\u2028"\\\u{1F600}\u000b`;
    expect(quote(long)).toBe(`"${"x".repeat(30)}\\u0001\u007f\u2028\\"\\\\\u{1F600}\\u000b"`);
  });

  it("blind: integers are written in decimal as read, and whitespace is dropped only between tokens", () => {
    expect(canon("[0,-1,9007199254740991,-9007199254740991,10]")).toBe(
      "[0,-1,9007199254740991,-9007199254740991,10]",
    );
    expect(canon(`\t{ "a b" :\r\n[ 1 ,\t2 ], "c":" x  " }\n`)).toBe(`{"a b":[1,2],"c":" x  "}`);
    expect(canon(`[ true , false , null , "" , {} , [] ]`)).toBe(`[true,false,null,"",{},[]]`);
  });

  it("blind: the canonical form is idempotent, a fixed point of the reader, and its bytes are its UTF-8", () => {
    const docs = [
      `{"b":2,"a":1}`,
      "[3,1,2]",
      `{"\\u00e9":"\\u2028","\u00e9 ":[{"z":null,"y":false}]}`,
      `["\\u0000\\u007f\\u001f"]`,
      `{"\\ufb33":{"\\ud83d\\ude00":[]}}`,
      "{}",
      "[]",
      `{"a":"${"long ".repeat(20)}\\u0007"}`,
    ];
    for (const doc of docs) {
      const once = canon(doc);
      expect(canon(once), doc).toBe(once);
      expect(canonical(must(parse(once, LIMIT))), doc).toBe(once);
      expect(canonical(must(parse(doc, LIMIT))), doc).toBe(once);
      expect(Array.from(must(canonicalizeBytes(doc, LIMIT))), doc).toEqual(Array.from(enc(once)));
    }
  });

  it("blind: every spelling of one value has one canonical form; a different value has another", () => {
    const a = canon(`{"a":"\\u0041","b":[1,2],"c":{"\\u0064":"\\/"}}`);
    const b = canon(` { "c" : { "d" : "/" } , "b" : [ 1 , 2 ] , "a" : "A" } `);
    expect(a).toBe(b);
    expect(canon(`{"a":"A","b":[2,1],"c":{"d":"/"}}`)).not.toBe(a);
    expect(canon(`{"a":"A ","b":[1,2],"c":{"d":"/"}}`)).not.toBe(a);
  });

  it("blind: __proto__, constructor, prototype and toString are ordinary names; Object.prototype is untouched", () => {
    const protoNames = Object.getOwnPropertyNames(Object.prototype).sort();
    const protoToString = Object.prototype.toString;
    const doc =
      `{"toString":"x","prototype":1,"constructor":{"prototype":{"polluted":true}},` +
      `"__proto__":{"polluted":true,"toString":"y"}}`;
    const v = must(parse(doc, LIMIT));
    expect(v.kind).toBe("object");
    if (v.kind !== "object") return;
    expect(v.members.map((m) => m.name)).toEqual([
      "toString",
      "prototype",
      "constructor",
      "__proto__",
    ]);
    expect(lookup(v, "__proto__")).toMatchObject({ kind: "object" });
    expect(lookup(v, "toString")).toMatchObject({ kind: "string", value: "x" });
    expect(lookup(v, "constructor")).toMatchObject({ kind: "object" });
    const want =
      `{"__proto__":{"polluted":true,"toString":"y"},"constructor":{"prototype":{"polluted":true}},` +
      `"prototype":1,"toString":"x"}`;
    expect(canon(doc)).toBe(want);
    expect(canonical(v)).toBe(want);
    expect(must(canonicalizeArgs(doc, LIMIT))).toBe(want);
    expect(argsHash(doc).ok).toBe(true);
    expect(canon(`{"__proto__":[1]}`)).toBe(`{"__proto__":[1]}`);
    expect(canon(`{"__proto__":{"__proto__":{"a":1}}}`)).toBe(
      `{"__proto__":{"__proto__":{"a":1}}}`,
    );
    // Nothing leaked into the prototype of every object.
    expect(Object.getOwnPropertyNames(Object.prototype).sort()).toEqual(protoNames);
    expect(Object.prototype.toString).toBe(protoToString);
    const plain: Record<string, unknown> = {};
    expect(plain["polluted"]).toBeUndefined();
    expect(Object.hasOwn(Object.prototype, "polluted")).toBe(false);
  });

  it("blind: a refused document has no canonical form (malformed, part json)", () => {
    for (const doc of [`{"a":1,"a":2}`, "[1.0]", `{"k":1,"\u212a":2}`]) {
      const r = canonicalize(doc, LIMIT);
      expect(r.ok, doc).toBe(false);
      if (!r.ok) {
        expect(r.error.kind).toBe("malformed");
        expect(r.error.part).toBe("json");
      }
      expect(canonicalizeBytes(doc, LIMIT).ok, doc).toBe(false);
    }
  });
});
