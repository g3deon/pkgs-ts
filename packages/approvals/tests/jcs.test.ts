import { describe, expect, it } from "vitest";
import {
  canonical,
  canonicalize,
  canonicalizeArgs,
  canonicalizeBytes,
  hasNull,
  lookup,
  MAX_DEPTH,
  MAX_INTEGER,
  parse,
} from "../src/jcs/index.js";
import { text } from "./helpers.js";

const LIMIT = 1 << 16;

function canon(doc: string): string {
  const got = canonicalize(doc, LIMIT);
  if (!got.ok) throw new Error(got.error.message);
  return got.value;
}

function reason(doc: string | Uint8Array, limit = LIMIT): string {
  const got = parse(doc, limit);
  return got.ok ? "ok" : (got.error.reason ?? got.error.message);
}

describe("canonical form (RFC 8785)", () => {
  it("sorts members by UTF-16 code units, recursively, and keeps array order", () => {
    expect(canon(`{"b":2,"a":{"y":1,"x":[true,null]}}`)).toBe(
      `{"a":{"x":[true,null],"y":1},"b":2}`,
    );
    expect(canon(`[{"b":1,"a":2},{"d":3,"c":4}]`)).toBe(`[{"a":2,"b":1},{"c":4,"d":3}]`);
    expect(canon(`["z","a",3,1]`)).toBe(`["z","a",3,1]`);
  });

  it("orders by UTF-16 units, not by code points or UTF-8 bytes (RFC 8785 section 3.2.3)", () => {
    // U+1F600 is the units D83D DE00 and sorts before U+FB33 (a BMP character above D800), though its
    // UTF-8 bytes sort after.
    expect(canon(`{"\\ufb33":1,"\\ud83d\\ude00":2}`)).toBe(`{"\u{1F600}":2,"\ufb33":1}`);
    // The RFC's own example, in the order it gives.
    const rfc = canon(
      `{"\\u20ac":"Euro Sign","\\r":"Carriage Return","\\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\\ud83d\\ude00":"Emoji: Grinning Face","\\u0080":"Control","\\u00f6":"Latin Small Letter O With Diaeresis"}`,
    );
    expect(rfc).toBe(
      `{"\\r":"Carriage Return","1":"One","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis","\u20ac":"Euro Sign","\u{1F600}":"Emoji: Grinning Face","\ufb33":"Hebrew Letter Dalet With Dagesh"}`,
    );
  });

  it("drops whitespace and keeps empty containers", () => {
    expect(canon(` { "k" : [ ] , "e" : { } , "s" : "" } `)).toBe(`{"e":{},"k":[],"s":""}`);
  });

  it("escapes strings as RFC 8785 section 3.2.2.2: five short escapes, lowercase \\u00xx, nothing else", () => {
    expect(canon(`"\\b\\t\\n\\f\\r"`)).toBe(`"\\b\\t\\n\\f\\r"`);
    expect(canon(`"\\u0000\\u001f\\u0001"`)).toBe(`"\\u0000\\u001f\\u0001"`);
    expect(canon(`"\\"\\\\"`)).toBe(`"\\"\\\\"`);
    // The slash, DEL, C1 controls, line separators and every other character stay as they are.
    expect(canon(`"\\/\\u007f\\u0080\\u2028\\u202e\\u00e9"`)).toBe(
      `"/\u007f\u0080\u2028\u202e\u00e9"`,
    );
    expect(canon(`"\\u003c\\u003e\\u0026"`)).toBe(`"<>&"`);
  });

  it("writes integers in decimal and nothing else", () => {
    expect(canon(`[0,-5,42,9007199254740991,-9007199254740991]`)).toBe(
      `[0,-5,42,9007199254740991,-9007199254740991]`,
    );
  });

  it("is idempotent and is its own canonical form", () => {
    const docs = [
      `{"b":[3,2,1],"a":{"\\u00e9":"\\ud83d\\ude00"}}`,
      `[{"z":null,"a":true}]`,
      `"\\u0007"`,
    ];
    for (const doc of docs) {
      const once = canon(doc);
      expect(canon(once)).toBe(once);
    }
  });

  it("gives the UTF-8 of the canonical text as bytes", () => {
    const bytes = canonicalizeBytes(`{"b":"\\u00e9","a":"\\ud83d\\ude00"}`, LIMIT);
    expect(bytes.ok && Array.from(bytes.value)).toEqual(
      Array.from(new TextEncoder().encode(`{"a":"\u{1F600}","b":"\u00e9"}`)),
    );
  });

  it("can be written from a tree that was read", () => {
    const parsed = parse(`{"b":1,"a":[true]}`, LIMIT);
    expect(parsed.ok && canonical(parsed.value)).toBe(`{"a":[true],"b":1}`);
  });
});

describe("the integer-only policy", () => {
  it("accepts every integer within plus or minus 2^53-1", () => {
    expect(reason("0")).toBe("ok");
    expect(reason("-1")).toBe("ok");
    expect(reason(String(MAX_INTEGER))).toBe("ok");
    expect(reason(String(-MAX_INTEGER))).toBe("ok");
  });

  it("reads 2^53-1 exactly", () => {
    const got = parse("9007199254740991", LIMIT);
    expect(got.ok && got.value.kind === "integer" && got.value.value).toBe(9007199254740991);
  });

  it("refuses what is not an integer: fraction, exponent, minus zero, leading zero", () => {
    for (const doc of [
      "1.0",
      "1.5",
      "0.5",
      "1e2",
      "1E2",
      "1e-2",
      "-0",
      "-0.0",
      "00",
      "01",
      "-01",
      "5.",
      "0e0",
    ]) {
      expect(reason(doc), doc).toBe("Not an integer");
    }
  });

  it("refuses an integer beyond 2^53-1, however long, without rounding it", () => {
    for (const doc of [
      "9007199254740992",
      "-9007199254740992",
      "9007199254740993",
      "10000000000000000",
      "99999999999999999999",
      "9223372036854775808",
      `1${"0".repeat(400)}`,
    ]) {
      expect(reason(doc), doc).toBe("Number out of range");
    }
  });

  it("refuses what is not a number's grammar at all", () => {
    for (const doc of ["-", "+1", ".5", "Infinity", "NaN", "--1"]) {
      expect(reason(doc), doc).toBe("Syntax");
    }
    // A valid integer followed by something else is that something else's problem.
    for (const doc of ["0x10", "1_000", "12abc"]) {
      expect(reason(doc), doc).toBe("Trailing text");
    }
  });
});

describe("the strict reader", () => {
  it("refuses a repeated name, in any spelling of it", () => {
    expect(reason(`{"a":1,"a":2}`)).toBe("Duplicate name");
    expect(reason(`{"a":1,"\\u0061":2}`)).toBe("Duplicate name");
  });

  it("refuses names that differ only under simple case folding", () => {
    expect(reason(`{"amount":1,"Amount":2}`)).toBe("Case-colliding name");
    expect(reason(`{"k":1,"\\u212a":2}`)).toBe("Case-colliding name"); // the Kelvin sign
    expect(reason(`{"s":1,"\\u017f":2}`)).toBe("Case-colliding name"); // the long s
    expect(reason(`{"\\u01c4":1,"\\u01c5":2}`)).toBe("Case-colliding name");
    expect(reason(`{"\\u03c3":1,"\\u03c2":2}`)).toBe("Case-colliding name"); // sigma and final sigma
    expect(reason(`{"e\\u0301":1,"\\u00e9":2}`)).toBe("ok"); // canonically equivalent is not case folding
    expect(reason(`{"a":1,"b":2}`)).toBe("ok");
  });

  it("finds a repeat in a large object, past the point it stops scanning and builds a set", () => {
    const members = Array.from({ length: 50 }, (_, i) => `"k${i}":${i}`);
    expect(reason(`{${members.join(",")}}`)).toBe("ok");
    expect(reason(`{${members.join(",")},"k25":0}`)).toBe("Duplicate name");
    expect(reason(`{${members.join(",")},"K25":0}`)).toBe("Case-colliding name");
  });

  it("allows the same name in different objects", () => {
    expect(reason(`{"a":{"a":1},"b":{"a":2}}`)).toBe("ok");
    expect(reason(`[{"a":1},{"a":2}]`)).toBe("ok");
  });

  it("nests at most 32 containers", () => {
    const nest = (depth: number, open: string, close: string, inner = "1") =>
      open.repeat(depth) + inner + close.repeat(depth);
    expect(MAX_DEPTH).toBe(32);
    expect(reason(nest(32, "[", "]"))).toBe("ok");
    expect(reason(nest(33, "[", "]"))).toBe("Too deep");
    expect(reason(nest(32, `{"a":`, "}"))).toBe("ok");
    expect(reason(nest(33, `{"a":`, "}"))).toBe("Too deep");
    expect(reason(`[${nest(31, `{"a":[`, "]}")}]`)).not.toBe("ok"); // 63 deep
  });

  it("refuses a byte order mark, as bytes and as text", () => {
    expect(reason(new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d]))).toBe("Byte order mark");
    expect(reason("\ufeff{}")).toBe("Byte order mark");
    // A U+FEFF inside a string is just a character.
    expect(reason(`"\u{feff}"`)).toBe("ok");
  });

  it("refuses invalid UTF-8 in every shape", () => {
    const cases: [string, number[]][] = [
      ["a stray continuation byte", [0x22, 0x80, 0x22]],
      ["an overlong slash", [0x22, 0xc0, 0xaf, 0x22]],
      ["an overlong two-byte form", [0x22, 0xc1, 0xbf, 0x22]],
      ["an overlong three-byte form", [0x22, 0xe0, 0x80, 0x80, 0x22]],
      ["an overlong four-byte form", [0x22, 0xf0, 0x80, 0x80, 0x80, 0x22]],
      ["an encoded surrogate", [0x22, 0xed, 0xa0, 0x80, 0x22]],
      ["a value above U+10FFFF", [0x22, 0xf4, 0x90, 0x80, 0x80, 0x22]],
      ["a leading byte above F4", [0x22, 0xf5, 0x80, 0x80, 0x80, 0x22]],
      ["0xff", [0x22, 0xff, 0x22]],
      ["a truncated two-byte form", [0x22, 0xc3, 0x22]],
      ["a truncated three-byte form", [0x22, 0xe2, 0x82, 0x22]],
      ["a truncated four-byte form", [0x22, 0xf0, 0x9f, 0x98, 0x22]],
      ["a sequence cut by the end of the document", [0x22, 0xe2, 0x82]],
    ];
    for (const [name, bytes] of cases) {
      const got = reason(new Uint8Array(bytes));
      expect(["Invalid UTF-8", "Syntax"], name).toContain(got);
      if (name !== "a sequence cut by the end of the document")
        expect(got, name).toBe("Invalid UTF-8");
    }
  });

  it("accepts every valid UTF-8 length, and a real U+FFFD", () => {
    expect(reason(text(`"\u00e9\u20ac\u{1F600}\ufffd"`))).toBe("ok");
  });

  it("refuses a lone surrogate escape in either half and in any order", () => {
    for (const doc of [
      `"\\ud800"`,
      `"\\udfff"`,
      `"\\udc00\\ud800"`,
      `"\\ud800\\u0041"`,
      `"\\ud800x"`,
      `"\\ud800\\ud800"`,
    ]) {
      expect(reason(doc), doc).toBe("Lone surrogate");
    }
    expect(reason(`"\\ud83d\\ude00"`)).toBe("ok");
    expect(reason(`"\\uD83D\\uDE00"`)).toBe("ok");
  });

  it("refuses noncharacters, raw and escaped, in values and in names", () => {
    for (const doc of [
      `"\\ufdd0"`,
      `"\\ufdef"`,
      `"\\ufffe"`,
      `"\\uffff"`,
      `"\\ud83f\\udffe"`,
      `"\\udbff\\udfff"`,
    ]) {
      expect(reason(doc), doc).toBe("Noncharacter");
    }
    expect(reason(`"\u{fdd0}"`)).toBe("Noncharacter");
    expect(reason(`"\u{10ffff}"`)).toBe("Noncharacter");
    expect(reason(`{"\\ufffe":1}`)).toBe("Noncharacter");
    expect(reason(`"\\ufdcf"`)).toBe("ok");
    expect(reason(`"\\ufdf0"`)).toBe("ok");
  });

  it("refuses an unescaped control character, and reads an escaped one", () => {
    for (const code of [0x00, 0x01, 0x09, 0x0a, 0x0d, 0x1f]) {
      expect(reason(new Uint8Array([0x22, code, 0x22])), `0x${code.toString(16)}`).toBe(
        "Control character",
      );
    }
    expect(reason(`"\\u0000"`)).toBe("ok");
    expect(reason(new Uint8Array([0x22, 0x7f, 0x22]))).toBe("ok"); // DEL is not a control of RFC 8259
  });

  it("refuses text after the value and an empty document", () => {
    expect(reason("{}x")).toBe("Trailing text");
    expect(reason("1 2")).toBe("Trailing text");
    expect(reason("{} {}")).toBe("Trailing text");
    expect(reason("")).toBe("Syntax");
    expect(reason("   ")).toBe("Syntax");
  });

  it("refuses the grammar's every misspelling", () => {
    for (const doc of [
      `[1,]`,
      `[,1]`,
      `{"a":}`,
      `{"a" 1}`,
      `{a:1}`,
      `{'a':1}`,
      `[1 2]`,
      `tru`,
      `nul`,
      `"\\q"`,
      `"\\u12"`,
      `"\\u12g4"`,
      `{"a":1,}`,
      `[`,
      `{`,
      `"abc`,
    ]) {
      expect(reason(doc), doc).toBe("Syntax");
    }
  });

  it("accepts the whitespace of RFC 8259 and no other", () => {
    expect(reason(" \t\r\n[ \t\r\n1 \t\r\n] \t\r\n")).toBe("ok");
    expect(reason("\u00a0[]")).toBe("Syntax");
    expect(reason("\u000b[]")).toBe("Syntax");
    expect(reason("\u2028[]")).toBe("Syntax");
  });

  it("checks the size limit first, whatever else is wrong with the document", () => {
    expect(reason(`[1,1,1,1,1,1,1,1]`, 16)).toBe("Too long");
    expect(reason(`[1,1,1,1,1,1,1,1]`, 17)).toBe("ok");
    expect(reason(new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d]), 4)).toBe("Too long");
    expect(reason(`{"a":`.repeat(100), 10)).toBe("Too long");
  });

  it("measures the limit in UTF-8 bytes, for text as for bytes", () => {
    // Two units, four bytes.
    expect(reason(`"\u{1F600}"`, 6)).toBe("ok");
    expect(reason(`"\u{1F600}"`, 5)).toBe("Too long");
    // One unit, three bytes.
    expect(reason(`"\u20ac"`, 5)).toBe("ok");
    expect(reason(`"\u20ac"`, 4)).toBe("Too long");
  });

  it("reads long strings across the buffer chunks, ASCII, escaped and non-ASCII", () => {
    for (const unit of ["a", "\\n", "\u00e9", "\u{1F600}", "\\u00e9"]) {
      for (const count of [1, 4095, 4096, 4097, 8200, 12000]) {
        const got = parse(`"${unit.repeat(count)}"`, 1 << 20);
        expect(got.ok, `${unit} x ${count}`).toBe(true);
        if (got.ok && got.value.kind === "string") {
          const expectedUnit = unit === "\\n" ? "\n" : unit === "\\u00e9" ? "\u00e9" : unit;
          expect(got.value.value).toBe(expectedUnit.repeat(count));
        }
      }
    }
  });

  it("reads bytes the same through a view into a larger buffer", () => {
    const outer = new Uint8Array([9, 9, ...text(`{"a":[1,"\u00e9"]}`), 9, 9]);
    const view = outer.subarray(2, outer.length - 2);
    const got = canonicalize(view, LIMIT);
    expect(got.ok && got.value).toBe(`{"a":[1,"\u00e9"]}`);
    expect(Buffer.from(text(`[1]`)) instanceof Uint8Array).toBe(true);
    expect(canonicalize(Buffer.from(text(`[1]`)), LIMIT).ok).toBe(true);
  });
});

describe("a limit or a document that is not what the type says", () => {
  it("refuses a limit that is not a non-negative integer, as a call bug and never as no limit", () => {
    for (const limit of [
      Number.NaN,
      -1,
      1.5,
      Number.POSITIVE_INFINITY,
      Number.MAX_SAFE_INTEGER + 2,
    ]) {
      const got = parse("[]", limit);
      expect(got.ok, String(limit)).toBe(false);
      if (!got.ok) {
        expect(got.error.kind).toBe("invalid_call");
        expect(got.error.argument).toBe("maxBytes");
      }
    }
    expect(parse("[]", 0).ok).toBe(false); // zero is a limit: two bytes do not fit
  });

  it("refuses a document that is neither bytes nor text", () => {
    for (const doc of [null, undefined, 1, {}, [], new Float64Array(2), new ArrayBuffer(2)]) {
      const got = parse(doc as unknown as Uint8Array, LIMIT);
      expect(got.ok).toBe(false);
      if (!got.ok) expect(got.error.argument).toBe("doc");
    }
  });

  it("refuses text with an unpaired surrogate instead of reading U+FFFD in its place", () => {
    for (const doc of [`"\ud800"`, `"\udc00"`, `["\udc00\ud800"]`, `{"a\ud800":1}`]) {
      expect(reason(doc), JSON.stringify(doc)).toBe("Invalid UTF-8");
    }
    expect(reason(`"\u{1f600}"`)).toBe("ok");
  });
});

describe("prototype pollution", () => {
  it("reads __proto__, constructor and prototype as names like any other", () => {
    const got = parse(
      `{"__proto__":{"polluted":1},"constructor":2,"prototype":3,"toString":4}`,
      LIMIT,
    );
    expect(got.ok).toBe(true);
    expect(({} as { polluted?: unknown }).polluted).toBeUndefined();
    expect(Object.getPrototypeOf({})).toBe(Object.prototype);
    expect("polluted" in Object.prototype).toBe(false);
    if (got.ok && got.value.kind === "object") {
      expect(got.value.members.map((m) => m.name)).toEqual([
        "__proto__",
        "constructor",
        "prototype",
        "toString",
      ]);
      expect(lookup(got.value, "__proto__")?.kind).toBe("object");
      expect(lookup(got.value, "hasOwnProperty")).toBeUndefined();
    }
  });

  it("keeps them in the canonical form, sorted like any other", () => {
    expect(canon(`{"b":1,"__proto__":2,"a":3}`)).toBe(`{"__proto__":2,"a":3,"b":1}`);
  });

  it("treats __proto__ spelled two ways as the repeat it is", () => {
    expect(reason(`{"__proto__":1,"__PROTO__":2}`)).toBe("Case-colliding name");
    expect(reason(`{"__proto__":1,"\\u005f_proto__":2}`)).toBe("Duplicate name");
  });
});

describe("arguments", () => {
  it("refuse null anywhere, in a value, an array or an object", () => {
    for (const doc of ["null", "[null]", `{"a":null}`, `{"a":[{"b":null}]}`]) {
      const got = canonicalizeArgs(doc, LIMIT);
      expect(got.ok, doc).toBe(false);
      if (!got.ok) {
        expect(got.error.kind).toBe("invalid_args");
        expect(got.error.reason).toBe("Null");
      }
      // The reader itself accepts null: only arguments refuse it.
      expect(parse(doc, LIMIT).ok).toBe(true);
    }
  });

  it("give the reader's reason, as invalid_args", () => {
    const got = canonicalizeArgs(`{"a":1.5}`, LIMIT);
    expect(!got.ok && got.error.message).toBe(
      "91917 The action's arguments are not acceptable JSON reason=Not an integer",
    );
  });

  it("find null with hasNull on a tree that was read", () => {
    const got = parse(`{"a":[1,{"b":null}]}`, LIMIT);
    expect(got.ok && hasNull(got.value)).toBe(true);
    const clean = parse(`{"a":[1,{"b":false}]}`, LIMIT);
    expect(clean.ok && hasNull(clean.value)).toBe(false);
  });
});

describe("lookup", () => {
  it("compares names exactly, never folded", () => {
    const got = parse(`{"name":1}`, LIMIT);
    expect(got.ok && lookup(got.value, "name")?.kind).toBe("integer");
    expect(got.ok && lookup(got.value, "NAME")).toBeUndefined();
    expect(got.ok && lookup(got.value, "name")?.kind).toBe("integer");
  });

  it("finds nothing in a value that is not an object", () => {
    const got = parse(`[1]`, LIMIT);
    expect(got.ok && lookup(got.value, "0")).toBeUndefined();
  });
});

describe("failures", () => {
  it("print as Go's faults do, with the pairs and never the document", () => {
    const got = parse(`{"secret":01}`, LIMIT);
    expect(!got.ok && got.error.message).toBe(
      "91901 The approval receipt is malformed part=json reason=Not an integer",
    );
    expect(!got.ok && got.error.message).not.toContain("secret");
    expect(!got.ok && got.error.code).toBe(91901);
  });
});
