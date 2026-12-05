// Blind tests of the strict reader, written from spec/jcs-doc.go (the closed list of reasons) and the
// README ("The strict reader and the integer policy", "Errors"). Public entry points only.

import { ApprovalsError, type Result, jcs as rootJcs } from "@g3deon/approvals";
import {
  canonicalize,
  canonicalizeArgs,
  hasNull,
  lookup,
  MAX_DEPTH,
  MAX_INTEGER,
  parse,
} from "@g3deon/approvals/jcs";
import { describe, expect, it } from "vitest";

const LIMIT = 1 << 16;

/** A string between two quote bytes, as raw bytes. */
function quoted(...inner: number[]): Uint8Array {
  return new Uint8Array([0x22, ...inner, 0x22]);
}

function show(doc: string | Uint8Array): string {
  if (typeof doc !== "string") {
    return `bytes ${Array.from(doc, (b) => b.toString(16).padStart(2, "0")).join(" ")}`;
  }
  return doc.length > 80 ? `${JSON.stringify(doc.slice(0, 80))}...` : JSON.stringify(doc);
}

/** The reason a document is refused with ("accepted" if it is not), after checking the refusal's shape. */
function reasonOf(doc: string | Uint8Array, maxBytes: number = LIMIT): string {
  const r = parse(doc, maxBytes);
  if (r.ok) return "accepted";
  const e = r.error;
  expect(e, show(doc)).toBeInstanceOf(ApprovalsError);
  expect(e.code, show(doc)).toBe(91901);
  expect(e.kind, show(doc)).toBe("malformed");
  expect(e.part, show(doc)).toBe("json");
  expect(e.message, show(doc)).toBe(
    `91901 The approval receipt is malformed part=json reason=${String(e.reason)}`,
  );
  return e.reason ?? "<no reason>";
}

function expectAll(
  docs: readonly (string | Uint8Array)[],
  reason: string,
  maxBytes: number = LIMIT,
): void {
  for (const doc of docs) expect(reasonOf(doc, maxBytes), show(doc)).toBe(reason);
}

/** The JSON escape text (backslash-u, lowercase hex) of every UTF-16 unit of a code point. */
function escapeText(cp: number): string {
  const s = String.fromCodePoint(cp);
  let out = "";
  for (let i = 0; i < s.length; i++) out += `\\u${s.charCodeAt(i).toString(16).padStart(4, "0")}`;
  return out;
}

function must<T>(r: Result<T>): T {
  if (!r.ok) throw new Error(`unexpected refusal: ${r.error.message}`);
  return r.value;
}

describe("blind: strict reader \u2014 error shape and the size limit", () => {
  it("blind: a refusal is 91901 malformed, part json, with the Go message and no unrelated pair", () => {
    const r = parse(`{"amount":1,"Amount":2}`, LIMIT);
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.error).toBeInstanceOf(ApprovalsError);
    expect(r.error).toBeInstanceOf(Error);
    expect(r.error.message).toBe(
      "91901 The approval receipt is malformed part=json reason=Case-colliding name",
    );
    expect(r.error.field).toBeUndefined();
    expect(r.error.check).toBeUndefined();
    expect(r.error.argument).toBeUndefined();
    expect(r.error.setting).toBeUndefined();
  });

  it("blind: Too long is checked before every other reason", () => {
    expect(reasonOf("\ufeff{}", 4)).toBe("Too long"); // a BOM would otherwise be the reason
    expect(reasonOf(quoted(0xff, 0xfe), 3)).toBe("Too long"); // invalid UTF-8 otherwise
    expect(reasonOf("[".repeat(40) + "]".repeat(40), 79)).toBe("Too long"); // Too deep otherwise
    expect(reasonOf("{", 0)).toBe("Too long"); // Syntax otherwise
    expect(reasonOf(`{"a":1.5}`, 8)).toBe("Too long"); // Not an integer otherwise
    expect(reasonOf(`{"a":1,"a":2}`, 12)).toBe("Too long"); // Duplicate name otherwise
    expect(reasonOf(new Uint8Array([0x22, 0x00, 0x22]), 2)).toBe("Too long"); // Control character otherwise
  });

  it("blind: the limit counts UTF-8 bytes, and a document of exactly the limit is accepted", () => {
    expect(reasonOf("{}", 2)).toBe("accepted");
    expect(reasonOf("{}", 1)).toBe("Too long");
    expect(reasonOf(`"\u00e9"`, 4)).toBe("accepted"); // 3 UTF-16 units, 4 bytes
    expect(reasonOf(`"\u00e9"`, 3)).toBe("Too long");
    expect(reasonOf(`"\u{1F600}"`, 6)).toBe("accepted"); // 4 UTF-16 units, 6 bytes
    expect(reasonOf(`"\u{1F600}"`, 5)).toBe("Too long");
    expect(reasonOf(new Uint8Array([0x7b, 0x7d]), 2)).toBe("accepted");
    // An empty document is within a limit of 0 and is then a Syntax error, not Too long.
    expect(reasonOf("", 0)).toBe("Syntax");
  });

  it("blind: a limit that is not a non-negative integer is invalid_call (91916), never 'no limit'", () => {
    for (const bad of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      const results = [parse("{}", bad), canonicalize("{}", bad), canonicalizeArgs("{}", bad)];
      for (const r of results) {
        expect(r.ok, `limit ${bad}`).toBe(false);
        if (r.ok) continue;
        expect(r.error.code).toBe(91916);
        expect(r.error.kind).toBe("invalid_call");
        expect(r.error.message.startsWith("91916 Invalid call to approvals")).toBe(true);
      }
    }
  });
});

describe("blind: strict reader \u2014 every refusal reason of the closed list", () => {
  it("blind: Byte order mark \u2014 a leading U+FEFF, as text or as bytes; U+FEFF inside a string is no BOM", () => {
    expectAll(
      ["\ufeff{}", "\ufeff[]", new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d])],
      "Byte order mark",
    );
    expect(reasonOf(`"a\ufeffb"`)).toBe("accepted");
  });

  it("blind: Syntax \u2014 broken grammar, unknown or short escapes, empty document, non-JSON whitespace", () => {
    expectAll(
      [
        "",
        " ",
        "\n",
        "{",
        "}",
        "[",
        "[1,]",
        "[,1]",
        `{"a":1,}`,
        `{"a" 1}`,
        `{"a":}`,
        "{a:1}",
        "{'a':1}",
        `{"a":1 "b":2}`,
        "[1 2]",
        `"abc`,
        `"\\x"`,
        `"\\'"`,
        `"\\u12"`,
        `"\\u12G4"`,
        `"\\U0041"`,
        "nul",
        "True",
        "NaN",
        "Infinity",
        "undefined",
        "\u000b{}",
        "\u000c{}",
        "\u00a0{}",
      ],
      "Syntax",
    );
  });

  it("blind: Trailing text \u2014 anything but the four whitespace characters after the value", () => {
    expectAll(
      ["{} x", "{}{}", "[][]", "1 2", "true false", `"a" "b"`, "[]]", "{}}", "{} ,"],
      "Trailing text",
    );
    expect(reasonOf("{} \t\r\n")).toBe("accepted");
    expect(reasonOf(` \t\n\r{ "a" :\t[ 1 ,\n2 ] }\r\n`)).toBe("accepted");
  });

  it("blind: Invalid UTF-8 \u2014 overlong forms and encoded surrogates, as raw bytes", () => {
    expectAll(
      [
        quoted(0xc0, 0x80),
        quoted(0xc0, 0xaf),
        quoted(0xc1, 0xbf),
        quoted(0xe0, 0x80, 0x80),
        quoted(0xe0, 0x9f, 0xbf),
        quoted(0xf0, 0x80, 0x80, 0x80),
        quoted(0xf0, 0x8f, 0xbf, 0xbf),
        quoted(0xed, 0xa0, 0x80), // U+D800 encoded
        quoted(0xed, 0xbf, 0xbf), // U+DFFF encoded
        quoted(0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80), // CESU-8 pair for U+1F600
      ],
      "Invalid UTF-8",
    );
  });

  it("blind: Invalid UTF-8 \u2014 above U+10FFFF, impossible bytes, stray continuations, truncations, in names", () => {
    expectAll(
      [
        quoted(0xf4, 0x90, 0x80, 0x80),
        quoted(0xf5, 0x80, 0x80, 0x80),
        quoted(0xf7, 0xbf, 0xbf, 0xbf),
        quoted(0xf8, 0x88, 0x80, 0x80, 0x80),
        quoted(0xfc, 0x84, 0x80, 0x80, 0x80, 0x80),
        quoted(0xfe),
        quoted(0xff),
        quoted(0x80),
        quoted(0xbf),
        quoted(0x61, 0x80, 0x62),
        quoted(0xc3, 0xa9, 0xa9),
        quoted(0xc3),
        quoted(0xe2, 0x82),
        quoted(0xf0, 0x9f, 0x98),
        quoted(0xe2, 0x82, 0x61),
        new Uint8Array([0x7b, 0x22, 0xc0, 0xaf, 0x22, 0x3a, 0x31, 0x7d]), // {"<overlong>":1}
        new Uint8Array([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xed, 0xa0, 0x80, 0x22, 0x7d]), // {"a":"<D800>"}
      ],
      "Invalid UTF-8",
    );
    // The valid neighbours of each boundary are accepted.
    for (const ok of [
      quoted(0xc2, 0x80),
      quoted(0xdf, 0xbf),
      quoted(0xe0, 0xa0, 0x80),
      quoted(0xed, 0x9f, 0xbf),
      quoted(0xee, 0x80, 0x80),
      quoted(0xef, 0xbf, 0xbd),
      quoted(0xf0, 0x90, 0x80, 0x80),
      quoted(0xf4, 0x8f, 0xbf, 0xbd),
    ]) {
      expect(reasonOf(ok), show(ok)).toBe("accepted");
    }
  });

  it("blind: a JS string with an unpaired surrogate is Invalid UTF-8, never read as U+FFFD", () => {
    expectAll([`"\ud800"`, `"a\udfffb"`, `{"\ud83d":1}`, `"\ude00\ud83d"`], "Invalid UTF-8");
    expect(reasonOf(`"\ud83d\ude00"`)).toBe("accepted");
    expect(reasonOf(`"\ufffd"`)).toBe("accepted");
    const args = canonicalizeArgs(`{"a":"\ud800"}`, LIMIT);
    expect(args.ok).toBe(false);
    if (!args.ok) {
      expect(args.error.kind).toBe("invalid_args");
      expect(args.error.reason).toBe("Invalid UTF-8");
    }
  });

  it("blind: Lone surrogate \u2014 an escaped half that is not part of a valid pair, incl. \\ud800\\u0041", () => {
    expectAll(
      [
        `"\\ud800"`,
        `"\\udc00"`,
        `"\\ud800\\u0041"`,
        `"\\ud800x"`,
        `"\\udc00\\ud800"`,
        `"\\ud800\\ud800"`,
        `"\\ud800\\n"`,
        `"\\uDBFF"`,
        `{"\\udfff":1}`,
      ],
      "Lone surrogate",
    );
    const pair = must(parse(`"\\ud83d\\ude00"`, LIMIT));
    expect(pair).toMatchObject({ kind: "string", value: "\u{1F600}" });
  });

  it("blind: Control character \u2014 every U+0000..U+001F unescaped, in values and names; escaped and DEL accepted", () => {
    for (let c = 0; c <= 0x1f; c++) {
      const ch = String.fromCharCode(c);
      expect(reasonOf(`"a${ch}b"`), `U+${c.toString(16)}`).toBe("Control character");
      expect(reasonOf(`{"a${ch}":1}`), `name U+${c.toString(16)}`).toBe("Control character");
    }
    expect(reasonOf(`"\\u0000\\u001f\\t\\n"`)).toBe("accepted");
    expect(reasonOf(`"\u007f"`)).toBe("accepted");
  });

  it("blind: Noncharacter \u2014 raw, in several planes, as text and as bytes, in values and names", () => {
    const nonchars = [
      0xfdd0, 0xfde7, 0xfdef, 0xfffe, 0xffff, 0x1fffe, 0x1ffff, 0x2fffe, 0x5ffff, 0xefffe, 0x10fffe,
      0x10ffff,
    ];
    for (const cp of nonchars) {
      const ch = String.fromCodePoint(cp);
      expect(reasonOf(`"x${ch}"`), `U+${cp.toString(16)}`).toBe("Noncharacter");
      expect(reasonOf(`{"${ch}":1}`), `name U+${cp.toString(16)}`).toBe("Noncharacter");
    }
    expectAll(
      [
        quoted(0xef, 0xb7, 0x90),
        quoted(0xef, 0xbf, 0xbf),
        quoted(0xf0, 0x9f, 0xbf, 0xbe),
        quoted(0xf4, 0x8f, 0xbf, 0xbf),
      ],
      "Noncharacter",
    );
  });

  it("blind: Noncharacter \u2014 escaped (incl. surrogate-pair escapes), in values and names; neighbours accepted", () => {
    const nonchars = [0xfdd0, 0xfdef, 0xfffe, 0xffff, 0x1fffe, 0x3ffff, 0x10fffe, 0x10ffff];
    for (const cp of nonchars) {
      expect(reasonOf(`"${escapeText(cp)}"`), `U+${cp.toString(16)}`).toBe("Noncharacter");
      expect(reasonOf(`{"${escapeText(cp)}":1}`), `name U+${cp.toString(16)}`).toBe("Noncharacter");
    }
    expect(reasonOf(`"\\uFFFE"`)).toBe("Noncharacter"); // upper-case hex too
    for (const cp of [0xfdcf, 0xfdf0, 0xfffc, 0xfffd, 0x1fffd, 0x10fffd]) {
      expect(reasonOf(`"${String.fromCodePoint(cp)}"`), `raw U+${cp.toString(16)}`).toBe(
        "accepted",
      );
      expect(reasonOf(`"${escapeText(cp)}"`), `escaped U+${cp.toString(16)}`).toBe("accepted");
    }
  });

  it("blind: Duplicate name \u2014 compared after unescaping, in any object", () => {
    expectAll(
      [
        `{"a":1,"a":2}`,
        `{"a":1,"a":1}`,
        `{"a":1,"\\u0061":2}`,
        `{"\\u00e9":1,"\u00e9":2}`,
        `{"\u{1F600}":1,"\\ud83d\\ude00":2}`,
        `{"x":{"a":1,"a":1}}`,
        `[{"b":1},{"a":1,"a":2}]`,
        `{"__proto__":1,"__proto__":2}`,
        `{"":1,"":2}`,
      ],
      "Duplicate name",
    );
    expect(reasonOf(`{"a":{"a":1},"b":{"a":2}}`)).toBe("accepted");
  });

  it("blind: Case-colliding name \u2014 ASCII, Kelvin sign, long s and other simple folds", () => {
    expectAll(
      [
        `{"amount":1,"Amount":2}`,
        `{"amountMinor":1,"AMOUNTMINOR":2}`,
        `{"k":1,"\u212a":2}`, // Kelvin sign, raw
        `{"K":1,"\\u212a":2}`, // Kelvin sign, escaped
        `{"kind":1,"\u212aind":2}`,
        `{"s":1,"\u017f":2}`, // long s
        `{"S":1,"\\u017f":2}`,
        `{"\u00e9":1,"\u00c9":2}`,
        `{"\u03c3":1,"\u03c2":2}`, // sigma and final sigma
        `{"\u03a3":1,"\u03c2":2}`,
        `{"\u00df":1,"\u1e9e":2}`, // sharp s and capital sharp s
        `{"__proto__":1,"__PROTO__":2}`,
        `{"constructor":1,"Constructor":2}`,
        `{"x":{"ab":1,"aB":2}}`,
      ],
      "Case-colliding name",
    );
  });

  it("blind: names that only look alike, or fold only under full folding, are accepted", () => {
    expect(reasonOf(`{"\u00df":1,"ss":2}`)).toBe("accepted"); // full folding only
    expect(reasonOf(`{"a":1,"\u0430":2}`)).toBe("accepted"); // Latin a, Cyrillic a
    expect(reasonOf(`{"amount":1,"amount\u200b":2}`)).toBe("accepted"); // a zero-width space makes another name
    expect(reasonOf(`{"a":{"A":1}}`)).toBe("accepted"); // different objects
  });

  it("blind: Not an integer \u2014 fraction, exponent, -0, leading zero (01), inside containers", () => {
    expectAll(
      [
        "[1.0]",
        `{"a":1.0}`,
        "[1.5]",
        "[0.0]",
        "[1e2]",
        "[1E2]",
        "[1e+2]",
        "[1e-2]",
        "[-0]",
        `{"a":-0}`,
        "[-0.0]",
        "[01]",
        `{"a":01}`,
        "[-01]",
        "[00]",
        "[9007199254740991.0]",
      ],
      "Not an integer",
    );
    expect(reasonOf("[0,-1,10,-10]")).toBe("accepted");
  });

  it("blind: Number out of range \u2014 beyond \u00b1(2^53\u22121); the bounds themselves are exact", () => {
    expectAll(
      [
        "[9007199254740992]",
        "[-9007199254740992]",
        "[9007199254740993]",
        "[90071992547409910]",
        "[9223372036854775808]",
        "[18446744073709551616]",
        `[1${"0".repeat(400)}]`,
        `{"a":-1${"0".repeat(30)}}`,
      ],
      "Number out of range",
    );
    expect(MAX_INTEGER).toBe(9007199254740991);
    expect(must(parse("[9007199254740991,-9007199254740991]", LIMIT))).toMatchObject({
      kind: "array",
      items: [
        { kind: "integer", value: 9007199254740991 },
        { kind: "integer", value: -9007199254740991 },
      ],
    });
  });

  it("blind: Too deep \u2014 32 containers accepted, 33 refused, for arrays, objects and a mix; no stack exhaustion", () => {
    expect(MAX_DEPTH).toBe(32);
    const arrays = (n: number): string => "[".repeat(n) + "]".repeat(n);
    const objects = (n: number): string => `{"a":`.repeat(n) + "1" + "}".repeat(n);
    const mixed = (n: number): string => {
      let open = "";
      let close = "";
      for (let i = 0; i < n; i++) {
        if (i % 2 === 0) {
          open += "[";
          close = `]${close}`;
        } else {
          open += `{"k":`;
          close = `}${close}`;
        }
      }
      return `${open}0${close}`;
    };
    expect(reasonOf(arrays(32))).toBe("accepted");
    expect(reasonOf(arrays(33))).toBe("Too deep");
    expect(reasonOf(objects(32))).toBe("accepted");
    expect(reasonOf(objects(33))).toBe("Too deep");
    expect(reasonOf(mixed(32))).toBe("accepted");
    expect(reasonOf(mixed(33))).toBe("Too deep");
    expect(reasonOf(arrays(200_000), 1 << 20)).toBe("Too deep");
  });
});

describe("blind: arguments (README: canonicalizeArgs, null refused)", () => {
  it("blind: null anywhere in arguments is invalid_args (91917) reason Null; parse itself accepts null", () => {
    for (const doc of [
      "null",
      `{"a":null}`,
      "[1,[2,[null]]]",
      `{"a":{"b":{"c":null}}}`,
      `{"note":null}`,
    ]) {
      const r = canonicalizeArgs(doc, LIMIT);
      expect(r.ok, doc).toBe(false);
      if (r.ok) continue;
      expect(r.error.code).toBe(91917);
      expect(r.error.kind).toBe("invalid_args");
      expect(r.error.reason).toBe("Null");
      expect(r.error.message).toBe(
        "91917 The action's arguments are not acceptable JSON reason=Null",
      );
    }
    const v = must(parse(`{"a":[1,{"b":null}]}`, LIMIT));
    expect(hasNull(v)).toBe(true);
    expect(hasNull(must(parse(`{"a":[1,{"b":false}]}`, LIMIT)))).toBe(false);
    expect(must(canonicalize(`{"a":null}`, LIMIT))).toBe(`{"a":null}`);
  });

  it("blind: canonicalizeArgs gives the reader's own reason as invalid_args, never malformed", () => {
    const cases: [string, number, string][] = [
      [`{"a":1.0}`, LIMIT, "Not an integer"],
      [`{"a":1,"A":2}`, LIMIT, "Case-colliding name"],
      [`{"a":1,"a":2}`, LIMIT, "Duplicate name"],
      ["{}", 1, "Too long"],
      ["\ufeff{}", LIMIT, "Byte order mark"],
      ["", LIMIT, "Syntax"],
    ];
    for (const [doc, max, reason] of cases) {
      const r = canonicalizeArgs(doc, max);
      expect(r.ok, doc).toBe(false);
      if (r.ok) continue;
      expect(r.error.kind, doc).toBe("invalid_args");
      expect(r.error.code, doc).toBe(91917);
      expect(r.error.reason, doc).toBe(reason);
    }
    expect(must(canonicalizeArgs(` {"b":1, "a":[true,"x"]} `, LIMIT))).toBe(
      `{"a":[true,"x"],"b":1}`,
    );
  });
});

describe("blind: the tree and lookups (README: tree shape, jcs.lookup)", () => {
  it("blind: an accepted document gives the documented tree, members in document order", () => {
    const v = must(parse(`{"b":[1,"x",true,false,null],"a":{}}`, LIMIT));
    expect(v).toMatchObject({
      kind: "object",
      members: [
        {
          name: "b",
          value: {
            kind: "array",
            items: [
              { kind: "integer", value: 1 },
              { kind: "string", value: "x" },
              { kind: "bool", value: true },
              { kind: "bool", value: false },
              { kind: "null" },
            ],
          },
        },
        { name: "a", value: { kind: "object", members: [] } },
      ],
    });
    // The package root's jcs namespace is the same reader.
    const viaRoot = rootJcs.parse(`{"amount":1,"Amount":2}`, LIMIT);
    expect(viaRoot.ok).toBe(false);
    if (!viaRoot.ok) expect(viaRoot.error.reason).toBe("Case-colliding name");
  });

  it("blind: lookup is exact, never folded, and never reaches a prototype", () => {
    const v = must(parse(`{"Amount":1,"\u212aind":"x"}`, LIMIT));
    expect(lookup(v, "Amount")).toMatchObject({ kind: "integer", value: 1 });
    expect(lookup(v, "amount")).toBeUndefined();
    expect(lookup(v, "AMOUNT")).toBeUndefined();
    expect(lookup(v, "kind")).toBeUndefined();
    expect(lookup(v, "\u212aind")).toMatchObject({ kind: "string", value: "x" });
    const empty = must(parse("{}", LIMIT));
    for (const name of [
      "toString",
      "__proto__",
      "constructor",
      "hasOwnProperty",
      "valueOf",
      "prototype",
    ]) {
      expect(lookup(empty, name), name).toBeUndefined();
    }
    expect(lookup(must(parse(`["Amount"]`, LIMIT)), "0")).toBeUndefined();
    expect(lookup(must(parse(`"Amount"`, LIMIT)), "Amount")).toBeUndefined();
  });

  it("blind: no refusal carries a piece of the refused document", () => {
    const secret = "s3cr3t-c0ntact-9f2c";
    const docs = [
      `{"${secret}":1.5}`,
      `{"${secret}":1,"${secret}":2}`,
      `{"${secret}":"\\ud800"}`,
      `{"${secret}":1} ${secret}`,
      `{"${secret}":9007199254740992}`,
      `{"${secret}":"\\q"}`,
    ];
    for (const doc of docs) {
      for (const r of [parse(doc, LIMIT), canonicalizeArgs(doc, LIMIT), parse(doc, 3)]) {
        expect(r.ok).toBe(false);
        if (r.ok) continue;
        const e = r.error;
        const texts = [
          e.message,
          String(e),
          e.part,
          e.reason,
          e.field,
          e.check,
          e.argument,
          e.setting,
        ];
        for (const t of texts) expect(String(t ?? "")).not.toContain(secret);
      }
    }
  });
});
