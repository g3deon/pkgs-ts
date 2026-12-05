// Blind tests: parseSet, its order of failures, its strictness and the canonical document.
// Contract: design spec "JSON" (ParseSet steps 1-4, MarshalJSON); README "JSON"; types/json.d.ts parseSet
// doc comment; ERRORS 91803.

import {
  limits,
  newDenial,
  newGrant,
  newSet,
  type PermissionSet,
  type PermissionsError,
  parseSet,
  type Result,
} from "@g3deon/permissions";
import { describe, expect, it } from "vitest";

function must<T>(r: Result<T>): T {
  if (!r.ok) throw new Error(`expected ok, got ${r.error.message}`);
  return r.value;
}
function fault<T>(r: Result<T>): PermissionsError {
  if (r.ok) throw new Error("expected a refusal");
  return r.error;
}
/** UTF-8 of a well-formed string, without relying on TextEncoder's typings. */
function utf8(s: string): Uint8Array {
  const out: number[] = [];
  for (const ch of s) {
    const c = ch.codePointAt(0) ?? 0;
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    else
      out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return Uint8Array.from(out);
}
function ids(from: number, n: number): string[] {
  return Array.from({ length: n }, (_, i) => `r${from + i}`);
}
function malformed(doc: string | Uint8Array): void {
  const e = fault(parseSet(doc));
  expect(e.kind).toBe("invalid_set");
  expect(e.code).toBe(91803);
  expect(e.reason).toBe("Malformed JSON");
  expect(e.message).toBe("91803 Invalid permission set reason=Malformed JSON");
  expect(e.grant).toBeUndefined();
}

const sel = "atta:agents.edit.selected";

describe("parseSet: accepted documents", () => {
  it("blind: strings and objects, with and without deny, from a string or UTF-8 bytes", () => {
    const doc = `["atta:jobs.retry", "atta:agents.edit.own",
      {"permission": "atta:agents.edit.selected", "resources": ["12", "7"]},
      {"permission": "atta:agents.edit.selected", "resources": ["7"], "deny": true}]`;
    const a = must(parseSet(doc));
    const b = must(parseSet(utf8(doc)));
    expect(a.size).toBe(4);
    expect(b.toCanonicalJSON()).toBe(a.toCanonicalJSON());
  });

  it("blind: JSON whitespace around every token is allowed", () => {
    expect(
      must(parseSet(' \t\r\n[ \n"atta:jobs.retry" \t, {\r"permission"\n:\t"atta:a.b"\n} ]\n '))
        .size,
    ).toBe(2);
  });

  it("blind: deny false is the same as no key", () => {
    const s = must(parseSet(`[{"permission": "atta:jobs.retry", "deny": false}]`));
    expect(s.grants()[0]?.isDenial).toBe(false);
    expect(s.toCanonicalJSON()).toBe(`["atta:jobs.retry"]`);
    expect(s.can("atta:jobs.retry")).toBe(true);
  });

  it("blind: keys and values are compared after unescaping", () => {
    const s = must(
      parseSet(String.raw`[{"\u0070ermission": "atta:jobs\u002eretry", "\u0064eny": true}]`),
    );
    expect(s.grants()[0]?.isDenial).toBe(true);
    expect(s.toCanonicalJSON()).toBe(`[{"permission":"atta:jobs.retry","deny":true}]`);
  });

  it("blind: the order of keys inside an entry does not matter", () => {
    const s = must(parseSet(`[{"deny": true, "resources": ["1"], "permission": "${sel}"}]`));
    expect(s.toCanonicalJSON()).toBe(`[{"permission":"${sel}","resources":["1"],"deny":true}]`);
  });

  it("blind: exactly 1 MiB is read; one byte more is Too large", () => {
    expect(limits.maxDocumentBytes).toBe(1048576);
    const fits = `[${" ".repeat(limits.maxDocumentBytes - 2)}]`;
    expect(must(parseSet(fits)).size).toBe(0);
    const over = `[${" ".repeat(limits.maxDocumentBytes - 1)}]`;
    const e = fault(parseSet(over));
    expect(e.reason).toBe("Too large");
    expect(e.message).toBe("91803 Invalid permission set reason=Too large");
  });
});

describe("parseSet: the order of failures", () => {
  it("blind: Too large comes before Malformed JSON", () => {
    expect(fault(parseSet(`{${" ".repeat(limits.maxDocumentBytes)}`)).reason).toBe("Too large");
  });

  it("blind: the size cap counts UTF-8 bytes, not UTF-16 units", () => {
    const doc = `["${"\u00e9".repeat(524288)}"]`; // 524292 units, 1048580 bytes
    expect(fault(parseSet(doc)).reason).toBe("Too large");
    expect(fault(parseSet(utf8(doc))).reason).toBe("Too large");
  });

  it("blind: Malformed JSON anywhere outranks Too many grants and every entry's fault", () => {
    const many = Array.from({ length: 1025 }, () => `"atta:jobs.retry"`);
    malformed(`[${many.join(",")}, 1]`);
    malformed(`["atta:jobs.*", {"permission": "atta:jobs.retry", "deny": null}]`);
    malformed(
      `[{"permission": "${sel}", "resources": [${ids(0, 1100)
        .map((x) => `"${x}"`)
        .join(",")}]}, null]`,
    );
  });

  it("blind: Too many grants (as written, repeats counted) outranks the entries", () => {
    const many = Array.from({ length: 1025 }, () => `"atta:jobs.retry"`);
    const e = fault(parseSet(`[${many.join(",")}]`));
    expect(e.reason).toBe("Too many grants");
    expect(e.message).toBe("91803 Invalid permission set reason=Too many grants");
    many[0] = `"atta:jobs.*"`;
    expect(fault(parseSet(`[${many.join(",")}]`)).reason).toBe("Too many grants");
    expect(must(parseSet(`[${many.slice(1).join(",")}]`)).size).toBe(1);
  });

  it("blind: each entry from the left, with its zero-based grant index", () => {
    const e = fault(
      parseSet(
        `["atta:jobs.retry", {"permission": "${sel}", "resources": ["12", "a b"]}, "atta:jobs.*"]`,
      ),
    );
    expect(e.kind).toBe("invalid_grant");
    expect(e.reason).toBe("Invalid resource");
    expect(e.grant).toBe(1);
    expect(e.resourceIndex).toBe(1);
    expect(e.permission).toBe(sel);
    const p = fault(parseSet(`["atta:jobs.retry", "atta:jobs.*"]`));
    expect(p.kind).toBe("invalid_permission");
    expect(p.reason).toBe("Invalid character");
    expect(p.grant).toBe(1);
    expect(p.permission).toBeUndefined();
  });

  it.each<[string, string]>([
    [`[{"permission": "atta:jobs.retry", "resources": []}]`, "Resources not allowed"],
    [`[{"permission": "atta:agents.edit.own", "resources": []}]`, "Resources not allowed"],
    [`[{"permission": "atta:agents.edit.all", "resources": ["1"]}]`, "Resources not allowed"],
    [`[{"permission": "${sel}"}]`, "No resources"],
    [`[{"permission": "${sel}", "resources": []}]`, "No resources"],
    [`["${sel}"]`, "No resources"],
    [`[{"permission": "atta:agents.edit.own", "deny": true}]`, "Own cannot be denied"],
    [
      `[{"permission": "atta:agents.edit.own", "resources": ["1"], "deny": true}]`,
      "Own cannot be denied",
    ],
    [
      `[{"permission": "atta:agents.edit.own", "resources": ["a b"], "deny": true}]`,
      "Own cannot be denied",
    ],
    [`[{"permission": "atta:jobs.retry", "resources": ["a b"]}]`, "Resources not allowed"],
  ])("blind: entry %s is refused as %s at grant 0", (doc, reason) => {
    const e = fault(parseSet(doc));
    expect(e.kind).toBe("invalid_grant");
    expect(e.reason).toBe(reason);
    expect(e.grant).toBe(0);
  });

  it("blind: the merge cap in a document names the later entry that crossed it", () => {
    const list = (xs: string[]) => xs.map((x) => `"${x}"`).join(",");
    const doc = `["atta:jobs.retry",
      {"permission": "${sel}", "resources": [${list(ids(0, 600))}]},
      {"permission": "${sel}", "resources": [${list(ids(0, 600))}], "deny": true},
      {"permission": "${sel}", "resources": [${list(ids(500, 600))}]}]`;
    const e = fault(parseSet(doc));
    expect(e.kind).toBe("invalid_grant");
    expect(e.reason).toBe("Too many resources");
    expect(e.grant).toBe(3);
  });
});

describe("parseSet: Malformed JSON", () => {
  it.each<[string, string]>([
    ["empty document", ""],
    ["only whitespace", "  "],
    ["top-level object", `{"permission": "atta:jobs.retry"}`],
    ["top-level string", `"atta:jobs.retry"`],
    ["top-level null", "null"],
    ["unclosed array", `["atta:jobs.retry"`],
    ["trailing data", `["atta:jobs.retry"] x`],
    ["two documents", "[] []"],
    ["trailing comma", `["atta:jobs.retry",]`],
    ["leading comma", `[,"atta:jobs.retry"]`],
    ["single quotes", `['atta:jobs.retry']`],
    ["number element", "[1]"],
    ["true element", "[true]"],
    ["null element", "[null]"],
    ["nested array element", `[["atta:jobs.retry"]]`],
    ["serde array form of an entry", `[["atta:jobs.retry", null, true]]`],
    ["unknown key", `[{"permission": "atta:jobs.retry", "extra": 1}]`],
    ["key in another case", `[{"Permission": "atta:jobs.retry"}]`],
    ["Deny in another case", `[{"permission": "atta:jobs.retry", "Deny": true}]`],
    ["repeated key", `[{"permission": "atta:jobs.retry", "permission": "atta:jobs.cancel"}]`],
    [
      "repeated key, same value",
      `[{"permission": "atta:jobs.retry", "permission": "atta:jobs.retry"}]`,
    ],
    [
      "repeated key through an escape",
      String.raw`[{"permission": "atta:jobs.retry", "\u0070ermission": "atta:jobs.retry"}]`,
    ],
    ["repeated deny", `[{"permission": "atta:jobs.retry", "deny": false, "deny": true}]`],
    ["missing permission", `[{"resources": ["1"]}]`],
    ["empty object", "[{}]"],
    ["null permission", `[{"permission": null}]`],
    ["number permission", `[{"permission": 1}]`],
    ["null resources", `[{"permission": "${sel}", "resources": null}]`],
    ["string resources", `[{"permission": "${sel}", "resources": "1"}]`],
    ["number resource", `[{"permission": "${sel}", "resources": [1]}]`],
    ["null resource", `[{"permission": "${sel}", "resources": ["1", null]}]`],
    ["nested resource", `[{"permission": "${sel}", "resources": [["1"]]}]`],
    ["deny null", `[{"permission": "atta:jobs.retry", "deny": null}]`],
    ["deny 1", `[{"permission": "atta:jobs.retry", "deny": 1}]`],
    ["deny 0", `[{"permission": "atta:jobs.retry", "deny": 0}]`],
    ["deny string", `[{"permission": "atta:jobs.retry", "deny": "true"}]`],
    ["deny True", `[{"permission": "atta:jobs.retry", "deny": True}]`],
    ["deny truncated", `[{"permission": "atta:jobs.retry", "deny": tru}]`],
    ["deny glued", `[{"permission": "atta:jobs.retry", "deny": truefalse}]`],
    ["deny array", `[{"permission": "atta:jobs.retry", "deny": []}]`],
    ["deny object", `[{"permission": "atta:jobs.retry", "deny": {}}]`],
    ["byte order mark", `\uFEFF["atta:jobs.retry"]`],
    ["escape of a lone high surrogate", String.raw`["\ud800"]`],
    ["escape of a lone low surrogate", String.raw`["\udc00"]`],
    ["unpaired surrogate in a JS string", `["atta:jobs.retry\uD800"]`],
    ["raw control character in a string", `["atta:jobs.retry\n"]`],
    ["unknown escape", String.raw`["atta:jobs\qretry"]`],
    ["non-JSON whitespace", `[\u00A0"atta:jobs.retry"]`],
    ["comment", `[/* x */ "atta:jobs.retry"]`],
    ["key __proto__", `[{"permission": "atta:jobs.retry", "__proto__": {"polluted": true}}]`],
    ["key constructor", `[{"permission": "atta:jobs.retry", "constructor": 1}]`],
  ])("blind: %s is Malformed JSON", (_name, doc) => {
    malformed(doc);
  });

  it.each<[string, number[]]>([
    ["invalid UTF-8 byte", [0x5b, 0x22, 0x61, 0xff, 0x22, 0x5d]],
    ["overlong encoding", [0x5b, 0x22, 0xc0, 0xae, 0x22, 0x5d]],
    ["encoded surrogate", [0x5b, 0x22, 0xed, 0xa0, 0x80, 0x22, 0x5d]],
    ["truncated sequence", [0x5b, 0x22, 0xe2, 0x82, 0x22, 0x5d]],
    ["byte order mark", [0xef, 0xbb, 0xbf, 0x5b, 0x5d]],
  ])("blind: bytes with %s are Malformed JSON", (_name, bytes) => {
    malformed(Uint8Array.from(bytes));
  });

  it("blind: an escaped valid surrogate pair is structure, then the text's own fault", () => {
    const e = fault(parseSet(String.raw`["atta:jobs.retry\ud83d\ude00"]`));
    expect(e.kind).toBe("invalid_permission");
    expect(e.reason).toBe("Invalid character");
    expect(e.grant).toBe(0);
    // an escaped control character is structure too, and then Invalid character
    expect(fault(parseSet(String.raw`["atta:jobs.retry\n"]`)).reason).toBe("Invalid character");
  });
});

describe("canonical document", () => {
  const doc = `[{"permission": "${sel}", "resources": ["7", "12", "7"], "deny": true},
    "atta:jobs.retry",
    {"permission": "${sel}", "resources": ["12"]},
    "atta:agents.edit.own",
    {"permission": "atta:billing.view.all", "deny": true},
    {"permission": "atta:jobs.retry", "deny": false}]`;
  const canonical =
    `["atta:agents.edit.own",{"permission":"${sel}","resources":["12"]},` +
    `{"permission":"${sel}","resources":["12","7"],"deny":true},` +
    `{"permission":"atta:billing.view.all","deny":true},"atta:jobs.retry"]`;

  it("blind: sorted bytewise, grant before denial, plain strings, keys in order, no whitespace", () => {
    const s = must(parseSet(doc));
    expect(s.size).toBe(5);
    expect(s.toCanonicalJSON()).toBe(canonical);
    expect(JSON.stringify(s)).toBe(canonical);
  });

  it("blind: the canonical document is a fixed point of parseSet", () => {
    const s = must(parseSet(canonical));
    expect(s.toCanonicalJSON()).toBe(canonical);
    expect(must(parseSet(utf8(s.toCanonicalJSON()))).toCanonicalJSON()).toBe(canonical);
  });

  it("blind: toJSON gives the entries as values", () => {
    expect(must(parseSet(doc)).toJSON()).toEqual([
      "atta:agents.edit.own",
      { permission: sel, resources: ["12"] },
      { permission: sel, resources: ["12", "7"], deny: true },
      { permission: "atta:billing.view.all", deny: true },
      "atta:jobs.retry",
    ]);
  });

  it("blind: permission texts and resources sort by bytes, not by locale", () => {
    const s = must(
      newSet([
        must(newGrant("atta:a_b.c")),
        must(newGrant("atta:a.c")),
        must(newGrant("atta:a0.c")),
        must(newGrant("atta:z.c.selected", ["b", "B", "_", "-", "a", "0"])),
        must(newDenial("atta:a.c")),
      ]),
    );
    expect(s.toCanonicalJSON()).toBe(
      `["atta:a.c",{"permission":"atta:a.c","deny":true},"atta:a0.c","atta:a_b.c",` +
        `{"permission":"atta:z.c.selected","resources":["-","0","B","_","a","b"]}]`,
    );
    expect(s.grants().map((g) => g.permission.toString())).toEqual([
      "atta:a.c",
      "atta:a.c",
      "atta:a0.c",
      "atta:a_b.c",
      "atta:z.c.selected",
    ]);
  });

  it("blind: a set nested in a value writes its document through JSON.stringify", () => {
    const s: PermissionSet = must(parseSet(`[{"permission": "${sel}", "resources": ["42"]}]`));
    expect(JSON.stringify({ granted: s })).toBe(
      `{"granted":[{"permission":"${sel}","resources":["42"]}]}`,
    );
  });
});
