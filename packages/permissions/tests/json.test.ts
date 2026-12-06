import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import { parseCatalog, parsePermission, parseSet, zeroCatalog } from "../src/index.js";

describe("string escapes", () => {
  const describe1 = (escaped: string) => {
    const r = parseCatalog(
      `{"service":"atta","permissions":[{"name":"a.b","description":"${escaped}"}]}`,
    );
    return r;
  };

  it("resolves every escape of JSON in a description", () => {
    const r = describe1('a\\/b\\"c\\\\d\\u00e9\\ud83d\\ude00\\u00E9');
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.permissions()[0]?.description).toBe('a/b"c\\d\u00e9\u{1f600}\u00e9');
  });

  it("refuses an escaped control character as the description rule does, not as malformed", () => {
    for (const sequence of ["\\b", "\\f", "\\n", "\\r", "\\t", "\\u0000", "\\u007f", "\\u0085"]) {
      const r = describe1(`x${sequence}`);
      expect(r.ok, sequence).toBe(false);
      if (!r.ok)
        expect([r.error.field, r.error.reason]).toEqual(["description", "Control character"]);
    }
  });

  it("refuses an unknown escape, a short \\u and a bad hex digit", () => {
    for (const sequence of ["\\q", "\\u12", "\\u12G4", "\\", "\\x41", "\\U0041"]) {
      const r = describe1(`x${sequence}`);
      expect(r.ok, sequence).toBe(false);
      if (!r.ok) expect(r.error.reason).toBe("Malformed JSON");
    }
  });

  it("reads an escaped key like the key it spells", () => {
    expect(parseSet('[{"\\u0070ermission":"atta:a.b"}]').ok).toBe(true);
    expect(parseSet('[{"permission":"atta\\u003aa.b"}]').ok).toBe(true);
    expect(parseSet('[{"permission":"atta:a.b","\\u0064eny":true}]').ok).toBe(true);
  });

  it("accepts the four whitespace characters of JSON and no others", () => {
    expect(parseSet(' \t\r\n[ \t\r\n"atta:a.b" \t\r\n] \t\r\n').ok).toBe(true);
    for (const space of ["\u00a0", "\u000b", "\u000c", "\u2028", "\u3000", "\ufeff"]) {
      expect(parseSet(`${space}["atta:a.b"]`).ok).toBe(false);
      expect(parseSet(`["atta:a.b"]${space}`).ok).toBe(false);
    }
  });

  it("reads deny as the literal and nothing glued to it", () => {
    expect(parseSet('[{"permission":"atta:a.b","deny":true}]').ok).toBe(true);
    expect(parseSet('[{"permission":"atta:a.b","deny":false}]').ok).toBe(true);
    for (const deny of ["truex", "falsey", "tru", "TRUE", "1", '"true"', "null", "[true]"]) {
      expect(parseSet(`[{"permission":"atta:a.b","deny":${deny}}]`).ok, deny).toBe(false);
    }
  });
});

describe("printing the rest", () => {
  it("a catalog and a permission print without their contents", () => {
    const r = parseCatalog('{"service":"atta","permissions":[{"name":"a.b","description":"x"}]}');
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(String(r.value)).toBe("permissions.Catalog{service: atta, permissions: 1}");
    expect(inspect(r.value)).toBe("permissions.Catalog{service: atta, permissions: 1}");
    expect(String(zeroCatalog)).toBe("permissions.Catalog{service: , permissions: 0}");
    const p = parsePermission("atta:agents.edit.selected");
    if (p.ok) {
      expect(inspect(p.value)).toBe("Permission(atta:agents.edit.selected)");
      expect(JSON.stringify(p.value)).toBe('"atta:agents.edit.selected"');
      expect([p.value.service, p.value.name, p.value.scope]).toEqual([
        "atta",
        "agents.edit",
        "selected",
      ]);
    }
  });
});
