import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import {
  allows,
  Catalog,
  denies,
  emptySet,
  Grant,
  limits,
  mustRequire,
  newCatalog,
  newDenial,
  newGrant,
  newRequirement,
  newSet,
  PermissionSet,
  PermissionsError,
  parseCatalog,
  parsePermission,
  parseSet,
  Requirement,
  zeroCatalog,
  zeroRequirement,
} from "../src/index.js";

const mark = "zzmark77";

function must<T>(r: { ok: true; value: T } | { ok: false; error: PermissionsError }): T {
  if (!r.ok) throw new Error(r.error.message);
  return r.value;
}

const setOf = (doc: string): PermissionSet => must(parseSet(doc));

describe("prototype pollution", () => {
  const names = ["__proto__", "constructor", "prototype", "toString", "hasOwnProperty", "valueOf"];

  it("names that exist on every object are ordinary resources, granted only when listed", () => {
    const doc = JSON.stringify([
      { permission: "atta:a.b.selected", resources: names.slice(0, 3) },
      { permission: "atta:a.b.selected", resources: ["x"], deny: true },
    ]);
    const set = setOf(doc);
    const on = (resource: string) => must(mustRequire("atta:a.b.selected").on(resource));
    for (const name of names.slice(0, 3)) expect(allows(set, on(name))).toBe(true);
    for (const name of names.slice(3)) expect(allows(set, on(name))).toBe(false);
    expect(set.coverage("atta:a.b.selected").resources()).toEqual(names.slice(0, 3).slice().sort());
    expect(Reflect.get({}, "x")).toBeUndefined();
    expect(Object.keys(Object.prototype)).toEqual([]);
  });

  it("permission texts that look like properties are not permissions or are plain keys", () => {
    for (const text of [
      "__proto__",
      "constructor",
      "toString",
      "atta:__proto__.x",
      "atta:a.__proto__",
    ]) {
      expect(parsePermission(text).ok).toBe(false);
    }
    const set = setOf('["atta:constructor.valueof", "atta:tostring.hasownproperty"]');
    for (const text of ["constructor", "__proto__", "toString", "hasOwnProperty", "valueOf"]) {
      expect(set.can(text)).toBe(false);
      expect(set.coverage(text).extent).toBe("none");
      expect(set.denied(text).all).toBe(true);
    }
    expect(set.can("atta:constructor.valueof")).toBe(true);
  });

  it("JSON keys that shadow object members are unknown keys, never assigned", () => {
    for (const key of ["__proto__", "constructor", "prototype", "toString"]) {
      const doc = `[{"permission":"atta:a.b","${key}":{"x":1}}]`;
      const r = parseSet(doc);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.error.reason).toBe("Malformed JSON");
    }
    expect(parseCatalog('{"service":"atta","permissions":[],"__proto__":{}}').ok).toBe(false);
    expect(Reflect.get({}, "permission")).toBeUndefined();
  });

  it("a requirement on a prototype name is refused by a set that has nothing", () => {
    for (const name of names) {
      const req = newRequirement("atta:a.b.selected", name);
      if (req.ok) expect(allows(emptySet, req.value)).toBe(false);
    }
  });
});

describe("documents", () => {
  it("refuses everything that is not exactly the grammar", () => {
    const refused = [
      "",
      "{}",
      "null",
      "[null]",
      "[1]",
      "[[]]",
      '["atta:a.b",]',
      '[,"atta:a.b"]',
      "['atta:a.b']",
      '[{"permission":"atta:a.b","deny":"true"}]',
      '[{"permission":"atta:a.b","deny":1}]',
      '[{"permission":"atta:a.b","deny":null}]',
      '[{"permission":"atta:a.b","deny":True}]',
      '[{"permission":"atta:a.b","Permission":"atta:a.b"}]',
      '[{"permission":"atta:a.b","permission":"atta:a.b"}]',
      '[{"permission":"atta:a.b","\\u0070ermission":"atta:a.b"}]',
      '[{"deny":true}]',
      '[{"permission":null}]',
      '[{"permission":"atta:a.b.selected","resources":null}]',
      '[{"permission":"atta:a.b.selected","resources":"7"}]',
      '[{"permission":"atta:a.b.selected","resources":[7]}]',
      '[{"permission":"atta:a.b.selected","resources":[["7"]]}]',
      '["atta:a.b"] x',
      '["atta:a.b"]]',
      '["atta:a.b\n"]',
      '["atta:a.b\\q"]',
      '["atta:a.b\\u00"]',
      '["\\ud800"]',
      '["\\udc00"]',
      '["\\ud800x"]',
      '["\\ud800\\u0041"]',
      '[{"permission":"atta:a.b","resources":["7"],"resources":["8"]}]',
    ];
    for (const doc of refused) {
      const r = parseSet(doc);
      expect(r.ok, doc).toBe(false);
    }
  });

  it("refuses a byte order mark, invalid UTF-8 and a lone surrogate in text", () => {
    const reasonOf = (input: string | Uint8Array): string => {
      const r = parseSet(input);
      return r.ok ? "ok" : r.error.reason;
    };
    expect(reasonOf("\ufeff[]")).toBe("Malformed JSON");
    expect(reasonOf(Uint8Array.from([0xef, 0xbb, 0xbf, 0x5b, 0x5d]))).toBe("Malformed JSON");
    for (const bytes of [
      [0x5b, 0x22, 0xff, 0x22, 0x5d],
      [0x5b, 0x22, 0xc0, 0xaf, 0x22, 0x5d],
      [0x5b, 0x22, 0xed, 0xa0, 0x80, 0x22, 0x5d],
      [0x5b, 0x22, 0xf4, 0x90, 0x80, 0x80, 0x22, 0x5d],
      [0x5b, 0x22, 0xe2, 0x82, 0x22, 0x5d],
    ]) {
      expect(reasonOf(Uint8Array.from(bytes))).toBe("Malformed JSON");
    }
    expect(reasonOf('["\ud800"]')).toBe("Malformed JSON");
    expect(reasonOf('["\udc00x"]')).toBe("Malformed JSON");
    // A pair written as two escapes is fine in a string that is then an invalid permission.
    expect(parseSet('["\\ud83d\\ude00"]').ok).toBe(false);
  });

  it("never turns a lone surrogate into U+FFFD to accept it", () => {
    // A catalog description with a replacement character is valid; the lone surrogate is not.
    const valid = parseCatalog(
      '{"service":"atta","permissions":[{"name":"a.b","description":"\ufffd"}]}',
    );
    expect(valid.ok).toBe(true);
    const lone = parseCatalog(
      '{"service":"atta","permissions":[{"name":"a.b","description":"\ud800"}]}',
    );
    expect(lone.ok).toBe(false);
    if (!lone.ok) expect(lone.error.reason).toBe("Malformed JSON");
  });

  it("counts the cap in UTF-8 bytes, for text as for bytes", () => {
    const edge = `[${" ".repeat(limits.maxDocumentBytes - 2)}]`;
    expect(parseSet(edge).ok).toBe(true);
    expect(parseSet(`${edge} `).ok).toBe(false);
    const big = parseSet(`${edge} `);
    if (!big.ok) expect(big.error.reason).toBe("Too large");
    const encoder = new TextEncoder();
    expect(parseSet(encoder.encode(edge)).ok).toBe(true);
    const bigBytes = parseSet(new Uint8Array(limits.maxDocumentBytes + 1).fill(0x20));
    if (!bigBytes.ok) expect(bigBytes.error.reason).toBe("Too large");
    // 600,000 characters of two bytes each are fewer than the cap in length and more in bytes.
    const wide = `["${"\u00e9".repeat(600_000)}"]`;
    expect(wide.length).toBeLessThan(limits.maxDocumentBytes);
    const wideResult = parseSet(wide);
    expect(wideResult.ok).toBe(false);
    if (!wideResult.ok) expect(wideResult.error.reason).toBe("Too large");
    const wideCatalog = parseCatalog(wide);
    if (!wideCatalog.ok) expect(wideCatalog.error.reason).toBe("Too large");
    // The size check outranks the lone surrogate.
    const loneBig = parseSet(`${"\ud800".repeat(400_000)}`);
    if (!loneBig.ok) expect(loneBig.error.reason).toBe("Too large");
  });

  it("refuses what is not a string or bytes", () => {
    for (const input of [null, undefined, 5, {}, []]) {
      const r = parseSet(input as unknown as string);
      expect(r.ok).toBe(false);
    }
  });

  it("never normalizes: case, spaces, unicode look-alikes and NFC/NFD stay different", () => {
    for (const text of [
      "Atta:jobs.retry",
      "atta:Jobs.retry",
      " atta:jobs.retry",
      "atta:jobs.retry ",
      "atta:jobs.retry\n",
      "atta:jobs.retr\u0443",
      "atta:jobs.\uff52etry",
      "atta:jobs.retry\u212a",
      "atta:jobs.cafe\u0301",
      "atta:jobs.caf\u00e9",
      "atta:jobs.*",
      "atta:jobs.retry\u0000",
    ]) {
      expect(parsePermission(text).ok, JSON.stringify(text)).toBe(false);
    }
    const set = setOf('["atta:jobs.retry"]');
    for (const text of [
      "ATTA:JOBS.RETRY",
      "atta:jobs.retry ",
      " atta:jobs.retry",
      "atta:jobs.retry\n",
    ]) {
      expect(set.can(text)).toBe(false);
    }
    // Resources are exact text: "7", "007" and "-7" are three.
    const resources = setOf('[{"permission":"atta:a.b.selected","resources":["7"]}]');
    const req = (id: string) => must(mustRequire("atta:a.b.selected").on(id));
    expect(allows(resources, req("7"))).toBe(true);
    expect(allows(resources, req("007"))).toBe(false);
    expect(allows(resources, req("-7"))).toBe(false);
    expect(newRequirement("atta:a.b.selected", "7 ").ok).toBe(false);
    expect(newRequirement("atta:a.b.selected", "\u0663").ok).toBe(false);
    expect(newRequirement("atta:a.b.selected", "\u00e9").ok).toBe(false);
  });

  it("a denial written with another spelling of the ID does not protect it", () => {
    const set = setOf(
      '["atta:a.b.all",{"permission":"atta:a.b.selected","resources":["007"],"deny":true}]',
    );
    const on = (id: string) => must(mustRequire("atta:a.b.selected").on(id));
    expect(allows(set, on("007"))).toBe(false);
    // Exact text cuts both ways: the denial of "007" does not touch the resource called "7".
    expect(allows(set, on("7"))).toBe(true);
  });
});

describe("caps at their edges", () => {
  it("grants, resources and text caps", () => {
    const grants = (n: number) =>
      `[${Array.from({ length: n }, (_, i) => `"atta:d.p${i}"`).join(",")}]`;
    expect(parseSet(grants(limits.maxGrants)).ok).toBe(true);
    const over = parseSet(grants(limits.maxGrants + 1));
    expect(over.ok).toBe(false);
    if (!over.ok) expect(over.error.reason).toBe("Too many grants");
    const list = (n: number) =>
      `[{"permission":"atta:d.p.selected","resources":[${Array.from({ length: n }, (_, i) => `"${i}"`).join(",")}]}]`;
    expect(parseSet(list(limits.maxResources)).ok).toBe(true);
    const manyResources = parseSet(list(limits.maxResources + 1));
    if (!manyResources.ok) expect(manyResources.error.reason).toBe("Too many resources");
    expect(manyResources.ok).toBe(false);
    expect(newRequirement("atta:a.b.selected", "a".repeat(64)).ok).toBe(true);
    expect(newRequirement("atta:a.b.selected", "a".repeat(65)).ok).toBe(false);
    const segment = "a".repeat(limits.maxSegmentBytes);
    expect(parsePermission(`${segment}:${segment}.${segment}.${segment}`).ok).toBe(true);
    const tooLong = parsePermission(`${segment}:${segment}.${segment}.${segment}a`);
    expect(tooLong.ok).toBe(false);
    if (!tooLong.ok) expect(tooLong.error.reason).toBe("Too long");
  });

  it("merging cannot cross the resource cap", () => {
    const a = must(
      newGrant(
        "atta:d.p.selected",
        Array.from({ length: 1024 }, (_, i) => `${i}`),
      ),
    );
    const b = must(newGrant("atta:d.p.selected", ["extra"]));
    const r = newSet([a, b]);
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.error.reason).toBe("Too many resources");
      expect(r.error.grant).toBe(1);
    }
    expect(newSet([a, a]).ok).toBe(true);
  });
});

describe("zero and forged values", () => {
  const forged = <T extends object>(c: { prototype: T }): T => Object.create(c.prototype) as T;

  it("a forged set allows nothing and prints as an empty one", () => {
    const set = forged(PermissionSet);
    expect(allows(set, mustRequire("atta:jobs.retry"))).toBe(false);
    expect(denies(set, mustRequire("atta:jobs.retry"))).toBe(false);
    expect(allows(null as unknown as PermissionSet, mustRequire("atta:jobs.retry"))).toBe(false);
    expect(allows({} as unknown as PermissionSet, mustRequire("atta:jobs.retry"))).toBe(false);
  });

  it("a forged requirement is the zero requirement: never allowed, always denied", () => {
    const set = setOf('["atta:jobs.retry"]');
    for (const req of [forged(Requirement), null, undefined, {}, "atta:jobs.retry"]) {
      expect(allows(set, req as unknown as Requirement)).toBe(false);
      expect(denies(set, req as unknown as Requirement)).toBe(true);
    }
    expect(allows(set, zeroRequirement)).toBe(false);
    expect(denies(emptySet, zeroRequirement)).toBe(true);
    const on = zeroRequirement.on("12");
    expect(on.ok).toBe(false);
    if (!on.ok) expect([on.error.kind, on.error.reason]).toEqual(["invalid_permission", "Empty"]);
  });

  it("a forged grant is Zero grant, at its index, and a catalog refuses it too", () => {
    const grant = forged(Grant);
    const r = newSet([must(newGrant("atta:jobs.retry")), grant]);
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect([r.error.kind, r.error.reason, r.error.grant]).toEqual([
        "invalid_grant",
        "Zero grant",
        1,
      ]);
    }
    const catalog = must(
      parseCatalog('{"service":"atta","permissions":[{"name":"a.b","description":"x"}]}'),
    );
    const c = catalog.check(grant);
    expect(c.ok).toBe(false);
    if (!c.ok) expect([c.error.kind, c.error.reason]).toEqual(["invalid_grant", "Zero grant"]);
  });

  it("the zero catalog refuses everything, a failed load that was ignored included", () => {
    const grant = must(newGrant("atta:jobs.retry"));
    for (const r of [
      zeroCatalog.check(grant),
      zeroCatalog.checkSet(emptySet),
      zeroCatalog.admit(emptySet),
    ]) {
      expect(r.ok).toBe(false);
      if (!r.ok) {
        expect([r.error.kind, r.error.reason]).toEqual(["invalid_catalog", "Zero catalog"]);
        expect(r.error.field).toBeUndefined();
      }
    }
    expect(zeroCatalog.service).toBe("");
    expect(zeroCatalog.permissions()).toEqual([]);
    expect(forged(Catalog)).not.toBe(zeroCatalog);
  });

  it("classes cannot be built by hand", () => {
    for (const cls of [PermissionSet, Grant, Requirement, Catalog]) {
      expect(() => new (cls as unknown as new () => unknown)()).toThrow();
    }
  });

  it("newSet and newCatalog refuse what is not a list", () => {
    expect(() => newSet("x" as unknown as Grant[])).toThrow(TypeError);
    expect(() => newCatalog("atta", "x" as unknown as [])).toThrow(TypeError);
    expect(newGrant("atta:a.b.selected", "7" as unknown as string[]).ok).toBe(false);
    expect(newGrant("atta:a.b.selected", [7 as unknown as string]).ok).toBe(false);
    expect(newRequirement("atta:a.b.selected", 7 as unknown as string).ok).toBe(false);
  });
});

describe("immutability", () => {
  const set = setOf(
    '["atta:jobs.retry","atta:a.b.own",{"permission":"atta:a.b.selected","resources":["1","2"]},{"permission":"atta:a.b.selected","resources":["9"],"deny":true}]',
  );

  it("values are frozen and take no new property", () => {
    for (const value of [
      set,
      set.grants()[0],
      set.coverage("atta:a.b.selected"),
      set.denied("atta:a.b.selected"),
    ]) {
      expect(Object.isFrozen(value)).toBe(true);
      expect(Reflect.set(value as object, "x", 1)).toBe(false);
    }
    expect(Object.isFrozen(mustRequire("atta:jobs.retry"))).toBe(true);
    expect(Object.isFrozen(parsePermission("atta:jobs.retry"))).toBe(false); // a Result, not a value
  });

  it("what an accessor returns is a copy", () => {
    const before = set.toCanonicalJSON();
    const grants = set.grants();
    grants.length = 0;
    const list = set.grants().find((g) => g.permission.scope === "selected" && !g.isDenial);
    const resources = list?.resources() ?? [];
    resources.push("hacked");
    resources[0] = "hacked";
    const coverage = set.coverage("atta:a.b.selected");
    coverage.resources().push("hacked");
    coverage.except().push("hacked");
    set.denied("atta:a.b.selected").resources().push("hacked");
    const json = set.toJSON();
    json.length = 0;
    const entry = set.toJSON().find((e) => typeof e !== "string");
    if (entry !== undefined && typeof entry !== "string") entry.resources?.slice().push("x");
    expect(set.toCanonicalJSON()).toBe(before);
    expect(set.coverage("atta:a.b.selected").resources()).toEqual(["1", "2"]);
    expect(set.coverage("atta:a.b.selected").except()).toEqual(["9"]);
    expect(set.denied("atta:a.b.selected").resources()).toEqual(["9"]);
  });

  it("a catalog keeps its own copies", () => {
    const scopes = ["all", "selected"];
    const definition = { name: "a.b", description: "x", scopes };
    const catalog = must(newCatalog("atta", [definition]));
    scopes.push("own");
    definition.name = "changed";
    const got = catalog.permissions();
    expect(got).toEqual([{ name: "a.b", description: "x", scopes: ["all", "selected"] }]);
    got[0]?.scopes && (got[0].scopes as string[]).push("own");
    expect(catalog.permissions()[0]?.scopes).toEqual(["all", "selected"]);
    const grant = must(newGrant("atta:a.b.own"));
    expect(catalog.check(grant).ok).toBe(false);
  });

  it("a grant keeps its own copy of the resources it was given", () => {
    const given = ["b", "a"];
    const grant = must(newGrant("atta:a.b.selected", given));
    given.push("c");
    given[0] = "z";
    expect(grant.resources()).toEqual(["a", "b"]);
  });

  it("an ownership told to a requirement never carries to the next resource", () => {
    const base = mustRequire("atta:a.b.selected");
    expect(base.owned(true).isOwned).toBe(false);
    const onOne = must(base.on("1")).owned(true);
    expect(onOne.isOwned).toBe(true);
    expect(must(onOne.on("2")).isOwned).toBe(false);
    expect(base.owned(false)).toBe(base);
  });
});

describe("what an error and a value print", () => {
  const set = setOf(
    `["atta:jobs.retry",{"permission":"atta:a.b.selected","resources":["${mark}","other"]},{"permission":"atta:a.b.selected","resources":["${mark}"],"deny":true}]`,
  );
  const onMark = must(mustRequire("atta:a.b.selected").on(mark)).owned(true);

  it("never includes a resource ID, through toString, inspect, template literals or JSON of the rest", () => {
    const values: unknown[] = [
      set.grants(),
      set.grants()[1],
      set.coverage("atta:a.b.selected"),
      set.denied("atta:a.b.selected"),
      onMark,
    ];
    for (const value of values) {
      for (const text of [
        inspect(value, { depth: 5 }),
        `${value}`,
        JSON.stringify(value),
        String(value),
      ]) {
        expect(text).not.toContain(mark);
      }
    }
    // The set's own document is the one place its IDs are written, by design (as Go's MarshalJSON).
    expect(JSON.stringify(set)).toContain(mark);
    expect(inspect(set)).not.toContain(mark);
    expect(`${set}`).not.toContain(mark);
  });

  it("prints counts like the Go twin", () => {
    expect(set.toString()).toBe("permissions.Set{grants: 2, denials: 1}");
    expect(emptySet.toString()).toBe("permissions.Set{grants: 0}");
    expect(String(onMark)).toBe(
      "permissions.Requirement{atta:a.b.selected, on one resource, owned}",
    );
    expect(String(zeroRequirement)).toBe("permissions.Requirement{}");
    expect(inspect(set.coverage("atta:a.b.selected"))).toBe(
      "permissions.Coverage{some, resources: 1}",
    );
    expect(String(set.denied("atta:a.b.selected"))).toBe("permissions.Denied{resources: 1}");
    expect(String(must(newDenial("atta:a.b.selected", [mark, "other"])))).toBe(
      "permissions.Grant{deny atta:a.b.selected, resources: 2}",
    );
    expect(String(must(newGrant("atta:jobs.retry")))).toBe("permissions.Grant{atta:jobs.retry}");
  });

  it("errors never carry the refused text or a resource", () => {
    const attempts = [
      parseSet(`["atta:${mark}.*"]`),
      parseSet(`[{"permission":"atta:a.b.selected","resources":["${mark}","bad id"]}]`),
      parseSet(`[{"permission":"atta:a.b.all","resources":["${mark}"]}]`),
      parseSet(`[{"permission":"atta:a.b.own","resources":["${mark}"],"deny":true}]`),
      parseSet(`["${mark}":]`),
      parseCatalog(`{"service":"${mark}!","permissions":[]}`),
      parseCatalog(`{"service":"atta","permissions":[{"name":"${mark}","description":"x"}]}`),
      newRequirement(`atta:${mark}`, "x"),
      newRequirement("atta:a.b.selected", `${mark} bad`),
      newGrant(`atta:${mark}.a.b.c`),
      newGrant("atta:a.b.selected", [`${mark}/`]),
    ];
    for (const r of attempts) {
      expect(r.ok).toBe(false);
      if (r.ok) continue;
      expect(r.error.message).not.toContain(mark);
      expect(JSON.stringify(r.error)).not.toContain(mark);
      for (const value of [r.error.permission, r.error.field, r.error.definition, r.error.reason]) {
        expect(value ?? "").not.toContain(mark);
      }
    }
    const catalog = must(
      parseCatalog('{"service":"atta","permissions":[{"name":"a.b","description":"x"}]}'),
    );
    const refused = catalog.check(must(newGrant(`atta:a.${mark}`)));
    expect(refused.ok).toBe(false);
  });

  it("an error's message is the text of the Go fault", () => {
    const r = parsePermission("atta:jobs.*");
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.error.message).toBe("91801 Invalid permission reason=Invalid character");
      expect(r.error).toBeInstanceOf(PermissionsError);
      expect(r.error).toBeInstanceOf(Error);
      expect(r.error.code).toBe(91801);
    }
    const s = parseSet('["atta:a.b.selected"]');
    if (!s.ok) {
      expect(s.error.message).toBe(
        "91802 Invalid grant permission=atta:a.b.selected reason=No resources grant=0",
      );
    }
  });
});
