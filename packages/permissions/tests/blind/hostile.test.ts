// Blind tests: hostile JavaScript values. Prototype names as IDs and keys, arrays and objects whose
// reads change, forged instances, and inputs of the wrong type to the decision helpers.
// Contract: README "Security notes" (fails closed, prototype pollution), README "API" (values are made
// only by these functions; forged objects are empty), design spec "Sets" (every returned set marshals to
// a document parseSet accepts) and the task's own rule that nothing invalid is ever accepted.

import {
  allows,
  Catalog,
  Coverage,
  type Definition,
  Denied,
  denies,
  emptySet,
  type Grant,
  mustRequire,
  newCatalog,
  newGrant,
  newRequirement,
  newSet,
  Permission,
  PermissionSet,
  parsePermission,
  parseSet,
  Requirement,
  type Result,
} from "@g3deon/permissions";
import { describe, expect, it } from "vitest";

function must<T>(r: Result<T>): T {
  if (!r.ok) throw new Error(`expected ok, got ${r.error.message}`);
  return r.value;
}
/** True when the call threw or returned a value for which `accepted` is false. */
function closed<T>(call: () => T, accepted: (v: T) => boolean): boolean {
  try {
    return !accepted(call());
  } catch {
    return true;
  }
}
const ID = /^[A-Za-z0-9_-]{1,64}$/;
const NAME = /^[a-z][a-z0-9_]{0,30}\.[a-z][a-z0-9_]{0,30}$/;
const sel = "atta:agents.edit.selected";

describe("prototype names", () => {
  it("blind: __proto__, constructor and toString are ordinary resource IDs, granted only when listed", () => {
    const s = must(parseSet(`[{"permission": "${sel}", "resources": ["__proto__", "7"]}]`));
    const on = (id: string) => must(mustRequire(sel).on(id));
    expect(allows(s, on("__proto__"))).toBe(true);
    expect(allows(s, on("constructor"))).toBe(false);
    expect(allows(s, on("toString"))).toBe(false);
    expect(allows(s, on("hasOwnProperty"))).toBe(false);
    expect(s.coverage(sel).resources()).toEqual(["7", "__proto__"]);
    expect(s.coverage(sel).covers("constructor", false)).toBe(false);
    expect(s.denied(sel).covers("__proto__")).toBe(false);
    expect(s.toCanonicalJSON()).toBe(`[{"permission":"${sel}","resources":["7","__proto__"]}]`);
  });

  it("blind: a denial of __proto__ denies exactly that ID", () => {
    const s = must(
      parseSet(
        `["atta:agents.edit.all", {"permission": "${sel}", "resources": ["__proto__"], "deny": true}]`,
      ),
    );
    expect(allows(s, must(mustRequire(sel).on("__proto__")))).toBe(false);
    expect(allows(s, must(mustRequire(sel).on("constructor")))).toBe(true);
    expect(s.denied(sel).resources()).toEqual(["__proto__"]);
  });

  it("blind: prototype names as texts are refused, and a document never pollutes Object.prototype", () => {
    const s = must(parseSet(`["atta:jobs.retry"]`));
    for (const text of ["__proto__", "constructor", "toString", "hasOwnProperty", "valueOf"]) {
      expect(s.can(text)).toBe(false);
      expect(s.coverage(text).extent).toBe("none");
      expect(s.denied(text).all).toBe(true);
      expect(parsePermission(text).ok).toBe(false);
    }
    expect(
      parseSet(`[{"__proto__": {"polluted": true}, "permission": "atta:jobs.retry"}]`).ok,
    ).toBe(false);
    expect(parseSet(`[{"permission": "atta:jobs.retry", "toString": 1}]`).ok).toBe(false);
    expect((Object.prototype as Record<string, unknown>)["polluted"]).toBeUndefined();
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
  });
});

describe("arrays and objects whose reads change", () => {
  // known: P2 — flip to it() when fixed (resources are validated on one read, stored from a second)
  it.fails("blind: an element that reads valid then invalid never ends up in a grant", () => {
    for (const order of [
      ["1", "bad id!"],
      ["bad id!", "1"],
      ["1", 7 as unknown as string],
    ]) {
      let reads = 0;
      const resources: string[] = [];
      Object.defineProperty(resources, 0, {
        enumerable: true,
        configurable: true,
        get: () => order[Math.min(reads++, 1)],
      });
      const r = newGrant(sel, resources);
      if (r.ok) {
        for (const id of r.value.resources()) {
          expect(typeof id).toBe("string");
          expect(id).toMatch(ID);
        }
      }
    }
  });

  it("blind: a Proxy array whose length grows after the check never passes the cap", () => {
    let lengthReads = 0;
    const base = Array.from({ length: 2000 }, (_, i) => `r${i}`);
    const tricky = new Proxy(base, {
      get(target, key, receiver) {
        if (key === "length") return lengthReads++ === 0 ? 3 : 2000;
        return Reflect.get(target, key, receiver) as unknown;
      },
    });
    const r = newGrant(sel, tricky);
    if (r.ok) {
      expect(r.value.resources().length).toBeLessThanOrEqual(1024);
      for (const id of r.value.resources()) expect(id).toMatch(ID);
    }
  });

  it("blind: a Proxy array whose elements change between reads never yields an invalid set", () => {
    const good = must(newGrant(sel, ["1"]));
    let reads = 0;
    const tricky = new Proxy([good, good], {
      get(target, key, receiver) {
        if (key === "1") return reads++ === 0 ? good : ({ forged: true } as unknown as Grant);
        if (key === "length") return reads === 0 ? 2 : 1100;
        return Reflect.get(target, key, receiver) as unknown;
      },
    });
    const r = newSet(tricky as Grant[]);
    if (r.ok) {
      const doc = r.value.toCanonicalJSON();
      expect(parseSet(doc).ok).toBe(true);
      expect(r.value.size).toBeLessThanOrEqual(1);
    }
  });

  it("blind: a definition whose fields change between reads never yields an invalid catalog", () => {
    let nameReads = 0;
    let scopeReads = 0;
    const def = {
      get name() {
        return nameReads++ === 0 ? "jobs.retry" : "ALL BAD";
      },
      get description() {
        return nameReads > 1 ? "" : "ok";
      },
      get scopes() {
        return scopeReads++ === 0 ? ["selected"] : Array.from({ length: 40 }, () => "Bad Scope");
      },
    };
    const r = newCatalog("atta", [def as Definition]);
    if (r.ok) {
      for (const d of r.value.permissions()) {
        expect(d.name).toMatch(NAME);
        expect(d.description.length).toBeGreaterThan(0);
        const scopes = d.scopes ?? [];
        expect(scopes.length).toBeLessThanOrEqual(32);
        for (const s of scopes) expect(s).toMatch(/^[a-z][a-z0-9_]{0,30}$/);
      }
    }
  });

  it("blind: a requirement text object with a changing toString is never accepted", () => {
    // ambiguity: an object is not a text; the stricter reading refuses it outright instead of
    // coercing it once
    let reads = 0;
    const text = { toString: () => (reads++ === 0 ? "atta:jobs.retry" : "atta:jobs.*") };
    expect(
      closed(
        () => newRequirement(text as unknown as string),
        (r) => r.ok,
      ),
    ).toBe(true);
    expect(
      closed(
        () => parsePermission(text as unknown as string),
        (r) => r.ok,
      ),
    ).toBe(true);
  });
});

describe("forged and wrongly typed values fail closed", () => {
  const granted = must(
    parseSet(`["atta:jobs.retry", "atta:agents.edit.all", "atta:agents.edit.own",
      {"permission": "${sel}", "resources": ["12"]}]`),
  );

  it("blind: the classes cannot be constructed directly", () => {
    for (const cls of [PermissionSet, Requirement, Catalog, Coverage, Denied, Permission]) {
      expect(() => new (cls as unknown as new () => object)()).toThrow();
    }
  });

  it("blind: a forged set allows nothing and a forged requirement is never allowed", () => {
    const forgedSet = Object.create(PermissionSet.prototype) as PermissionSet;
    const forgedReq = Object.create(Requirement.prototype) as Requirement;
    expect(allows(forgedSet, mustRequire("atta:jobs.retry"))).toBe(false);
    expect(allows(forgedSet, must(mustRequire(sel).on("12")).owned(true))).toBe(false);
    expect(denies(forgedSet, forgedReq)).toBe(true);
    expect(allows(granted, forgedReq)).toBe(false);
    expect(denies(granted, forgedReq)).toBe(true);
    expect(
      closed(
        () => forgedSet.can("atta:jobs.retry"),
        (v) => v,
      ),
    ).toBe(true);
  });

  it("blind: look-alike plain objects are not sets or requirements", () => {
    const fakeReq = {
      permission: "atta:jobs.retry",
      resource: "",
      isOwned: false,
    } as unknown as Requirement;
    const fakeSet = { size: 1, can: () => true } as unknown as PermissionSet;
    expect(
      closed(
        () => allows(granted, fakeReq),
        (v) => v,
      ),
    ).toBe(true);
    expect(
      closed(
        () => allows(fakeSet, mustRequire("atta:jobs.retry")),
        (v) => v,
      ),
    ).toBe(true);
    expect(
      closed(
        () => allows(new Proxy(granted, {}), mustRequire("atta:jobs.retry")),
        (v) => v,
      ),
    ).toBe(true);
  });

  it.each<[string, (text: string) => unknown]>([
    ["undefined", () => undefined],
    ["null", () => null],
    ["a number", () => 42],
    ["an array holding the text", (t) => [t]],
    ["an object whose toString is the text", (t) => ({ toString: () => t })],
    ["a String object", (t) => new String(t)],
  ])("blind: %s given as a text to can, coverage and denied fails closed", (_name, wrap) => {
    // the same texts as plain strings are granted, covered and not denied
    expect(granted.can("atta:jobs.retry")).toBe(true);
    expect(granted.coverage(sel).extent).toBe("all");
    expect(granted.denied(sel).all).toBe(false);
    expect(
      closed(
        () => granted.can(wrap("atta:jobs.retry") as string),
        (x) => x,
      ),
    ).toBe(true);
    expect(
      closed(
        () => granted.coverage(wrap(sel) as string).extent,
        (x) => x !== "none",
      ),
    ).toBe(true);
    // a value that is not a valid text is denied whole, so a non-string reads as all denied
    expect(
      closed(
        () => granted.denied(wrap(sel) as string).all,
        (x) => !x,
      ),
    ).toBe(true);
  });

  it.each<[string, unknown]>([
    ["undefined", undefined],
    ["null", null],
    ["a number", 12],
    ["an array holding the ID", ["12"]],
    ["an object whose toString is the ID", { toString: () => "12" }],
  ])("blind: %s given as a resource to covers fails closed", (_name, value) => {
    const c = granted.coverage(sel);
    expect(c.extent).toBe("all");
    expect(
      closed(
        () => c.covers(value as string, true),
        (x) => x,
      ),
    ).toBe(true);
    expect(
      closed(
        () => c.covers(value as string, false),
        (x) => x,
      ),
    ).toBe(true);
  });

  it("blind: only the literal true says owned", () => {
    // ambiguity: owned takes a boolean; a truthy non-boolean is read as "not owned" (the closed side)
    const s = must(parseSet(`["atta:agents.edit.own"]`));
    const on = must(mustRequire(sel).on("5"));
    for (const v of [1, "true", {}, [true]]) {
      expect(on.owned(v as unknown as boolean).isOwned).toBe(false);
      expect(allows(s, on.owned(v as unknown as boolean))).toBe(false);
      expect(
        closed(
          () => s.coverage(sel).covers("5", v as unknown as boolean),
          (x) => x,
        ),
      ).toBe(true);
    }
  });

  it("blind: wrongly typed arguments to the builders are refused, never accepted as text", () => {
    // ambiguity: a builder may throw or return a refusal; either is closed, coercion is not
    const asText = (v: unknown) => v as string;
    expect(
      closed(
        () => parsePermission(asText(["atta:jobs.retry"])),
        (r) => r.ok,
      ),
    ).toBe(true);
    expect(
      closed(
        () => newGrant(asText(undefined)),
        (r) => r.ok,
      ),
    ).toBe(true);
    expect(
      closed(
        () => newGrant(sel, [asText(12)]),
        (r) => r.ok,
      ),
    ).toBe(true);
    expect(
      closed(
        () => newGrant(sel, asText("12") as unknown as string[]),
        (r) => r.ok,
      ),
    ).toBe(true);
    expect(
      closed(
        () => newRequirement(sel, asText(12)),
        (r) => r.ok,
      ),
    ).toBe(true);
    expect(
      closed(
        () => mustRequire(sel).on(asText({ toString: () => "12" })),
        (r) => r.ok,
      ),
    ).toBe(true);
    expect(
      closed(
        () => parseSet(asText({ length: 2, 0: "[", 1: "]" })),
        (r) => r.ok,
      ),
    ).toBe(true);
    expect(
      closed(
        () => parseSet(asText(new String("[]"))),
        (r) => r.ok,
      ),
    ).toBe(true);
    expect(
      closed(
        () => parseSet(asText(42)),
        (r) => r.ok,
      ),
    ).toBe(true);
  });

  it("blind: allows and denies with null or undefined fail closed", () => {
    const nil = null as unknown as PermissionSet;
    const none = undefined as unknown as Requirement;
    expect(
      closed(
        () => allows(nil, mustRequire("atta:jobs.retry")),
        (v) => v,
      ),
    ).toBe(true);
    expect(
      closed(
        () => allows(granted, none),
        (v) => v,
      ),
    ).toBe(true);
    expect(
      closed(
        () => denies(granted, none),
        (v) => !v,
      ),
    ).toBe(true);
    expect(allows(emptySet, must(mustRequire(sel).on("12")))).toBe(false);
  });
});
