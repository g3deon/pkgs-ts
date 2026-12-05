// Blind tests: allows, denies, can, coverage (all eight extents) and denied.
// Contract: design spec "Requirements, ownership and Allows" (table and precedence), "Two requirements",
// "Can", "Coverage" (the table of eight), "Properties" 7 and 8; README "Requirements, ownership and
// allows", "Two requirements", "Lists"; types/requirement.d.ts, types/coverage.d.ts.

import {
  allows,
  denies,
  Extent,
  emptySet,
  mustRequire,
  newRequirement,
  type PermissionSet,
  parseSet,
  type Requirement,
  type Result,
  zeroRequirement,
} from "@g3deon/permissions";
import { describe, expect, it } from "vitest";

function must<T>(r: Result<T>): T {
  if (!r.ok) throw new Error(`expected ok, got ${r.error.message}`);
  return r.value;
}
function set(doc: string): PermissionSet {
  return must(parseSet(doc));
}
function req(text: string, resource = "", owned = false): Requirement {
  return must(newRequirement(text, resource)).owned(owned);
}

const sel = "atta:agents.edit.selected";
const pinned = "atta:agents.edit.pinned";
const own = "atta:agents.edit.own";
const all = "atta:agents.edit.all";
const bare = "atta:agents.edit";

describe("allows: refuses by default", () => {
  it("blind: an empty set allows nothing and the zero requirement is never allowed", () => {
    const full = set(
      `["${bare}", "${all}", "${own}", {"permission": "${sel}", "resources": ["1"]}]`,
    );
    expect(allows(emptySet, req("atta:jobs.retry"))).toBe(false);
    expect(allows(emptySet, req(sel, "1", true))).toBe(false);
    expect(allows(full, zeroRequirement)).toBe(false);
    expect(zeroRequirement.permission).toBe("");
    expect(zeroRequirement.resource).toBe("");
    expect(zeroRequirement.isOwned).toBe(false);
  });

  it("blind: a grant without a scope satisfies only its exact text", () => {
    const s = set(`["${bare}"]`);
    expect(allows(s, req(bare))).toBe(true);
    expect(allows(s, req(all))).toBe(false);
    expect(allows(s, req(sel, "1", true))).toBe(false);
    expect(allows(s, req("atta:agents.read"))).toBe(false);
    expect(allows(s, req("other:agents.edit"))).toBe(false);
  });

  it("blind: a grant of scope all satisfies itself and every resource scope, never the bare text", () => {
    const s = set(`["${all}"]`);
    expect(allows(s, req(all))).toBe(true);
    expect(allows(s, req(sel, "1"))).toBe(true);
    expect(allows(s, req(pinned, "anything"))).toBe(true);
    expect(allows(s, req(own, "5"))).toBe(true);
    expect(allows(s, req(bare))).toBe(false);
    expect(allows(s, req("atta:agents.read.all"))).toBe(false);
    expect(allows(s, req("other:agents.edit.all"))).toBe(false);
  });

  it("blind: a list answers only under its own name, for the resources it holds, as exact text", () => {
    const s = set(`[{"permission": "${sel}", "resources": ["12", "7"]}]`);
    expect(allows(s, req(sel, "12"))).toBe(true);
    expect(allows(s, req(sel, "7"))).toBe(true);
    expect(allows(s, req(sel, "007"))).toBe(false);
    expect(allows(s, req(sel, "8"))).toBe(false);
    expect(allows(s, req(pinned, "12"))).toBe(false);
    expect(allows(s, req(all))).toBe(false);
    expect(allows(s, req(bare))).toBe(false);
    // a list never answers an own requirement, even for a resource it lists, owned or not
    expect(allows(s, req(own, "12", true))).toBe(false);
  });

  it("blind: an own grant answers any resource scope only when the requirement is owned", () => {
    const s = set(`["${own}"]`);
    expect(allows(s, req(sel, "5", true))).toBe(true);
    expect(allows(s, req(pinned, "5", true))).toBe(true);
    expect(allows(s, req(own, "5", true))).toBe(true);
    expect(allows(s, req(sel, "5"))).toBe(false);
    expect(allows(s, req(own, "5"))).toBe(false);
    expect(allows(s, req(all))).toBe(false);
    expect(allows(s, req(bare))).toBe(false);
    expect(allows(s, req("atta:agents.read.selected", "5", true))).toBe(false);
  });
});

describe("allows: denials", () => {
  it("blind: a denial of resources wins over all, a list and ownership, under every list name", () => {
    const s = set(`["${all}", "${own}", {"permission": "${sel}", "resources": ["7", "8"]},
      {"permission": "${pinned}", "resources": ["7"], "deny": true}]`);
    expect(allows(s, req(sel, "7"))).toBe(false);
    expect(allows(s, req(sel, "7", true))).toBe(false);
    expect(allows(s, req(own, "7", true))).toBe(false);
    expect(allows(s, req(pinned, "7"))).toBe(false);
    expect(allows(s, req(sel, "8"))).toBe(true);
    expect(allows(s, req(sel, "9"))).toBe(true); // through all
    // any denial of resources refuses the requirement of scope all
    expect(allows(s, req(all))).toBe(false);
    expect(denies(s, req(all))).toBe(true);
  });

  it("blind: a denial of scope all denies every scope but not the bare permission", () => {
    const s = set(`["${bare}", "${all}", "${own}", {"permission": "${sel}", "resources": ["1"]},
      {"permission": "${all}", "deny": true}]`);
    expect(allows(s, req(all))).toBe(false);
    expect(allows(s, req(sel, "1"))).toBe(false);
    expect(allows(s, req(own, "1", true))).toBe(false);
    expect(allows(s, req(bare))).toBe(true);
    expect(denies(s, req(sel, "anything"))).toBe(true);
  });

  it("blind: a denial of the bare permission does not touch scope all", () => {
    const s = set(`["${bare}", "${all}", {"permission": "${bare}", "deny": true}]`);
    expect(allows(s, req(bare))).toBe(false);
    expect(denies(s, req(bare))).toBe(true);
    expect(allows(s, req(all))).toBe(true);
  });

  it("blind: a denial touches no other action and no other service", () => {
    const s = set(`["${all}", "atta:agents.read.all", "other:agents.edit.all",
      {"permission": "${all}", "deny": true}]`);
    expect(allows(s, req("atta:agents.read.all"))).toBe(true);
    expect(allows(s, req("other:agents.edit.all"))).toBe(true);
    expect(allows(s, req("other:agents.edit.selected", "1"))).toBe(true);
  });

  it("blind: a denial of 007 does not deny the resource 7", () => {
    const s = set(`["${all}", {"permission": "${sel}", "resources": ["007"], "deny": true}]`);
    expect(allows(s, req(sel, "7"))).toBe(true);
    expect(allows(s, req(sel, "007"))).toBe(false);
  });

  it("blind: a denial takes nothing away from the set: the grant stays in grants()", () => {
    const s = set(`["${all}", {"permission": "${all}", "deny": true}]`);
    expect(s.size).toBe(2);
    expect(s.grants().map((g) => [g.permission.toString(), g.isDenial])).toEqual([
      [all, false],
      [all, true],
    ]);
  });
});

describe("denies and the two-requirement rule", () => {
  it("blind: the README's naive || lets a grant through a denial; denies first refuses", () => {
    const s = set(`["${all}", {"permission": "atta:teams.edit.all", "deny": true}]`);
    const onAgent = mustRequire(all);
    const onTeam = mustRequire("atta:teams.edit.all");
    expect(allows(s, onAgent) || allows(s, onTeam)).toBe(true);
    expect(denies(s, onAgent)).toBe(false);
    expect(denies(s, onTeam)).toBe(true);
  });

  it("blind: denies is true for what nothing can satisfy: the zero requirement, a resource scope without a resource", () => {
    const s = set(`["${all}", "${own}"]`);
    expect(denies(emptySet, zeroRequirement)).toBe(true);
    expect(denies(s, zeroRequirement)).toBe(true);
    expect(denies(s, mustRequire(sel))).toBe(true);
    expect(allows(s, mustRequire(sel))).toBe(false);
    expect(denies(s, mustRequire(own).owned(true))).toBe(true);
    // a set without denials denies nothing that could be satisfied
    expect(denies(emptySet, req(sel, "1"))).toBe(false);
    expect(denies(emptySet, req(all))).toBe(false);
    expect(denies(emptySet, req("atta:jobs.retry"))).toBe(false);
  });

  it("blind: wherever denies is true, allows is false, owned or not", () => {
    const s = set(`["${all}", "${own}", {"permission": "${sel}", "resources": ["1", "2"]},
      {"permission": "${sel}", "resources": ["2"], "deny": true}, {"permission": "atta:jobs.retry", "deny": true},
      "atta:jobs.retry"]`);
    const reqs: Requirement[] = [
      zeroRequirement,
      mustRequire(sel),
      req(all),
      req("atta:jobs.retry"),
    ];
    for (const id of ["1", "2", "3"]) {
      for (const text of [sel, own, pinned]) {
        reqs.push(req(text, id), req(text, id, true));
      }
    }
    for (const r of reqs) {
      if (denies(s, r)) expect(allows(s, r)).toBe(false);
    }
    expect(denies(s, req(sel, "2", true))).toBe(true);
    expect(allows(s, req(sel, "1"))).toBe(true);
  });
});

describe("set.can", () => {
  it("blind: can is allows without a resource, false for resource scopes and invalid texts", () => {
    const s =
      set(`["atta:jobs.retry", "${all}", "${own}", {"permission": "${sel}", "resources": ["1"]},
      "atta:jobs.cancel", {"permission": "atta:jobs.cancel", "deny": true}]`);
    expect(s.can("atta:jobs.retry")).toBe(true);
    expect(s.can(all)).toBe(true);
    expect(s.can(sel)).toBe(false);
    expect(s.can(own)).toBe(false);
    expect(s.can("atta:jobs.cancel")).toBe(false);
    expect(s.can("atta:jobs.other")).toBe(false);
    expect(s.can("ATTA:jobs.retry")).toBe(false);
    expect(s.can(" atta:jobs.retry")).toBe(false);
    expect(s.can("")).toBe(false);
    expect(emptySet.can("atta:jobs.retry")).toBe(false);
  });
});

describe("coverage: every extent", () => {
  it.each<[string, string, string, string[], string[]]>([
    ["none: empty set", "[]", sel, [], []],
    [
      "none: a denial of all wins over all",
      `["${all}", {"permission": "${all}", "deny": true}]`,
      sel,
      [],
      [],
    ],
    [
      "none: a list the denials empty",
      `[{"permission": "${sel}", "resources": ["9"]}, {"permission": "${sel}", "resources": ["9"], "deny": true}]`,
      sel,
      [],
      [],
    ],
    [
      "none: a set that denies 12 and grants nothing",
      `[{"permission": "${sel}", "resources": ["12"], "deny": true}]`,
      sel,
      [],
      [],
    ],
    [
      "some",
      `[{"permission": "${sel}", "resources": ["7", "12"]}, {"permission": "${sel}", "resources": ["9"], "deny": true}]`,
      sel,
      ["12", "7"],
      [],
    ],
    ["all", `["${all}"]`, sel, [], []],
    [
      "all except",
      `["${all}", {"permission": "${pinned}", "resources": ["9", "10"], "deny": true}]`,
      sel,
      [],
      ["10", "9"],
    ],
    ["own", `["${own}"]`, sel, [], []],
    [
      "own except",
      `["${own}", {"permission": "${pinned}", "resources": ["9"], "deny": true}]`,
      sel,
      [],
      ["9"],
    ],
    ["some or own", `["${own}", {"permission": "${sel}", "resources": ["12"]}]`, sel, ["12"], []],
    [
      "some or own except",
      `["${own}", {"permission": "${sel}", "resources": ["12", "7", "9"]}, {"permission": "${sel}", "resources": ["9"], "deny": true}]`,
      sel,
      ["12", "7"],
      ["9"],
    ],
    // asked with the own text, the lists are not L: own only
    ["own", `["${own}", {"permission": "${sel}", "resources": ["12"]}]`, own, [], []],
    ["none", `[{"permission": "${sel}", "resources": ["12"]}]`, pinned, [], []],
  ])("blind: coverage is %s", (label, doc, text, resources, except) => {
    const extent = label.split(":")[0];
    const c = set(doc).coverage(text);
    expect(c.extent).toBe(extent);
    expect(c.resources()).toEqual(resources);
    expect(c.except()).toEqual(except);
  });

  it("blind: a text that is invalid, has no scope or has scope all covers nothing", () => {
    const s = set(`["${all}", "${bare}", "${own}"]`);
    for (const text of ["atta:agents.edit.*", bare, all, "", "ATTA:agents.edit.selected"]) {
      const c = s.coverage(text);
      expect(c.extent).toBe(Extent.none);
      expect(c.covers("1", true)).toBe(false);
    }
  });

  it("blind: the Extent constants are the Go String() values", () => {
    expect(Extent).toEqual({
      none: "none",
      some: "some",
      all: "all",
      own: "own",
      someOrOwn: "some or own",
      ownExcept: "own except",
      someOrOwnExcept: "some or own except",
      allExcept: "all except",
    });
  });

  it("blind: resources() and except() are fresh copies", () => {
    const c = set(
      `["${own}", {"permission": "${sel}", "resources": ["12"]}, {"permission": "${sel}", "resources": ["9"], "deny": true}]`,
    ).coverage(sel);
    c.resources().push("x");
    c.except().push("y");
    expect(c.resources()).toEqual(["12"]);
    expect(c.except()).toEqual(["9"]);
  });

  it("blind: covers equals allows of the same requirement on every string, owned or not", () => {
    const docs = [
      "[]",
      `["${all}"]`,
      `["${all}", {"permission": "${pinned}", "resources": ["9"], "deny": true}]`,
      `["${own}", {"permission": "${sel}", "resources": ["12", "7", "9"]}, {"permission": "${sel}", "resources": ["9"], "deny": true}]`,
      `[{"permission": "${sel}", "resources": ["12", "__proto__"]}, {"permission": "${all}", "deny": true}]`,
      `["${own}", {"permission": "${pinned}", "resources": ["5"]}]`,
    ];
    const candidates = ["12", "7", "9", "5", "__proto__", "constructor", "", "a b", "x".repeat(65)];
    for (const doc of docs) {
      const s = set(doc);
      for (const text of [sel, own, pinned]) {
        const c = s.coverage(text);
        for (const id of candidates) {
          for (const owned of [false, true]) {
            const on = mustRequire(text).on(id);
            const expected = on.ok && allows(s, on.value.owned(owned));
            expect(c.covers(id, owned)).toBe(expected);
          }
        }
      }
    }
  });

  it("blind: covers is false for a string that is no resource ID, even under all", () => {
    const c = set(`["${all}"]`).coverage(sel);
    expect(c.covers("12", false)).toBe(true);
    expect(c.covers("", true)).toBe(false);
    expect(c.covers("urn:a:1", true)).toBe(false);
  });
});

describe("set.denied", () => {
  it("blind: the IDs denied under every list name, joined, sorted, unique", () => {
    const s = set(`[{"permission": "${sel}", "resources": ["12"], "deny": true},
      {"permission": "${pinned}", "resources": ["7", "12"], "deny": true}]`);
    const d = s.denied(sel);
    expect(d.all).toBe(false);
    expect(d.resources()).toEqual(["12", "7"]);
    expect(s.denied(own).resources()).toEqual(["12", "7"]);
    expect(d.covers("12")).toBe(true);
    expect(d.covers("8")).toBe(false);
    expect(d.covers("a b")).toBe(false);
    // a set that denies and grants nothing: coverage is none with no except, denied still says it
    expect(s.coverage(sel).extent).toBe("none");
    expect(s.coverage(sel).except()).toEqual([]);
  });

  it("blind: a denial of all denies the whole permission; resources() is then empty", () => {
    const s = set(`[{"permission": "${all}", "deny": true}]`);
    const d = s.denied(sel);
    expect(d.all).toBe(true);
    expect(d.resources()).toEqual([]);
    expect(d.covers("1")).toBe(true);
    expect(d.covers("a b")).toBe(true);
    expect(s.denied("atta:agents.read.selected").all).toBe(false);
  });

  it("blind: a text without a scope is denied by a denial of that same text only", () => {
    const s = set(
      `[{"permission": "atta:jobs.retry", "deny": true}, {"permission": "${all}", "deny": true}]`,
    );
    expect(s.denied("atta:jobs.retry").all).toBe(true);
    expect(s.denied("atta:jobs.cancel").all).toBe(false);
    expect(s.denied(bare).all).toBe(false);
  });

  it("blind: a text that is not a valid permission is denied whole", () => {
    for (const text of ["", "atta:jobs.*", "ATTA:jobs.retry", "__proto__", "constructor"]) {
      expect(emptySet.denied(text).all).toBe(true);
    }
    expect(emptySet.denied(sel).all).toBe(false);
    expect(emptySet.denied(sel).resources()).toEqual([]);
  });

  it("blind: denied(t).covers(x) is denies(set, t on x) for resource IDs", () => {
    const s = set(
      `["${all}", "${own}", {"permission": "${pinned}", "resources": ["9", "__proto__"], "deny": true}]`,
    );
    for (const text of [sel, own, pinned]) {
      const d = s.denied(text);
      for (const id of ["9", "__proto__", "constructor", "1"]) {
        expect(d.covers(id)).toBe(denies(s, req(text, id)));
      }
    }
    // where coverage has an except, it is denied().resources()
    expect(s.coverage(sel).except()).toEqual(s.denied(sel).resources());
  });
});
