// Blind tests: grants, denials, newSet, merging and the caps after merging.
// Contract: design spec "Grants, denials and sets", "Denials", "Sets"; README "Grants, denials and sets";
// types/grant.d.ts and types/set.d.ts doc comments; ERRORS 91802 and 91803.

import {
  emptySet,
  Grant,
  limits,
  newDenial,
  newGrant,
  newSet,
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
function ids(from: number, n: number): string[] {
  return Array.from({ length: n }, (_, i) => `r${from + i}`);
}

const sel = "atta:agents.edit.selected";

describe("grants", () => {
  it("blind: a list grant keeps its resources once, sorted bytewise, as exact text", () => {
    const g = must(newGrant(sel, ["7", "12", "7", "007", "-7"]));
    expect(g.resources()).toEqual(["-7", "007", "12", "7"]);
    expect(g.isDenial).toBe(false);
    expect(g.permission.toString()).toBe(sel);
  });

  it("blind: resources() is a copy, and the input array is not kept", () => {
    const input = ["1", "2"];
    const g = must(newGrant(sel, input));
    input.push("3");
    input[0] = "x x";
    const out = g.resources();
    out.push("9");
    expect(g.resources()).toEqual(["1", "2"]);
  });

  it.each<[string]>([["atta:jobs.retry"], ["atta:agents.edit.all"], ["atta:agents.edit.own"]])(
    "blind: %s takes no resources (Resources not allowed, with permission)",
    (text) => {
      expect(must(newGrant(text)).resources()).toEqual([]);
      expect(must(newGrant(text, [])).resources()).toEqual([]);
      const e = fault(newGrant(text, ["1"]));
      expect(e.kind).toBe("invalid_grant");
      expect(e.code).toBe(91802);
      expect(e.reason).toBe("Resources not allowed");
      expect(e.permission).toBe(text);
    },
  );

  it("blind: a list grant with no resources is No resources", () => {
    expect(fault(newGrant(sel)).reason).toBe("No resources");
    expect(fault(newGrant(sel, [])).reason).toBe("No resources");
    expect(fault(newDenial(sel, [])).reason).toBe("No resources");
  });

  it("blind: 1024 resources are accepted, 1025 as given (repeats included) are Too many resources", () => {
    expect(limits.maxResources).toBe(1024);
    expect(must(newGrant(sel, ids(0, 1024))).resources()).toHaveLength(1024);
    expect(fault(newGrant(sel, ids(0, 1025))).reason).toBe("Too many resources");
    const repeats = Array.from({ length: 1025 }, () => "1");
    expect(fault(newGrant(sel, repeats)).reason).toBe("Too many resources");
  });

  it("blind: the first invalid resource from the left gives resourceIndex", () => {
    const e = fault(newGrant(sel, ["1", "2", "bad id", "also bad", ""]));
    expect(e.reason).toBe("Invalid resource");
    expect(e.resourceIndex).toBe(2);
    expect(e.permission).toBe(sel);
    expect(fault(newGrant(sel, [""])).resourceIndex).toBe(0);
  });

  it("blind: the order of checks is the text, own on a denial, then the resources", () => {
    expect(fault(newGrant("atta:jobs.*", ["bad id"])).kind).toBe("invalid_permission");
    // Resources not allowed outranks the count of resources
    expect(fault(newGrant("atta:jobs.retry", ids(0, 2000))).reason).toBe("Resources not allowed");
    expect(fault(newGrant("atta:jobs.retry", ["bad id"])).reason).toBe("Resources not allowed");
    // Own cannot be denied outranks Resources not allowed and the count
    expect(fault(newDenial("atta:agents.edit.own", ["1"])).reason).toBe("Own cannot be denied");
    expect(fault(newDenial("atta:agents.edit.own", ids(0, 2000))).reason).toBe(
      "Own cannot be denied",
    );
  });

  it("blind: own cannot be denied, as invalid_grant with the permission", () => {
    const e = fault(newDenial("atta:agents.edit.own"));
    expect(e.kind).toBe("invalid_grant");
    expect(e.code).toBe(91802);
    expect(e.reason).toBe("Own cannot be denied");
    expect(e.permission).toBe("atta:agents.edit.own");
  });

  it("blind: denials of every other shape are built and marked", () => {
    expect(must(newDenial("atta:jobs.retry")).isDenial).toBe(true);
    expect(must(newDenial("atta:agents.edit.all")).isDenial).toBe(true);
    const d = must(newDenial(sel, ["9", "12"]));
    expect(d.isDenial).toBe(true);
    expect(d.resources()).toEqual(["12", "9"]);
    expect(must(newGrant("atta:agents.edit.own")).isDenial).toBe(false);
  });

  it("blind: a Grant cannot be constructed directly", () => {
    expect(() => new (Grant as unknown as new () => object)()).toThrow();
  });
});

describe("sets", () => {
  it("blind: entries of the same text and kind merge; a grant and a denial of one text are both kept", () => {
    const s = must(
      newSet([
        must(newGrant(sel, ["1"])),
        must(newGrant(sel, ["2", "1"])),
        must(newDenial(sel, ["3"])),
        must(newDenial(sel, ["4"])),
        must(newGrant("atta:jobs.retry")),
        must(newGrant("atta:jobs.retry")),
      ]),
    );
    expect(s.size).toBe(3);
    const gs = s.grants();
    expect(gs.map((g) => [g.permission.toString(), g.isDenial, g.resources()])).toEqual([
      [sel, false, ["1", "2"]],
      [sel, true, ["3", "4"]],
      ["atta:jobs.retry", false, []],
    ]);
  });

  it("blind: a set is the same whatever the order of its entries", () => {
    const a = must(newGrant(sel, ["7", "12"]));
    const b = must(newDenial(sel, ["12"]));
    const c = must(newGrant("atta:jobs.retry"));
    const d = must(newDenial("atta:billing.view.all"));
    const one = must(newSet([a, b, c, d])).toCanonicalJSON();
    const two = must(newSet([d, c, b, a])).toCanonicalJSON();
    expect(two).toBe(one);
  });

  it("blind: more than 1024 entries as given are Too many grants, repeats included", () => {
    expect(limits.maxGrants).toBe(1024);
    const g = must(newGrant("atta:jobs.retry"));
    expect(must(newSet(Array.from({ length: 1024 }, () => g))).size).toBe(1);
    const e = fault(newSet(Array.from({ length: 1025 }, () => g)));
    expect(e.kind).toBe("invalid_set");
    expect(e.code).toBe(91803);
    expect(e.reason).toBe("Too many grants");
    expect(e.grant).toBeUndefined();
  });

  it("blind: the resource cap holds after merging and names the later entry that crossed it", () => {
    const g0 = must(newGrant("atta:jobs.retry"));
    const a = must(newGrant(sel, ids(0, 600)));
    const b = must(newGrant(sel, ids(500, 600))); // union 0..1099
    const e = fault(newSet([g0, a, b]));
    expect(e.kind).toBe("invalid_grant");
    expect(e.reason).toBe("Too many resources");
    expect(e.grant).toBe(2);
    expect(e.permission).toBe(sel);
    // exactly 1024 distinct after merging is fine
    const fit = must(newSet([a, must(newGrant(sel, ids(424, 600)))]));
    expect(fit.grants()[0]?.resources()).toHaveLength(1024);
  });

  it("blind: grants and denials of one text merge separately under the cap", () => {
    const s = must(newSet([must(newGrant(sel, ids(0, 1000))), must(newDenial(sel, ids(0, 1000)))]));
    expect(s.size).toBe(2);
    const e = fault(
      newSet([
        must(newDenial(sel, ids(0, 1000))),
        must(newGrant(sel, ids(0, 1000))),
        must(newDenial(sel, ids(1000, 25))),
      ]),
    );
    expect(e.reason).toBe("Too many resources");
    expect(e.grant).toBe(2);
  });

  it("blind: a forged grant in newSet is Zero grant with its index and no permission", () => {
    const forged = Object.create(Grant.prototype) as Grant;
    const e = fault(newSet([must(newGrant("atta:jobs.retry")), forged]));
    expect(e.kind).toBe("invalid_grant");
    expect(e.reason).toBe("Zero grant");
    expect(e.grant).toBe(1);
    expect(e.permission).toBeUndefined();
  });

  it("blind: newSet throws a TypeError when not given a list", () => {
    expect(() => newSet("atta:jobs.retry" as unknown as Grant[])).toThrow(TypeError);
    expect(() => newSet(undefined as unknown as Grant[])).toThrow(TypeError);
  });

  it("blind: a set is immutable: grants() and resources() are copies", () => {
    const s = must(newSet([must(newGrant(sel, ["1"]))]));
    const gs = s.grants();
    gs.length = 0;
    expect(s.size).toBe(1);
    expect(s.grants()).toHaveLength(1);
    expect(s.toCanonicalJSON()).toBe(`[{"permission":"${sel}","resources":["1"]}]`);
  });

  it("blind: emptySet and newSet([]) are empty and write []", () => {
    expect(emptySet.size).toBe(0);
    expect(emptySet.grants()).toEqual([]);
    expect(emptySet.toCanonicalJSON()).toBe("[]");
    expect(must(newSet([])).toCanonicalJSON()).toBe("[]");
    expect(must(parseSet("[]")).size).toBe(0);
  });
});
