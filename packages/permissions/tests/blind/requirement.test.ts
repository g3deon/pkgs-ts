// Blind tests: newRequirement, mustRequire, on, owned.
// Contract: design spec "Requirements, ownership and Allows" (the table, "Ownership" and its three rules);
// README "Requirements, ownership and allows"; types/requirement.d.ts; ERRORS 91804.

import {
  allows,
  mustRequire,
  newRequirement,
  PermissionsError,
  parseSet,
  type Result,
  zeroRequirement,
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

const sel = "atta:agents.edit.selected";
const own = "atta:agents.edit.own";
const all = "atta:agents.edit.all";

describe("newRequirement", () => {
  it("blind: no resource for a bare text or scope all; one for own and a list", () => {
    expect(must(newRequirement("atta:jobs.retry")).permission).toBe("atta:jobs.retry");
    expect(must(newRequirement(all, "")).resource).toBe("");
    const r = must(newRequirement(sel, "12"));
    expect([r.permission, r.resource, r.isOwned]).toEqual([sel, "12", false]);
    expect(must(newRequirement(own, "12")).resource).toBe("12");
  });

  it.each<[string, string, string]>([
    ["atta:jobs.retry", "1", "Resource without a scope"],
    [all, "1", "Resource with scope all"],
    [sel, "", "Scope needs a resource"],
    [own, "", "Scope needs a resource"],
    [sel, "a b", "Invalid resource"],
    [own, "x".repeat(65), "Invalid resource"],
    // Resource with scope all comes before the resource's own validity
    [all, "a b", "Resource with scope all"],
    ["atta:jobs.retry", "a b", "Resource without a scope"],
  ])(
    "blind: newRequirement(%s, %j) is invalid_requirement %s with permission",
    (text, resource, reason) => {
      const e = fault(newRequirement(text, resource));
      expect(e.kind).toBe("invalid_requirement");
      expect(e.code).toBe(91804);
      expect(e.reason).toBe(reason);
      expect(e.permission).toBe(text);
      expect(e.message.startsWith("91804 Invalid permission requirement")).toBe(true);
    },
  );

  it("blind: a resource scope with the resource omitted is Scope needs a resource", () => {
    expect(fault(newRequirement(sel)).reason).toBe("Scope needs a resource");
  });

  it("blind: the text is checked first, as invalid_permission (91801), never naming the text", () => {
    const e = fault(newRequirement("atta:jobs.*", "a b"));
    expect(e.kind).toBe("invalid_permission");
    expect(e.code).toBe(91801);
    expect(e.reason).toBe("Invalid character");
    expect(e.permission).toBeUndefined();
  });
});

describe("mustRequire", () => {
  it("blind: throws the PermissionsError of an invalid constant", () => {
    let thrown: unknown;
    try {
      mustRequire("x");
    } catch (e) {
      thrown = e;
    }
    expect(thrown).toBeInstanceOf(PermissionsError);
    expect(thrown).toBeInstanceOf(Error);
    expect((thrown as PermissionsError).kind).toBe("invalid_permission");
    expect((thrown as PermissionsError).reason).toBe("No service");
    expect(() => mustRequire("")).toThrow(PermissionsError);
  });

  it("blind: a resource-scope text gives a requirement with no resource, which allows refuses", () => {
    const r = mustRequire(sel);
    expect(r.permission).toBe(sel);
    expect(r.resource).toBe("");
    const granted = must(parseSet(`["${all}", "${own}"]`));
    expect(allows(granted, r)).toBe(false);
    expect(allows(granted, r.owned(true))).toBe(false);
  });
});

describe("on and owned", () => {
  it("blind: on checks the resource as newRequirement does", () => {
    expect(fault(mustRequire("atta:jobs.retry").on("1")).reason).toBe("Resource without a scope");
    expect(fault(mustRequire(all).on("1")).reason).toBe("Resource with scope all");
    expect(fault(mustRequire(sel).on("")).reason).toBe("Scope needs a resource");
    expect(fault(mustRequire(sel).on("a b")).reason).toBe("Invalid resource");
    expect(must(mustRequire(sel).on("12")).resource).toBe("12");
  });

  it("blind: on of the zero requirement is invalid_permission Empty", () => {
    const e = fault(zeroRequirement.on("1"));
    expect(e.kind).toBe("invalid_permission");
    expect(e.reason).toBe("Empty");
  });

  it("blind: ownership is of one resource: on returns a requirement that is not owned", () => {
    const a = must(mustRequire(sel).on("1")).owned(true);
    expect(a.isOwned).toBe(true);
    const b = must(a.on("2"));
    expect(b.isOwned).toBe(false);
    expect(b.resource).toBe("2");
    expect(a.isOwned).toBe(true); // a copy, the receiver is unchanged
  });

  it("blind: owned on a requirement without a resource returns it as it is", () => {
    expect(mustRequire(sel).owned(true).isOwned).toBe(false);
    expect(mustRequire(all).owned(true).isOwned).toBe(false);
    expect(mustRequire("atta:jobs.retry").owned(true).isOwned).toBe(false);
    expect(zeroRequirement.owned(true).isOwned).toBe(false);
  });

  it("blind: owned is what it was last told, and owned(true) only adds through an own grant", () => {
    const on = must(mustRequire(sel).on("5"));
    expect(on.owned(true).owned(false).isOwned).toBe(false);
    const ownGrant = must(parseSet(`["${own}"]`));
    const listGrant = must(parseSet(`[{"permission": "${sel}", "resources": ["6"]}]`));
    expect(allows(ownGrant, on)).toBe(false);
    expect(allows(ownGrant, on.owned(true))).toBe(true);
    expect(allows(ownGrant, on.owned(true).owned(false))).toBe(false);
    // without an own grant, ownership changes nothing
    expect(allows(listGrant, on.owned(true))).toBe(false);
    const six = must(mustRequire(sel).on("6"));
    expect(allows(listGrant, six)).toBe(true);
    expect(allows(listGrant, six.owned(true))).toBe(true);
  });
});
