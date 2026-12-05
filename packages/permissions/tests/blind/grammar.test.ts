// Blind tests: the grammar of a permission text and of a resource ID.
// Contract: spec/2026-12-02-permissions-design.md "Grammar", README "Permissions", ERRORS 91801.

import {
  limits,
  newGrant,
  newRequirement,
  type PermissionsError,
  parsePermission,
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

const seg31 = `a${"b".repeat(30)}`;
const seg32 = `a${"b".repeat(31)}`;

describe("permission grammar", () => {
  it.each<[string, string, string, string]>([
    ["atta:jobs.retry", "atta", "jobs.retry", ""],
    ["atta:agents.edit.all", "atta", "agents.edit", "all"],
    ["atta:agents.edit.own", "atta", "agents.edit", "own"],
    ["atta:agents.edit.selected", "atta", "agents.edit", "selected"],
    ["own:own.own", "own", "own.own", ""],
    ["a:b.c", "a", "b.c", ""],
    ["a1_:b_2.c3_.d_9", "a1_", "b_2.c3_", "d_9"],
    [`${seg31}:${seg31}.${seg31}.${seg31}`, seg31, `${seg31}.${seg31}`, seg31],
  ])(
    "blind: valid text %s parses into its pieces and round-trips",
    (text, service, name, scope) => {
      const p = must(parsePermission(text));
      expect(p.toString()).toBe(text);
      expect(String(p)).toBe(text);
      expect(p.service).toBe(service);
      expect(p.name).toBe(name);
      expect(p.scope).toBe(scope);
      expect(must(parsePermission(p.toString())).toString()).toBe(text);
    },
  );

  it("blind: the longest valid text is exactly 127 bytes and limits say so", () => {
    const text = `${seg31}:${seg31}.${seg31}.${seg31}`;
    expect(text.length).toBe(127);
    expect(limits.maxPermissionBytes).toBe(127);
    expect(limits.maxSegmentBytes).toBe(31);
    expect(parsePermission(text).ok).toBe(true);
    expect(fault(parsePermission(`${text}a`)).reason).toBe("Too long");
  });

  it.each<[string, string]>([
    ["", "Empty"],
    ["a".repeat(128), "Too long"],
    // ambiguity: "more than 127 bytes" is read as UTF-8 bytes, not UTF-16 units (64 chars, 128 bytes).
    ["\u00e9".repeat(64), "Too long"],
    ["\u00e9".repeat(63), "Invalid character"],
    ["atta:jobs.*", "Invalid character"],
    ["*", "Invalid character"],
    ["atta:*.*", "Invalid character"],
    ["atta:jobs.retry.*", "Invalid character"],
    ["Atta:jobs.retry", "Invalid character"],
    ["atta:jobs.Retry", "Invalid character"],
    ["atta:jobs-x.retry", "Invalid character"],
    [" atta:jobs.retry", "Invalid character"],
    ["atta:jobs.retry ", "Invalid character"],
    ["atta:jobs.retry\n", "Invalid character"],
    ["atta:jobs.retr\u00fd", "Invalid character"],
    ["atta\uff1ajobs.retry", "Invalid character"],
    ["atta:jobs.retry\u0000", "Invalid character"],
    ["attajobs", "No service"],
    ["atta.jobs.retry", "No service"],
    ["a:b:c.d", "Too many colons"],
    ["at.ta:jobs.retry", "Invalid character"],
    ["atta:jobs", "Too few segments"],
    ["all:jobs", "Too few segments"],
    ["atta:a.b.c.d", "Too many segments"],
    ["all:a.b.c.d", "Too many segments"],
    [":jobs.retry", "Empty segment"],
    ["atta:.retry", "Empty segment"],
    ["atta:jobs.", "Empty segment"],
    ["atta:jobs.retry.", "Empty segment"],
    [`atta:${seg32}.retry`, "Segment too long"],
    [`${seg32}:jobs.retry`, "Segment too long"],
    ["1atta:jobs.retry", "Segment must start with a letter"],
    ["atta:_jobs.retry", "Segment must start with a letter"],
    ["atta:jobs.9retry", "Segment must start with a letter"],
    ["atta:jobs.retry.9", "Segment must start with a letter"],
    ["all:jobs.retry", "Reserved word"],
    ["atta:all.retry", "Reserved word"],
    ["atta:jobs.all", "Reserved word"],
    ["all:_jobs.retry", "Segment must start with a letter"],
    // segments are checked left to right: the service decides before the domain
    ["1a:2b.c", "Segment must start with a letter"],
    [`a:${seg32}.1b`, "Segment too long"],
  ])("blind: text %j is refused with reason %s", (text, reason) => {
    const e = fault(parsePermission(text));
    expect(e.kind).toBe("invalid_permission");
    expect(e.code).toBe(91801);
    expect(e.reason).toBe(reason);
    expect(e.message).toBe(`91801 Invalid permission reason=${reason}`);
    expect(e.permission).toBeUndefined();
    expect(e.grant).toBeUndefined();
  });

  it("blind: the scope word all is a scope, not reserved, and own is only a word as a scope", () => {
    expect(must(parsePermission("atta:jobs.retry.all")).scope).toBe("all");
    expect(must(parsePermission("own:own.own.own")).scope).toBe("own");
  });

  it("blind: no wildcard reaches another text: an all grant is not a grant of the bare action", () => {
    // ambiguity: the anti-goal "wildcards" is tested through newGrant, since no grammar admits *
    expect(newGrant("atta:*.*").ok).toBe(false);
    expect(newGrant("atta:agents.*").ok).toBe(false);
    expect(newRequirement("*:*.*").ok).toBe(false);
  });
});

describe("resource IDs", () => {
  const sel = "atta:agents.edit.selected";
  it.each<[string]>([
    ["a"],
    ["Z"],
    ["0"],
    ["-"],
    ["_"],
    ["A-z_09"],
    ["x".repeat(64)],
    ["550e8400-e29b-41d4-a716-446655440000"],
    ["__proto__"],
    ["constructor"],
    ["toString"],
  ])("blind: %j is a valid resource ID", (id) => {
    const g = must(newGrant(sel, [id]));
    expect(g.resources()).toEqual([id]);
    expect(must(newRequirement(sel, id)).resource).toBe(id);
  });

  it.each<[string]>([
    ["x".repeat(65)],
    ["a b"],
    ["a.b"],
    ["a:b"],
    ["urn:x:1"],
    ["a@b.c"],
    ["\u00e9"],
    ["*"],
    ["a/b"],
    ["a\u0000"],
    ["\u0661"],
  ])("blind: %j is not a resource ID", (id) => {
    const e = fault(newGrant(sel, [id]));
    expect(e.kind).toBe("invalid_grant");
    expect(e.reason).toBe("Invalid resource");
    expect(e.resourceIndex).toBe(0);
    const r = fault(newRequirement(sel, id));
    expect(r.kind).toBe("invalid_requirement");
    expect(r.reason).toBe("Invalid resource");
  });

  it("blind: limits pin 64-byte resource IDs", () => {
    expect(limits.maxResourceBytes).toBe(64);
  });
});
