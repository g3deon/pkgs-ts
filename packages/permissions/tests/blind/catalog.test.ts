// Blind tests: parseCatalog, newCatalog, check, checkSet and admit.
// Contract: design spec "Catalog" (order of checks, D5 for denials, Admit), README "Catalogs";
// types/catalog.d.ts doc comments; ERRORS 91805 and 91806.

import {
  allows,
  type Catalog,
  type Definition,
  emptySet,
  Grant,
  limits,
  mustRequire,
  newCatalog,
  newDenial,
  newGrant,
  type PermissionSet,
  type PermissionsError,
  parseCatalog,
  parseSet,
  type Result,
  zeroCatalog,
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
function set(doc: string): PermissionSet {
  return must(parseSet(doc));
}

const doc = `{"service": "atta", "permissions": [
  {"name": "jobs.retry", "description": "Retry a failed job"},
  {"name": "agents.edit", "description": "Edit an agent", "scopes": ["all", "own", "selected"]},
  {"name": "agents.read", "description": "Read an agent", "scopes": ["own", "selected"]}]}`;
const catalog: Catalog = must(parseCatalog(doc));

describe("catalog documents", () => {
  it("blind: parseCatalog reads the service and the definitions in order", () => {
    expect(catalog.service).toBe("atta");
    expect(catalog.permissions()).toEqual([
      { name: "jobs.retry", description: "Retry a failed job" },
      { name: "agents.edit", description: "Edit an agent", scopes: ["all", "own", "selected"] },
      { name: "agents.read", description: "Read an agent", scopes: ["own", "selected"] },
    ]);
  });

  it("blind: permissions() are copies, and newCatalog keeps its own copies of its input", () => {
    const listed = catalog.permissions();
    listed.length = 0;
    expect(catalog.permissions()).toHaveLength(3);
    const scopes = ["selected"];
    const defs: Definition[] = [{ name: "agents.edit", description: "Edit", scopes }];
    const c = must(newCatalog("atta", defs));
    scopes.push("pinned");
    defs.push({ name: "jobs.retry", description: "Retry" });
    expect(c.permissions()).toEqual([
      { name: "agents.edit", description: "Edit", scopes: ["selected"] },
    ]);
    expect(fault(c.check(must(newGrant("atta:agents.edit.pinned", ["1"])))).reason).toBe(
      "Scope not admitted",
    );
  });

  it("blind: parseCatalog accepts UTF-8 bytes like a string", () => {
    const bytes = Uint8Array.from(doc, (c) => c.charCodeAt(0));
    expect(must(parseCatalog(bytes)).permissions()).toEqual(catalog.permissions());
  });

  it.each<[string, string]>([
    ["top-level array", `[]`],
    ["missing permissions", `{"service": "atta"}`],
    ["missing service", `{"permissions": [{"name": "a.b", "description": "d"}]}`],
    ["missing description", `{"service": "atta", "permissions": [{"name": "a.b"}]}`],
    ["missing name", `{"service": "atta", "permissions": [{"description": "d"}]}`],
    [
      "null scopes",
      `{"service": "atta", "permissions": [{"name": "a.b", "description": "d", "scopes": null}]}`,
    ],
    ["permissions object", `{"service": "atta", "permissions": {}}`],
    [
      "deny key in a definition",
      `{"service": "atta", "permissions": [{"name": "a.b", "description": "d", "deny": true}]}`,
    ],
    [
      "unknown top-level key",
      `{"service": "atta", "permissions": [{"name": "a.b", "description": "d"}], "x": 1}`,
    ],
    [
      "repeated service",
      `{"service": "atta", "service": "atta", "permissions": [{"name": "a.b", "description": "d"}]}`,
    ],
    [
      "Service in another case",
      `{"Service": "atta", "permissions": [{"name": "a.b", "description": "d"}]}`,
    ],
    [
      "trailing data",
      `{"service": "atta", "permissions": [{"name": "a.b", "description": "d"}]} {}`,
    ],
    [
      "lone surrogate escape",
      String.raw`{"service": "atta", "permissions": [{"name": "a.b", "description": "\ud800"}]}`,
    ],
    // a structural problem outranks a bad service and an empty list
    ["unknown key beside a bad service", `{"service": "ALL", "permissions": [], "x": 1}`],
  ])("blind: %s is Malformed JSON with no field", (_name, text) => {
    const e = fault(parseCatalog(text));
    expect(e.kind).toBe("invalid_catalog");
    expect(e.code).toBe(91805);
    expect(e.reason).toBe("Malformed JSON");
    expect(e.field).toBeUndefined();
    expect(e.index).toBeUndefined();
  });

  it("blind: Too large comes before Malformed JSON", () => {
    const e = fault(parseCatalog(`{${" ".repeat(limits.maxDocumentBytes)}`));
    expect(e.reason).toBe("Too large");
    expect(e.field).toBeUndefined();
  });

  it("blind: an escaped control character in a description is structure, then Control character", () => {
    const e = fault(
      parseCatalog(
        String.raw`{"service": "atta", "permissions": [{"name": "a.b", "description": "x\u0007"}]}`,
      ),
    );
    expect(e.reason).toBe("Control character");
    expect(e.field).toBe("description");
  });
});

describe("newCatalog rules", () => {
  const ok: Definition = { name: "jobs.retry", description: "Retry" };

  it.each<[string, string]>([
    ["", "Empty segment"],
    ["Atta", "Invalid character"],
    ["at.ta", "Invalid character"],
    ["a".repeat(32), "Segment too long"],
    ["9atta", "Segment must start with a letter"],
    ["all", "Reserved word"],
  ])("blind: service %j is %s with field service", (service, reason) => {
    const e = fault(newCatalog(service, [ok]));
    expect(e.kind).toBe("invalid_catalog");
    expect(e.reason).toBe(reason);
    expect(e.field).toBe("service");
    expect(e.index).toBeUndefined();
  });

  it("blind: the service is checked before the definitions, then No permissions and Too many permissions", () => {
    expect(fault(newCatalog("all", [])).reason).toBe("Reserved word");
    const none = fault(newCatalog("atta", []));
    expect([none.reason, none.field, none.index]).toEqual([
      "No permissions",
      "permissions",
      undefined,
    ]);
    const many = Array.from({ length: limits.maxCatalogPermissions + 1 }, (_, i) => ({
      name: `d${i}.act`,
      description: "x",
    }));
    expect(fault(newCatalog("atta", many)).reason).toBe("Too many permissions");
    expect(must(newCatalog("atta", many.slice(1))).permissions()).toHaveLength(1024);
  });

  it.each<[string, string]>([
    ["", "Empty"],
    [`${"a".repeat(32)}.${"b".repeat(31)}`, "Too long"],
    [`${"A".repeat(32)}.${"b".repeat(31)}`, "Too long"],
    ["Jobs.retry", "Invalid character"],
    ["jobs-x.retry", "Invalid character"],
    ["jobs:retry", "Invalid character"],
    ["jobs", "Not domain.action"],
    ["jobs.retry.all", "Not domain.action"],
    ["jobs.", "Empty segment"],
    ["1jobs.retry", "Segment must start with a letter"],
    [`${"a".repeat(32)}.b`, "Segment too long"],
    ["all.retry", "Reserved word"],
    ["jobs.all", "Reserved word"],
  ])("blind: name %j is %s with field name and the permission's index", (name, reason) => {
    const e = fault(newCatalog("atta", [ok, { name, description: "d" }]));
    expect(e.reason).toBe(reason);
    expect(e.field).toBe("name");
    expect(e.index).toBe(1);
    expect(e.definition).toBeUndefined();
  });

  it("blind: a 63-byte name is the longest accepted", () => {
    expect(
      newCatalog("atta", [{ name: `${"a".repeat(31)}.${"b".repeat(31)}`, description: "d" }]).ok,
    ).toBe(true);
  });

  it("blind: Repeated name names the later occurrence's index", () => {
    const e = fault(newCatalog("atta", [ok, { name: "agents.edit", description: "d" }, ok]));
    expect(e.reason).toBe("Repeated name");
    expect(e.field).toBe("name");
    expect(e.index).toBe(2);
  });

  it.each<[string, string]>([
    ["", "Empty"],
    ["x".repeat(257), "Too long"],
    ["\u00e9".repeat(129), "Too long"],
    ["tab\there", "Control character"],
    ["nul\u0000", "Control character"],
    ["del\u007f", "Control character"],
    ["c1\u0085", "Control character"],
    ["c1\u009f", "Control character"],
  ])(
    "blind: description %j is %s with field description, index and definition",
    (description, reason) => {
      const e = fault(newCatalog("atta", [ok, { name: "agents.edit", description }]));
      expect(e.reason).toBe(reason);
      expect(e.field).toBe("description");
      expect(e.index).toBe(1);
      expect(e.definition).toBe("agents.edit");
    },
  );

  it("blind: descriptions up to 256 UTF-8 bytes are accepted, and non-control Unicode is fine", () => {
    expect(newCatalog("atta", [{ name: "a.b", description: "x".repeat(256) }]).ok).toBe(true);
    expect(newCatalog("atta", [{ name: "a.b", description: "\u00e9".repeat(128) }]).ok).toBe(true);
    expect(newCatalog("atta", [{ name: "a.b", description: "no\u00a0break \u{1F600}" }]).ok).toBe(
      true,
    );
  });

  it.each<[string[], string]>([
    [Array.from({ length: 33 }, (_, i) => `s${i}`), "Too many scopes"],
    // the count is checked before any scope is looked at
    [["BAD", ...Array.from({ length: 32 }, (_, i) => `s${i}`)], "Too many scopes"],
    [["selected", "selected"], "Repeated scope"],
    [["Sel"], "Invalid character"],
    [["1x"], "Segment must start with a letter"],
    [[""], "Empty segment"],
    [["a".repeat(32)], "Segment too long"],
  ])("blind: scopes %j are %s with field scopes", (scopes, reason) => {
    const e = fault(newCatalog("atta", [ok, { name: "agents.edit", description: "d", scopes }]));
    expect(e.reason).toBe(reason);
    expect(e.field).toBe("scopes");
    expect(e.index).toBe(1);
  });

  it("blind: 32 scopes, all and own are accepted; the description is checked before the scopes", () => {
    const scopes = Array.from({ length: 32 }, (_, i) => `s${i}`);
    expect(newCatalog("atta", [{ name: "a.b", description: "d", scopes }]).ok).toBe(true);
    expect(newCatalog("atta", [{ name: "a.b", description: "d", scopes: ["all", "own"] }]).ok).toBe(
      true,
    );
    expect(
      fault(newCatalog("atta", [{ name: "a.b", description: "", scopes: ["BAD"] }])).reason,
    ).toBe("Empty");
  });

  it("blind: absent and empty scopes are the same: a permission without scope", () => {
    const c = must(newCatalog("atta", [{ name: "a.b", description: "d", scopes: [] }]));
    expect(c.check(must(newGrant("atta:a.b"))).ok).toBe(true);
    expect(fault(c.check(must(newGrant("atta:a.b.all")))).reason).toBe("Scope not allowed");
  });

  it("blind: newCatalog throws a TypeError when not given a list", () => {
    expect(() => newCatalog("atta", {} as unknown as Definition[])).toThrow(TypeError);
    expect(() => newCatalog("atta", null as unknown as Definition[])).toThrow(TypeError);
  });
});

describe("check", () => {
  it.each<[string, string[], string]>([
    ["other:jobs.retry", [], "Other service"],
    ["atta:jobs.cancel", [], "Unknown permission"],
    ["atta:jobs.retry.all", [], "Scope not allowed"],
    ["atta:agents.edit", [], "Scope required"],
    ["atta:agents.read.all", [], "Scope not admitted"],
    ["atta:agents.edit.pinned", ["1"], "Scope not admitted"],
  ])("blind: a grant of %s is not_in_catalog %s", (text, resources, reason) => {
    const e = fault(catalog.check(must(newGrant(text, resources))));
    expect(e.kind).toBe("not_in_catalog");
    expect(e.code).toBe(91806);
    expect(e.reason).toBe(reason);
    expect(e.permission).toBe(text);
    expect(e.message.startsWith("91806 The permission is not in the catalog")).toBe(true);
  });

  it("blind: declared grants are accepted, own like any scope", () => {
    for (const g of [
      must(newGrant("atta:jobs.retry")),
      must(newGrant("atta:agents.edit.all")),
      must(newGrant("atta:agents.edit.own")),
      must(newGrant("atta:agents.edit.selected", ["1"])),
      must(newGrant("atta:agents.read.own")),
    ]) {
      expect(catalog.check(g).ok).toBe(true);
    }
  });

  it("blind: a denial is held to the grant's rules, except that denying all needs only declared scopes", () => {
    expect(catalog.check(must(newDenial("atta:agents.read.all"))).ok).toBe(true);
    expect(catalog.check(must(newDenial("atta:agents.read.selected", ["1"]))).ok).toBe(true);
    expect(catalog.check(must(newDenial("atta:jobs.retry"))).ok).toBe(true);
    expect(fault(catalog.check(must(newDenial("atta:agents.read.teams", ["1"])))).reason).toBe(
      "Scope not admitted",
    );
    expect(fault(catalog.check(must(newDenial("atta:agnets.edit.all")))).reason).toBe(
      "Unknown permission",
    );
    expect(fault(catalog.check(must(newDenial("atta:jobs.retry.all")))).reason).toBe(
      "Scope not allowed",
    );
    expect(fault(catalog.check(must(newDenial("atta:agents.edit")))).reason).toBe("Scope required");
    expect(fault(catalog.check(must(newDenial("other:agents.edit.all")))).reason).toBe(
      "Other service",
    );
  });

  it("blind: a forged grant is invalid_grant Zero grant; the zero catalog refuses as Zero catalog", () => {
    const forged = Object.create(Grant.prototype) as Grant;
    const e = fault(catalog.check(forged));
    expect([e.kind, e.reason, e.permission]).toEqual(["invalid_grant", "Zero grant", undefined]);
    const z = fault(zeroCatalog.check(must(newGrant("atta:jobs.retry"))));
    expect(z.kind).toBe("invalid_catalog");
    expect(z.reason).toBe("Zero catalog");
    expect(z.field).toBeUndefined();
    expect(z.message).toBe("91805 Invalid permission catalog reason=Zero catalog");
    expect(zeroCatalog.service).toBe("");
    expect(zeroCatalog.permissions()).toEqual([]);
  });
});

describe("checkSet and admit", () => {
  const readme = must(
    parseCatalog(`{"service": "atta", "permissions": [
      {"name": "jobs.retry", "description": "Retry a failed job"},
      {"name": "agents.edit", "description": "Edit an agent", "scopes": ["all", "selected"]}]}`),
  );
  const loaded = set(`["atta:jobs.retry", "atta:agents.edit.own", "atta:reports.read",
    {"permission": "atta:agents.edit.selected", "resources": ["12"]}]`);

  it("blind: checkSet returns the first failure in canonical order with its permission", () => {
    const e = fault(readme.checkSet(loaded));
    expect(e.kind).toBe("not_in_catalog");
    expect(`${e.permission}: ${e.reason}`).toBe("atta:agents.edit.own: Scope not admitted");
  });

  it("blind: checkSet ignores other services and checks denials too", () => {
    expect(
      readme.checkSet(set(`["other:x.y", {"permission": "other:z.w.all", "deny": true}]`)).ok,
    ).toBe(true);
    expect(readme.checkSet(emptySet).ok).toBe(true);
    const e = fault(
      readme.checkSet(
        set(`["atta:jobs.retry", {"permission": "atta:agnets.edit.all", "deny": true}]`),
      ),
    );
    expect([e.permission, e.reason]).toEqual(["atta:agnets.edit.all", "Unknown permission"]);
  });

  it("blind: the zero catalog refuses every set, the empty one included", () => {
    for (const r of [zeroCatalog.checkSet(emptySet), zeroCatalog.checkSet(loaded)]) {
      const e = fault(r);
      expect([e.kind, e.reason]).toEqual(["invalid_catalog", "Zero catalog"]);
    }
    expect(fault(zeroCatalog.admit(loaded)).reason).toBe("Zero catalog");
    expect(fault(zeroCatalog.admit(emptySet)).reason).toBe("Zero catalog");
  });

  it("blind: admit keeps what the catalog admits and reports the rest in canonical order", () => {
    const a = must(readme.admit(loaded));
    expect(a.admitted.toCanonicalJSON()).toBe(
      `[{"permission":"atta:agents.edit.selected","resources":["12"]},"atta:jobs.retry"]`,
    );
    expect(a.refused.map((r) => `${r.permission} (${r.reason})`)).toEqual([
      "atta:agents.edit.own (Scope not admitted)",
      "atta:reports.read (Unknown permission)",
    ]);
  });

  it("blind: admit keeps every denial of its service, declared or not; other services are in neither", () => {
    const s = set(`["atta:agents.edit.all", "atta:agents.edit.own", "other:jobs.retry",
      {"permission": "atta:agents.edit.selected", "resources": ["9"], "deny": true},
      {"permission": "atta:reports.read", "deny": true},
      {"permission": "atta:agents.edit.pinned", "resources": ["3"], "deny": true},
      {"permission": "other:x.y.all", "deny": true}]`);
    const a = must(readme.admit(s));
    expect(a.admitted.toCanonicalJSON()).toBe(
      `["atta:agents.edit.all",{"permission":"atta:agents.edit.pinned","resources":["3"],"deny":true},` +
        `{"permission":"atta:agents.edit.selected","resources":["9"],"deny":true},` +
        `{"permission":"atta:reports.read","deny":true}]`,
    );
    expect(a.refused).toEqual([
      { permission: "atta:agents.edit.own", reason: "Scope not admitted" },
    ]);
    // the kept denials still win, the admitted all grant still answers, other services are gone
    const on9 = must(mustRequire("atta:agents.edit.selected").on("9"));
    const on3 = must(mustRequire("atta:agents.edit.selected").on("3"));
    expect(allows(a.admitted, on9.owned(true))).toBe(false);
    expect(allows(a.admitted, on3)).toBe(false);
    expect(allows(s, must(mustRequire("atta:agents.edit.selected").on("5")).owned(true))).toBe(
      true,
    );
    expect(allows(a.admitted, must(mustRequire("atta:agents.edit.selected").on("5")))).toBe(true);
    expect(a.admitted.can("other:jobs.retry")).toBe(false);
    // checkSet of the same set refuses it over the first entry Check refuses
    expect(fault(readme.checkSet(s)).permission).toBe("atta:agents.edit.own");
  });

  it("blind: a dropped own or all grant stops reaching past its text once admitted", () => {
    const s = set(`["atta:agents.edit.own", "atta:jobs.retry.all"]`);
    const on5 = must(mustRequire("atta:agents.edit.selected").on("5")).owned(true);
    expect(allows(s, on5)).toBe(true);
    const a = must(readme.admit(s));
    expect(a.admitted.size).toBe(0);
    expect(allows(a.admitted, on5)).toBe(false);
    expect(a.refused.map((r) => r.reason)).toEqual(["Scope not admitted", "Scope not allowed"]);
  });

  it("blind: admit of what admit returned gives it back and refuses nothing", () => {
    const once = must(readme.admit(loaded)).admitted;
    const twice = must(readme.admit(once));
    expect(twice.refused).toEqual([]);
    expect(twice.admitted.toCanonicalJSON()).toBe(once.toCanonicalJSON());
    expect(readme.checkSet(once).ok).toBe(true);
  });
});
