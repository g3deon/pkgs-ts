import { describe, expect, it } from "vitest";
import {
  allows,
  denies,
  type Extent,
  newRequirement,
  type PermissionSet,
  parseCatalog,
  parsePermission,
  parseSet,
  type Requirement,
} from "../src/index.js";
import { jsonOf, member } from "./support/rawjson.js";
import {
  bool,
  capsCatalogDocument,
  capsDocument,
  catalog,
  documentOf,
  expectFault,
  group,
  groupNames,
  list,
  num,
  rawOf,
  set,
  str,
  version,
  wantPairs,
} from "./support/vectors.js";

const mustRequirement = (permission: string, resource: string): Requirement => {
  const r = newRequirement(permission, resource);
  if (!r.ok) throw new Error(`newRequirement(${permission}, ${resource}): ${r.error.message}`);
  return r.value;
};

const allowsOn = (s: PermissionSet, permission: string, resource: string, owned: boolean) =>
  allows(s, mustRequirement(permission, resource).owned(owned));

/** A grant vector is a one-element set, and a failure is that element's: grant 0. */
function checkSetOutcome(v: ReturnType<typeof group>[number], doc: string, failIndex?: number) {
  const r = parseSet(doc);
  if (!bool(v, "valid")) {
    const pairs = wantPairs(v);
    expectFault(
      r,
      str(v, "error"),
      str(v, "reason"),
      failIndex === undefined ? pairs : { ...pairs, grant: String(failIndex) },
    );
    return;
  }
  expect(r.ok, r.ok ? "" : r.error.message).toBe(true);
  if (!r.ok) return;
  const canonical = member(v, "canonical");
  if (canonical === undefined) return;
  const want = jsonOf<string>(canonical);
  expect(r.value.toCanonicalJSON()).toBe(want);
  expect(JSON.stringify(r.value)).toBe(want);
  // The canonical form is read back to itself.
  const again = parseSet(want);
  expect(again.ok).toBe(true);
  if (again.ok) expect(again.value.toCanonicalJSON()).toBe(want);
}

describe("vectors.json", () => {
  it("is the version this suite was written for", () => {
    expect(version()).toBe(2);
  });

  it("has a runner for every group", () => {
    const covered = new Set([
      "version",
      "notes",
      "permission",
      "grant",
      "set",
      "requirement",
      "allows",
      "resources",
      "catalog",
      "check",
      "check_set",
      "caps",
      "admit",
      "denies",
      "coverage",
      "denied",
    ]);
    expect(groupNames().filter((n) => !covered.has(n))).toEqual([]);
    const kinds = new Set([
      "grants",
      "resources",
      "merged_resources",
      "bytes",
      "catalog_permissions",
      "repeated_grants",
      "repeated_resources",
      "grants_after_bad",
      "resources_after_bad",
      "grants_then_number",
      "bytes_unclosed",
      "resources_bad_text",
      "resources_scope_all",
      "denied_resources",
      "merged_denied_resources",
      "grant_and_denial",
      "grants_and_denials",
      "repeated_denials",
      "denied_scopes",
      "own_denied_resources",
      "resources_scope_own",
      "denied_resources_bad_deny",
    ]);
    for (const v of group("caps")) expect(kinds.has(str(v, "kind")), str(v, "kind")).toBe(true);
  });

  describe("permission", () => {
    for (const v of group("permission")) {
      it(JSON.stringify(str(v, "text")), () => {
        const text = str(v, "text");
        const r = parsePermission(text);
        if (!bool(v, "valid")) {
          expectFault(r, str(v, "error"), str(v, "reason"), { grant: "-" });
          return;
        }
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.value.toString()).toBe(text);
        expect(r.value.service).toBe(str(v, "service"));
        expect(r.value.name).toBe(str(v, "name"));
        expect(r.value.scope).toBe(str(v, "scope"));
      });
    }
  });

  describe("grant", () => {
    group("grant").forEach((v, i) => {
      it(String(i), () => {
        const doc = `[${rawOf(v, "json")}]`;
        checkSetOutcome(v, doc, bool(v, "valid") ? undefined : 0);
      });
    });
  });

  describe("set", () => {
    group("set").forEach((v, i) => {
      it(String(i), () => checkSetOutcome(v, documentOf(v)));
    });
  });

  describe("caps (sets)", () => {
    let ran = 0;
    group("caps").forEach((v, i) => {
      const kind = str(v, "kind");
      if (kind === "catalog_permissions") return;
      ran++;
      it(`${i}_${kind}`, () => {
        const doc = capsDocument(v);
        if (kind === "bytes" || kind === "bytes_unclosed") expect(doc.length).toBe(num(v, "size"));
        checkSetOutcome(v, doc);
      });
    });
    it("ran vectors", () => expect(ran).toBeGreaterThan(0));
  });

  describe("requirement", () => {
    group("requirement").forEach((v, i) => {
      it(String(i), () => {
        const permission = str(v, "permission");
        const resource = str(v, "resource");
        const r = newRequirement(permission, resource);
        if (!bool(v, "valid")) {
          // An invalid requirement names its permission; a text that is not one never appears.
          const pairs = { grant: "-", permission: "-" };
          if (str(v, "error") === "invalid_requirement") pairs.permission = permission;
          expectFault(r, str(v, "error"), str(v, "reason"), pairs);
          return;
        }
        expect(r.ok).toBe(true);
        if (!r.ok) return;
        expect(r.value.permission).toBe(permission);
        expect(r.value.resource).toBe(resource);
      });
    });
  });

  describe("allows", () => {
    group("allows").forEach((v, i) => {
      it(String(i), () => {
        const s = set(rawOf(v, "granted"));
        const permission = str(v, "permission");
        const resource = str(v, "resource");
        const req = mustRequirement(permission, resource).owned(bool(v, "owned"));
        expect(allows(s, req)).toBe(bool(v, "allowed"));
        // can is allows for a requirement with no resource.
        if (resource === "") expect(s.can(permission)).toBe(bool(v, "allowed"));
      });
    });
  });

  describe("denies", () => {
    group("denies").forEach((v, i) => {
      it(String(i), () => {
        const s = set(rawOf(v, "granted"));
        const req = mustRequirement(str(v, "permission"), str(v, "resource"));
        expect(denies(s, req)).toBe(bool(v, "denied"));
        // Wherever it does, allows of the same set and requirement is false, owned or not.
        if (bool(v, "denied")) {
          expect(allows(s, req.owned(false))).toBe(false);
          expect(allows(s, req.owned(true))).toBe(false);
        }
      });
    });
  });

  describe("resources", () => {
    group("resources").forEach((v, i) => {
      it(String(i), () => {
        const c = set(rawOf(v, "granted")).coverage(str(v, "permission"));
        const resources = list(v, "resources");
        let want: Extent = "none";
        let wantResources: string[] = [];
        if (bool(v, "all")) want = "all";
        else if (resources.length > 0) {
          want = "some";
          wantResources = resources;
        }
        expect(c.extent).toBe(want);
        expect(c.resources()).toEqual(wantResources);
      });
    });
  });

  describe("coverage", () => {
    const extents = [
      "none",
      "some",
      "all",
      "own",
      "some or own",
      "own except",
      "some or own except",
      "all except",
    ];
    group("coverage").forEach((v, i) => {
      it(String(i), () => {
        expect(extents).toContain(str(v, "extent"));
        const permission = str(v, "permission");
        const s = set(rawOf(v, "granted"));
        const c = s.coverage(permission);
        expect(c.extent).toBe(str(v, "extent"));
        expect(c.resources()).toEqual(list(v, "resources"));
        expect(c.except()).toEqual(list(v, "except"));
        // What the coverage says of one resource is what allows says, when the permission is one.
        if (!newRequirement(permission, "1").ok) return;
        const probes = ["zz-stranger", ...list(v, "resources"), ...list(v, "except")];
        for (const r of probes) {
          for (const owned of [false, true]) {
            expect(c.covers(r, owned), `${permission} ${r} owned ${owned}`).toBe(
              allowsOn(s, permission, r, owned),
            );
          }
        }
      });
    });
  });

  describe("denied", () => {
    group("denied").forEach((v, i) => {
      it(String(i), () => {
        const d = set(rawOf(v, "granted")).denied(str(v, "permission"));
        expect(d.all).toBe(bool(v, "all"));
        expect(d.resources()).toEqual(list(v, "resources"));
        for (const r of list(v, "resources")) expect(d.covers(r)).toBe(true);
      });
    });
  });

  describe("catalog", () => {
    group("catalog").forEach((v, i) => {
      it(String(i), () => {
        const r = parseCatalog(documentOf(v));
        if (!bool(v, "valid")) {
          expectFault(r, str(v, "error"), str(v, "reason"), wantPairs(v));
          return;
        }
        expect(r.ok, r.ok ? "" : r.error.message).toBe(true);
        if (!r.ok) return;
        expect(r.value.service).not.toBe("");
        expect(r.value.permissions().length).toBeGreaterThan(0);
      });
    });
  });

  describe("check", () => {
    group("check").forEach((v, i) => {
      const c = catalog(rawOf(v, "catalog"));
      const cases = member(v, "cases");
      if (cases?.kind !== "array" || cases.items.length === 0) throw new Error("no cases");
      cases.items.forEach((tc, j) => {
        it(`${i}_${j}`, () => {
          const s = set(`[${rawOf(tc, "grant")}]`);
          const grants = s.grants();
          expect(grants).toHaveLength(1);
          const grant = grants[0];
          if (grant === undefined) return;
          const r = c.check(grant);
          if (bool(tc, "valid")) {
            expect(r.ok, r.ok ? "" : r.error.message).toBe(true);
            return;
          }
          // The fault names the grant's permission, and has no locating pair of a set or catalog.
          expectFault(r, str(tc, "error"), str(tc, "reason"), {
            permission: grant.permission.toString(),
            grant: "-",
            field: "-",
            index: "-",
          });
        });
      });
    });
  });

  describe("check_set", () => {
    group("check_set").forEach((v, i) => {
      const c = catalog(rawOf(v, "catalog"));
      const cases = member(v, "cases");
      if (cases?.kind !== "array" || cases.items.length === 0) throw new Error("no cases");
      cases.items.forEach((tc, j) => {
        it(`${i}_${j}`, () => {
          const r = c.checkSet(set(rawOf(tc, "granted")));
          if (bool(tc, "valid")) {
            expect(r.ok, r.ok ? "" : r.error.message).toBe(true);
            return;
          }
          expectFault(r, str(tc, "error"), str(tc, "reason"), {
            permission: str(tc, "permission"),
            grant: "-",
            field: "-",
            index: "-",
          });
        });
      });
    });
  });

  describe("admit", () => {
    group("admit").forEach((v, i) => {
      const c = catalog(rawOf(v, "catalog"));
      const cases = member(v, "cases");
      if (cases?.kind !== "array" || cases.items.length === 0) throw new Error("no cases");
      cases.items.forEach((tc, j) => {
        it(`${i}_${j}`, () => {
          const admittedText = member(tc, "admitted");
          expect(admittedText).toBeDefined();
          const r = c.admit(set(rawOf(tc, "granted")));
          expect(r.ok).toBe(true);
          if (!r.ok) return;
          expect(r.value.admitted.toCanonicalJSON()).toBe(
            jsonOf<string>(admittedText as NonNullable<typeof admittedText>),
          );
          const refused = member(tc, "refused");
          const want = refused === undefined ? [] : jsonOf<unknown[]>(refused);
          expect(r.value.refused).toEqual(want);
        });
      });
    });
  });

  describe("caps (catalogs)", () => {
    let ran = 0;
    group("caps").forEach((v, i) => {
      if (str(v, "kind") !== "catalog_permissions") return;
      ran++;
      it(String(i), () => {
        const r = parseCatalog(capsCatalogDocument(num(v, "count") ?? 0));
        if (bool(v, "valid")) {
          expect(r.ok, r.ok ? "" : r.error.message).toBe(true);
          return;
        }
        expectFault(r, str(v, "error"), str(v, "reason"), wantPairs(v));
      });
    });
    it("ran vectors", () => expect(ran).toBeGreaterThan(0));
  });
});
