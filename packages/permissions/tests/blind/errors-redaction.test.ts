// Blind tests: the fault codes of module 918, their messages, and that nothing printed holds an ID or a
// refused text.
// Contract: spec/ERRORS-918-permissions.md; README "Errors" and "Security notes" ("Nothing printed holds
// an ID"); design spec "Printing" and "Faults"; types/errors.d.ts.

import {
  faultCodes,
  mustRequire,
  newCatalog,
  newDenial,
  newGrant,
  newRequirement,
  newSet,
  PermissionsError,
  parseCatalog,
  parsePermission,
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
type Inspect = (value: unknown, options?: Record<string, unknown>) => string;
async function loadInspect(): Promise<Inspect> {
  // A variable specifier keeps the test free of a dependency on Node's type declarations.
  const specifier = "node:util";
  const util = (await import(/* @vite-ignore */ specifier)) as { inspect: Inspect };
  return util.inspect;
}

const titles: Record<string, string> = {
  invalid_permission: "Invalid permission",
  invalid_grant: "Invalid grant",
  invalid_set: "Invalid permission set",
  invalid_requirement: "Invalid permission requirement",
  invalid_catalog: "Invalid permission catalog",
  not_in_catalog: "The permission is not in the catalog",
};

describe("module 918", () => {
  it("blind: the six codes are 91801 to 91806 under the vector names", () => {
    expect(faultCodes).toEqual({
      invalid_permission: 91801,
      invalid_grant: 91802,
      invalid_set: 91803,
      invalid_requirement: 91804,
      invalid_catalog: 91805,
      not_in_catalog: 91806,
    });
  });

  it("blind: every fault is a PermissionsError whose code, kind and message prefix agree", () => {
    const catalog = must(newCatalog("atta", [{ name: "jobs.retry", description: "d" }]));
    const errors: PermissionsError[] = [
      fault(parsePermission("atta:jobs.*")),
      fault(newGrant("atta:agents.edit.selected", ["a b"])),
      fault(parseSet("[1]")),
      fault(newRequirement("atta:jobs.retry", "1")),
      fault(newCatalog("all", [])),
      fault(catalog.check(must(newGrant("atta:jobs.cancel")))),
      fault(newDenial("atta:agents.edit.own")),
      fault(zeroCatalog.admit(must(newSet([])))),
    ];
    const kinds = new Set<string>();
    for (const e of errors) {
      expect(e).toBeInstanceOf(PermissionsError);
      expect(e).toBeInstanceOf(Error);
      expect(e.code).toBe(faultCodes[e.kind]);
      expect(e.message.startsWith(`${e.code} ${titles[e.kind]}`)).toBe(true);
      expect(e.message).toContain(`reason=${e.reason}`);
      kinds.add(e.kind);
    }
    expect(kinds.size).toBe(6);
  });

  it("blind: the README's error example, byte for byte", () => {
    const bad = fault(parsePermission("atta:jobs.*"));
    expect(bad.message).toBe("91801 Invalid permission reason=Invalid character");
    expect(bad.kind).toBe("invalid_permission");
    const refused = fault(
      parseSet(
        `["atta:jobs.retry", {"permission": "atta:agents.edit.selected", "resources": ["12", "a b"]}]`,
      ),
    );
    expect(`${refused.reason}, grant ${refused.grant}, resource ${refused.resourceIndex}`).toBe(
      "Invalid resource, grant 1, resource 1",
    );
    const twice = fault(
      parseSet(`[{"permission": "atta:jobs.retry", "permission": "atta:jobs.cancel"}]`),
    );
    expect(twice.reason).toBe("Malformed JSON");
  });

  it("blind: a fault in a set carries its pairs in its message", () => {
    // ambiguity: the pair keys are printed as the Pair type names them (grant, resourceIndex)
    const e = fault(
      parseSet(
        `["atta:jobs.retry", {"permission": "atta:agents.edit.selected", "resources": ["1", "a b"]}]`,
      ),
    );
    expect(e.message).toContain("reason=Invalid resource");
    expect(e.message).toContain("grant=1");
    expect(e.message).toContain("resourceIndex=1");
  });

  it("blind: the zero catalog's fault has no other pair", () => {
    const e = fault(zeroCatalog.checkSet(must(newSet([]))));
    expect(e.message).toBe("91805 Invalid permission catalog reason=Zero catalog");
    expect([e.field, e.index, e.definition, e.permission, e.grant]).toEqual([
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
    ]);
  });
});

describe("redaction", () => {
  const secret = "Zq9SecretId";
  const sel = "atta:agents.edit.selected";
  const granted = must(
    parseSet(`["atta:agents.edit.own",
      {"permission": "${sel}", "resources": ["${secret}", "7"]},
      {"permission": "${sel}", "resources": ["${secret}x"], "deny": true}]`),
  );

  function printed(inspect: Inspect, value: unknown): string[] {
    return [
      String(value),
      `${value as string}`,
      inspect(value),
      inspect(value, { showHidden: true, depth: 10 }),
      inspect({ nested: [value] }, { depth: 10 }),
    ];
  }

  it("blind: no value prints a resource ID through String, templates or util.inspect", async () => {
    const inspect = await loadInspect();
    const onSecret = must(mustRequire(sel).on(secret));
    const values: unknown[] = [
      granted,
      ...granted.grants(),
      onSecret,
      onSecret.owned(true),
      granted.coverage(sel),
      granted.denied(sel),
      must(newDenial(sel, [secret])),
    ];
    for (const v of values) {
      for (const text of printed(inspect, v)) {
        expect(text).not.toContain(secret);
      }
    }
    // the set's own document is the one place IDs are written
    expect(granted.toCanonicalJSON()).toContain(secret);
  });

  it("blind: JSON.stringify of a grant, requirement, coverage or denied writes no ID", () => {
    // ambiguity: only the set documents a toJSON; the others are read as having to write no ID at all
    const values: unknown[] = [
      ...granted.grants(),
      must(mustRequire(sel).on(secret)),
      granted.coverage(sel),
      granted.denied(sel),
    ];
    for (const v of values) {
      expect(JSON.stringify(v) ?? "").not.toContain(secret);
    }
  });

  it("blind: printing tells counts: a set says how many grants and denials, never which", () => {
    const text = String(granted);
    expect(text).not.toContain(secret);
    expect(text).not.toContain("7");
  });

  it("blind: no error holds a refused text, a resource ID or a description", async () => {
    const inspect = await loadInspect();
    const errors: PermissionsError[] = [
      fault(parsePermission("atta:zqsecretword.*")),
      fault(newGrant(sel, ["ok", `${secret} bad`])),
      fault(newGrant("atta:jobs.retry", [secret])),
      fault(newRequirement(sel, `${secret}!`)),
      fault(newRequirement("atta:jobs.retry", secret)),
      fault(must(mustRequire(sel).on(secret)).on(`${secret}?`)),
      fault(parseSet(`["atta:zqsecretword.*"]`)),
      fault(parseSet(`[{"permission": "${sel}", "resources": ["${secret}", "${secret} 2"]}]`)),
      fault(
        parseSet(`[{"permission": "${sel}", "resources": ["${secret}"], "extra": "zqsecretword"}]`),
      ),
      fault(parseSet(`["${secret}`)),
      fault(newCatalog("atta", [{ name: "jobs.retry", description: `${secret}\u0007` }])),
      fault(newCatalog("atta", [{ name: "zqsecretword.Bad", description: "d" }])),
      fault(newCatalog("zqsecretWord", [{ name: "a.b", description: "d" }])),
      fault(
        parseCatalog(
          `{"service": "atta", "permissions": [{"name": "a.b", "description": "${secret}", "x": 1}]}`,
        ),
      ),
    ];
    for (const e of errors) {
      for (const text of [e.message, String(e), JSON.stringify(e), inspect(e), e.stack ?? ""]) {
        expect(text).not.toContain(secret);
        expect(text).not.toContain("zqsecret");
      }
    }
  });
});
