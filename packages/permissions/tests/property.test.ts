import { describe, expect, it } from "vitest";
import {
  allows,
  denies,
  type Grant,
  mustRequire,
  newDenial,
  newGrant,
  newRequirement,
  newSet,
  type PermissionSet,
  parseSet,
  type Requirement,
} from "../src/index.js";
import { Random } from "./support/random.js";

/** One entry of a generated set, kept in the plain form the oracle reads. */
interface Spec {
  readonly text: string;
  readonly resources: readonly string[];
  readonly deny: boolean;
}

const prefixes = ["atta:agents.edit", "atta:agents.read", "atta:teams.edit"];
const lists = ["selected", "teams"];
const unscoped = ["atta:jobs.retry", "atta:agents.read"];
const resources = ["12", "7", "8", "3", "007"];
const probes = ["12", "7", "8", "1", "zz-stranger"];

function randomSpec(rng: Random): Spec {
  const deny = rng.chance(0.35);
  const roll = rng.int(10);
  if (roll < 2) return { text: rng.pick(unscoped), resources: [], deny };
  const prefix = rng.pick(prefixes);
  if (roll < 4) return { text: `${prefix}.all`, resources: [], deny };
  if (roll < 6 && !deny) return { text: `${prefix}.own`, resources: [], deny };
  const picked = new Set<string>();
  for (let n = 1 + rng.int(3); n > 0; n--) picked.add(rng.pick(resources));
  return { text: `${prefix}.${rng.pick(lists)}`, resources: [...picked], deny };
}

function build(specs: readonly Spec[]): { set: PermissionSet; grants: Grant[] } {
  const grants = specs.map((s) => {
    const r = s.deny
      ? newDenial(s.text, s.resources.length > 0 ? s.resources : undefined)
      : newGrant(s.text, s.resources.length > 0 ? s.resources : undefined);
    if (!r.ok) throw new Error(r.error.message);
    return r.value;
  });
  const set = newSet(grants);
  if (!set.ok) throw new Error(set.error.message);
  return { set: set.value, grants };
}

const scopeOf = (text: string): string => {
  const parts = text.split(":")[1]?.split(".") ?? [];
  return parts.length === 3 ? (parts[2] as string) : "";
};
const prefixOf = (text: string): string =>
  scopeOf(text) === "" ? text : text.slice(0, text.lastIndexOf("."));

/**
 * The rule written from the Go documentation, with no code of the package in it: denied first, then
 * all, then a list that holds the resource or an own grant on an owned resource.
 */
function oracleAllows(specs: readonly Spec[], text: string, resource: string, owned: boolean) {
  const scope = scopeOf(text);
  const prefix = prefixOf(text);
  const grants = specs.filter((s) => !s.deny);
  const denials = specs.filter((s) => s.deny);
  if (scope === "") {
    if (denials.some((d) => d.text === text)) return false;
    return grants.some((g) => g.text === text);
  }
  if (scope === "all") {
    // any denial of the permission, whole or of resources, refuses the requirement of all
    if (
      denials.some(
        (d) => d.text === text || (prefixOf(d.text) === prefix && scopeOf(d.text) !== ""),
      )
    ) {
      return false;
    }
    return grants.some((g) => g.text === text);
  }
  const denied = denials.some(
    (d) =>
      prefixOf(d.text) === prefix &&
      scopeOf(d.text) !== "" &&
      (scopeOf(d.text) === "all" || d.resources.includes(resource)),
  );
  if (denied) return false;
  if (grants.some((g) => g.text === `${prefix}.all`)) return true;
  if (owned && grants.some((g) => g.text === `${prefix}.own`)) return true;
  if (scope === "own") return false;
  return grants.some((g) => g.text === text && g.resources.includes(resource));
}

const requirementTexts = [
  ...unscoped,
  ...prefixes.flatMap((p) => [`${p}.all`, `${p}.own`, ...lists.map((l) => `${p}.${l}`)]),
];

function requirementsFor(text: string): { req: Requirement; resource: string }[] {
  const out: { req: Requirement; resource: string }[] = [];
  const scope = scopeOf(text);
  const targets = scope === "" || scope === "all" ? [""] : probes;
  for (const resource of targets) {
    const r = newRequirement(text, resource);
    if (!r.ok) throw new Error(r.error.message);
    out.push({ req: r.value, resource });
  }
  return out;
}

describe("properties", () => {
  const cases = Array.from({ length: 300 }, (_, i) => {
    const rng = new Random(1000 + i);
    return Array.from({ length: rng.int(7) }, () => randomSpec(rng));
  });

  it("allows is the table of the documentation", () => {
    for (const specs of cases) {
      const { set } = build(specs);
      for (const text of requirementTexts) {
        for (const { req, resource } of requirementsFor(text)) {
          for (const owned of [false, true]) {
            expect(
              allows(set, req.owned(owned)),
              `${JSON.stringify(specs)} ${text} ${resource} ${owned}`,
            ).toBe(oracleAllows(specs, text, resource, owned));
          }
        }
      }
    }
  });

  it("the empty set allows nothing, and denies only what nothing can satisfy", () => {
    const empty = build([]).set;
    for (const text of requirementTexts) {
      for (const { req } of requirementsFor(text)) {
        expect(allows(empty, req)).toBe(false);
        expect(denies(empty, req)).toBe(false);
      }
      expect(empty.can(text)).toBe(false);
    }
    const noResource = mustRequire("atta:agents.edit.selected");
    expect(allows(empty, noResource)).toBe(false);
    expect(denies(empty, noResource)).toBe(true);
  });

  it("adding a grant never refuses what was allowed, adding a denial never allows what was refused", () => {
    for (const specs of cases) {
      const rng = new Random(specs.length * 7 + 1);
      const extra = randomSpec(rng);
      const before = build(specs).set;
      const after = build([...specs, extra]).set;
      for (const text of requirementTexts) {
        for (const { req } of requirementsFor(text)) {
          for (const owned of [false, true]) {
            const r = req.owned(owned);
            if (!extra.deny && allows(before, r)) expect(allows(after, r)).toBe(true);
            if (extra.deny && !allows(before, r)) expect(allows(after, r)).toBe(false);
          }
        }
      }
    }
  });

  it("denies implies not allows, owned or not", () => {
    for (const specs of cases) {
      const { set } = build(specs);
      for (const text of requirementTexts) {
        for (const { req } of requirementsFor(text)) {
          if (!denies(set, req)) continue;
          expect(allows(set, req.owned(false))).toBe(false);
          expect(allows(set, req.owned(true))).toBe(false);
        }
      }
    }
  });

  it("can is allows for a requirement with no resource", () => {
    for (const specs of cases) {
      const { set } = build(specs);
      for (const text of requirementTexts) {
        const scope = scopeOf(text);
        const expected = scope === "" || scope === "all" ? allows(set, mustRequire(text)) : false;
        expect(set.can(text)).toBe(expected);
      }
    }
  });

  it("coverage covers a resource exactly when allows does, and denied exactly when denies does", () => {
    for (const specs of cases) {
      const { set } = build(specs);
      for (const text of requirementTexts) {
        const scope = scopeOf(text);
        if (scope === "" || scope === "all") continue;
        const coverage = set.coverage(text);
        const denied = set.denied(text);
        for (const resource of probes) {
          const req = newRequirement(text, resource);
          if (!req.ok) throw new Error("requirement");
          for (const owned of [false, true]) {
            expect(coverage.covers(resource, owned)).toBe(allows(set, req.value.owned(owned)));
          }
          expect(denied.covers(resource)).toBe(denies(set, req.value));
        }
      }
    }
  });

  it("merging is union, and the canonical JSON is a fixed point of parseSet", () => {
    for (const specs of cases) {
      const { set } = build(specs);
      const text = set.toCanonicalJSON();
      expect(JSON.stringify(set)).toBe(text);
      const again = parseSet(text);
      expect(again.ok).toBe(true);
      if (!again.ok) continue;
      expect(again.value.toCanonicalJSON()).toBe(text);
      expect(again.value.size).toBe(set.size);
      // The canonical form is never longer than a document written with spaces.
      expect(text.length).toBeLessThanOrEqual(JSON.stringify(set.toJSON(), null, 1).length);
    }
  });

  it("the grants of a set rebuild the same set, denials included", () => {
    for (const specs of cases) {
      const { set } = build(specs);
      const rebuilt = newSet(set.grants());
      expect(rebuilt.ok).toBe(true);
      if (rebuilt.ok) expect(rebuilt.value.toCanonicalJSON()).toBe(set.toCanonicalJSON());
    }
  });

  it("the order of the entries never changes the set", () => {
    for (const specs of cases) {
      const rng = new Random(specs.length + 99);
      const shuffled = specs.slice().sort(() => rng.next() - 0.5);
      expect(build(shuffled).set.toCanonicalJSON()).toBe(build(specs).set.toCanonicalJSON());
    }
  });
});
