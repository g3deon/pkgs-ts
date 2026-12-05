import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  allows,
  denies,
  mustRequire,
  newDenial,
  newRequirement,
  type PermissionSet,
  parseCatalog,
  parseSet,
  type Requirement,
} from "../../src/index.js";
import {
  catalogDocArb,
  FIXED_CATALOGS,
  fuzzRuns,
  fuzzTimeout,
  grantOf,
  NAMES,
  PROBES,
  params,
  QUERY_TEXTS,
  SERVICES,
  setOf,
  specArb,
  specsArb,
} from "./arbitraries.js";

const RUNS = fuzzRuns();
const TIMEOUT = fuzzTimeout(RUNS, 15);

const resourceScope = (text: string): boolean => {
  const scope = text.split(":")[1]?.split(".")[2];
  return scope !== undefined && scope !== "all";
};

/** Every requirement the generated texts and probes make, owned and not. */
const REQUIREMENTS: readonly { text: string; resource: string; owned: boolean; r: Requirement }[] =
  QUERY_TEXTS.flatMap((text) => {
    const resources = resourceScope(text) ? PROBES : [""];
    return resources.flatMap((resource) => {
      const made = newRequirement(text, resource);
      if (!made.ok) throw new Error(made.error.message);
      return [false, true].map((owned) => ({ text, resource, owned, r: made.value.owned(owned) }));
    });
  });

function answers(set: PermissionSet): { allows: boolean[]; denies: boolean[] } {
  return {
    allows: REQUIREMENTS.map((q) => allows(set, q.r)),
    denies: REQUIREMENTS.map((q) => denies(set, q.r)),
  };
}

describe("allows under fuzzing", () => {
  it(
    "deny wins: whatever a set denies it never allows",
    () => {
      fc.assert(
        fc.property(specsArb, (specs) => {
          const a = answers(setOf(specs));
          a.denies.forEach((d, i) => {
            if (d) expect(a.allows[i]).toBe(false);
          });
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "adding a denial never grants, and never takes a denial away",
    () => {
      fc.assert(
        fc.property(
          specsArb,
          specArb.filter((s) => s.deny),
          (specs, denial) => {
            const before = answers(setOf(specs));
            const after = answers(setOf([...specs, denial]));
            before.allows.forEach((was, i) => {
              if (after.allows[i]) expect(was).toBe(true);
              if (before.denies[i]) expect(after.denies[i]).toBe(true);
            });
          },
        ),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "adding a grant never removes access, and changes no denial",
    () => {
      fc.assert(
        fc.property(
          specsArb,
          specArb.filter((s) => !s.deny),
          (specs, grant) => {
            const before = answers(setOf(specs));
            const after = answers(setOf([...specs, grant]));
            before.allows.forEach((was, i) => {
              if (was) expect(after.allows[i]).toBe(true);
            });
            expect(after.denies).toEqual(before.denies);
          },
        ),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "own is never deniable, built or read",
    () => {
      fc.assert(
        fc.property(fc.constantFrom(...SERVICES), fc.constantFrom(...NAMES), (s, n) => {
          const text = `${s}:${n}.own`;
          const d = newDenial(text);
          expect(!d.ok && d.error.reason).toBe("Own cannot be denied");
          const p = parseSet(JSON.stringify([{ permission: text, deny: true }]));
          expect(!p.ok && p.error.reason).toBe("Own cannot be denied");
        }),
        params(Math.min(RUNS, 50)),
      );
    },
    TIMEOUT,
  );

  it(
    "coverage, denied and can agree with allows and denies on every sampled resource",
    () => {
      fc.assert(
        fc.property(specsArb, (specs) => {
          const set = setOf(specs);
          // One expect per run, not hundreds: the disagreements are collected and compared at once.
          const wrong: string[] = [];
          const agree = (what: string, a: boolean, b: boolean) => {
            if (a !== b) wrong.push(what);
          };
          for (const text of QUERY_TEXTS) {
            if (resourceScope(text)) {
              const cov = set.coverage(text);
              const den = set.denied(text);
              const listed = cov.resources();
              for (const resource of PROBES) {
                const r = newRequirement(text, resource);
                if (!r.ok) throw new Error(r.error.message);
                for (const owned of [false, true]) {
                  agree(
                    `covers ${text} ${resource} ${owned}`,
                    cov.covers(resource, owned),
                    allows(set, r.value.owned(owned)),
                  );
                }
                agree(`denied ${text} ${resource}`, den.covers(resource), denies(set, r.value));
                if (listed.includes(resource))
                  agree(`listed ${text} ${resource}`, allows(set, r.value), true);
              }
              for (const id of cov.except()) agree(`except ${text} ${id}`, den.covers(id), true);
            } else {
              const r = mustRequire(text);
              agree(`can ${text}`, set.can(text), allows(set, r));
              const den = set.denied(text);
              const isAll = text.endsWith(".all");
              agree(
                `denies ${text}`,
                denies(set, r),
                den.all || (isAll && den.resources().length > 0),
              );
            }
          }
          expect(wrong).toEqual([]);
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "admit keeps a subset, denies exactly what the set denies, and splits own-service grants",
    () => {
      fc.assert(
        fc.property(
          specsArb,
          fc.oneof(fc.constantFrom(...FIXED_CATALOGS), catalogDocArb),
          (specs, doc) => {
            const cat = parseCatalog(doc);
            if (!cat.ok) return;
            const set = setOf(specs);
            const result = cat.value.admit(set);
            expect(result.ok).toBe(true);
            if (!result.ok) return;
            const { admitted, refused } = result.value;
            const prefix = `${cat.value.service}:`;
            const before = answers(set);
            const after = answers(admitted);
            const wrong = REQUIREMENTS.filter((q, i) => {
              if (after.allows[i] && !before.allows[i]) return true;
              if (q.text.startsWith(prefix)) return after.denies[i] !== before.denies[i];
              return after.allows[i] || after.denies[i];
            }).map((q) => `${q.text} ${q.resource} ${q.owned}`);
            expect(wrong).toEqual([]);
            const own = set.grants().filter((g) => `${g.permission}`.startsWith(prefix));
            const keptGrants = admitted
              .grants()
              .filter((g) => !g.isDenial)
              .map((g) => `${g.permission}`);
            const refusedTexts = refused.map((r) => r.permission);
            expect([...keptGrants, ...refusedTexts].sort()).toEqual(
              own
                .filter((g) => !g.isDenial)
                .map((g) => `${g.permission}`)
                .sort(),
            );
            expect(keptGrants.filter((t) => refusedTexts.includes(t))).toEqual([]);
            expect(
              admitted
                .grants()
                .filter((g) => g.isDenial)
                .map((g) => `${g.permission}`),
            ).toEqual(own.filter((g) => g.isDenial).map((g) => `${g.permission}`));
            if (cat.value.checkSet(set).ok) expect(refused).toEqual([]);
            for (const g of admitted.grants())
              if (!g.isDenial) expect(cat.value.check(g).ok).toBe(true);
            for (const r of refused) expect(r.reason).not.toBe("");
          },
        ),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  // known: P1 (Denied.covers fails open on a non-string) — flip to it() when fixed
  it.fails(
    "Denied.covers never reads a denied ID passed as a number as not denied (P1)",
    () => {
      fc.assert(
        fc.property(
          fc.uniqueArray(fc.integer({ min: 1, max: 99999 }).map(String), {
            minLength: 2,
            maxLength: 8,
          }),
          (ids) => {
            const set = setOf([{ text: "atta:agents.edit.selected", resources: ids, deny: true }]);
            const den = set.denied("atta:agents.edit.selected");
            for (const id of ids) expect(den.covers(Number(id) as unknown as string)).toBe(true);
          },
        ),
        params(Math.min(RUNS, 300)),
      );
    },
    TIMEOUT,
  );

  it(
    "a grant built from a spec is the grant the document of that spec reads",
    () => {
      fc.assert(
        fc.property(specArb, (spec) => {
          const g = grantOf(spec);
          const doc = JSON.stringify([
            spec.resources.length === 0 && !spec.deny
              ? spec.text
              : {
                  permission: spec.text,
                  ...(spec.resources.length ? { resources: spec.resources } : {}),
                  ...(spec.deny ? { deny: true } : {}),
                },
          ]);
          const s = parseSet(doc);
          expect(s.ok).toBe(true);
          if (!s.ok) return;
          const [only] = s.value.grants();
          expect(`${only?.permission}`).toBe(`${g.permission}`);
          expect(only?.isDenial).toBe(g.isDenial);
          expect(only?.resources()).toEqual(g.resources());
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );
});
