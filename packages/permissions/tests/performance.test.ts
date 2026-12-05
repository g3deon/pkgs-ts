import { describe, expect, it } from "vitest";
import { allows, limits, mustRequire, parseSet } from "../src/index.js";
import { intern } from "../src/intern.js";

/** The fastest of a few runs: the least disturbed by the machine, which is what a ratio needs. */
function fastest(run: () => void, rounds = 7): number {
  run();
  let best = Number.POSITIVE_INFINITY;
  for (let i = 0; i < rounds; i++) {
    const start = performance.now();
    run();
    best = Math.min(best, performance.now() - start);
  }
  return best;
}

const must = <T>(r: { ok: true; value: T } | { ok: false }): T => {
  if (!r.ok) throw new Error("unexpected refusal");
  return r.value;
};

const resources = (count: number): string[] => Array.from({ length: count }, (_, i) => `${i}`);

describe("the work grows with the document, never faster", () => {
  // A timing test is flaky by nature, so it asks little: eight times the document may cost at most
  // three times what linear growth would (24x), where a pass over every pair would cost 64x.
  const GROWTH = 8;
  const MARGIN = 24;

  it("parseSet, as the grants grow", () => {
    const grants = (count: number) =>
      JSON.stringify(
        Array.from({ length: count }, (_, i) => ({
          permission: `atta:d${i}.p.selected`,
          resources: resources(8),
        })),
      );
    const small = grants(limits.maxGrants / GROWTH);
    const big = grants(limits.maxGrants);
    const ratio = fastest(() => parseSet(big)) / fastest(() => parseSet(small));
    expect(ratio).toBeLessThan(MARGIN);
  });

  it("parseSet, as the resources of one grant grow", () => {
    const grant = (count: number) =>
      JSON.stringify([{ permission: "atta:agents.edit.selected", resources: resources(count) }]);
    const small = grant(limits.maxResources / GROWTH);
    const big = grant(limits.maxResources);
    const ratio = fastest(() => parseSet(big)) / fastest(() => parseSet(small));
    expect(ratio).toBeLessThan(MARGIN);
  });

  it("allows costs the same on a list of 1,024 resources as on one of 8 (a search, not a scan)", () => {
    const decide = (count: number) => {
      const set = must(
        parseSet(
          JSON.stringify([
            { permission: "atta:agents.edit.selected", resources: resources(count) },
          ]),
        ),
      );
      const requirement = must(mustRequire("atta:agents.edit.selected").on(`${count - 1}`));
      return () => {
        for (let i = 0; i < 200_000; i++) allows(set, requirement);
      };
    };
    const ratio = fastest(decide(limits.maxResources)) / fastest(decide(8));
    // 128 times the resources: a scan would cost about 128 times as much, a binary search a few more
    // comparisons.
    expect(ratio).toBeLessThan(4);
  });
});

describe("intern", () => {
  it("returns the same text", () => {
    for (const text of ["", "atta:jobs.retry", "__proto__", "constructor", "\u00e9\u20ac", "12"]) {
      expect(intern(text)).toBe(text);
    }
  });
});
