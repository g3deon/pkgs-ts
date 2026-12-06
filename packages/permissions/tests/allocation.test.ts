import { PerformanceObserver } from "node:perf_hooks";
import { describe, expect, it } from "vitest";
import {
  allows,
  denies,
  mustRequire,
  newRequirement,
  type PermissionSet,
  parseSet,
  type Requirement,
} from "../src/index.js";

/**
 * The hot paths promise to allocate nothing. Node cannot count allocated bytes, but it reports every
 * garbage collection: a loop that allocates even 16 bytes per call runs a scavenge every million
 * calls or so, and a loop that allocates nothing runs none. The control loop proves the method sees
 * allocation at all.
 */
async function collections(run: () => void): Promise<number> {
  let count = 0;
  const observer = new PerformanceObserver((list) => {
    count += list.getEntries().length;
  });
  observer.observe({ entryTypes: ["gc"] });
  run();
  await new Promise((resolve) => setTimeout(resolve, 20));
  count += observer.takeRecords().length;
  observer.disconnect();
  return count;
}

const must = <T>(r: { ok: true; value: T } | { ok: false }): T => {
  if (!r.ok) throw new Error("unexpected refusal");
  return r.value;
};

const iterations = 400_000;

describe("hot paths allocate nothing", () => {
  const doc = JSON.stringify([
    "atta:jobs.retry",
    "atta:teams.edit.all",
    { permission: "atta:agents.edit.own" },
    { permission: "atta:agents.edit.selected", resources: ["12", "7", "9", "20", "31"] },
    { permission: "atta:agents.read.selected", resources: ["12", "7"], deny: true },
    { permission: "atta:jobs.cancel", deny: true },
    "atta:jobs.cancel",
  ]);
  const withDenials: PermissionSet = must(parseSet(doc));
  const withoutDenials: PermissionSet = must(
    parseSet(
      '["atta:jobs.retry",{"permission":"atta:agents.edit.selected","resources":["12","7"]}]',
    ),
  );
  const edit = mustRequire("atta:agents.edit.selected");
  const hit: Requirement = must(edit.on("7")).owned(false);
  const miss: Requirement = must(edit.on("8"));
  const owned: Requirement = must(mustRequire("atta:agents.edit.own").on("5")).owned(true);
  const retry = mustRequire("atta:jobs.retry");
  const denied: Requirement = must(mustRequire("atta:agents.read.selected").on("7"));
  const coverage = withDenials.coverage("atta:agents.edit.selected");
  const denial = withDenials.denied("atta:agents.read.selected");

  it("the method sees allocation", async () => {
    let keep: object | undefined;
    const gcs = await collections(() => {
      for (let i = 0; i < iterations * 10; i++) keep = { i, j: [i] };
    });
    expect(keep).toBeDefined();
    expect(gcs).toBeGreaterThan(0);
  });

  it("allows, denies, can, covers", async () => {
    let sink = 0;
    const gcs = await collections(() => {
      for (let i = 0; i < iterations; i++) {
        if (allows(withDenials, hit)) sink++;
        if (allows(withDenials, miss)) sink++;
        if (allows(withDenials, owned)) sink++;
        if (allows(withDenials, denied)) sink++;
        if (allows(withoutDenials, hit)) sink++;
        if (allows(withoutDenials, retry)) sink++;
        if (denies(withDenials, denied)) sink++;
        if (denies(withoutDenials, miss)) sink++;
        if (withDenials.can("atta:jobs.retry")) sink++;
        if (withDenials.can("atta:jobs.cancel")) sink++;
        if (withDenials.can("atta:not.there")) sink++;
        if (coverage.covers("12", false)) sink++;
        if (denial.covers("7")) sink++;
      }
    });
    expect(sink).toBeGreaterThan(0);
    expect(gcs).toBe(0);
  });

  it("the cold path does allocate, as it should (building a requirement)", async () => {
    let sink = 0;
    const gcs = await collections(() => {
      for (let i = 0; i < iterations / 4; i++) {
        if (newRequirement("atta:agents.edit.selected", "7").ok) sink++;
      }
    });
    expect(sink).toBeGreaterThan(0);
    expect(gcs).toBeGreaterThan(0);
  });
});
