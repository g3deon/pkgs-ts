import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { describe, expect, it } from "vitest";
import { type Grant, newCatalog, parseCatalog, parseSet } from "../src/index.js";
import { Scanner } from "../src/json.js";

const must = <T>(r: { ok: true; value: T } | { ok: false }): T => {
  if (!r.ok) throw new Error("unexpected refusal");
  return r.value;
};

describe("a catalog never reads a scope through the prototype (P3)", () => {
  const polluted = <T>(run: () => T): T => {
    (Object.prototype as Record<string, unknown>)["scopes"] = ["all", "own", "selected"];
    try {
      return run();
    } finally {
      delete (Object.prototype as Record<string, unknown>)["scopes"];
    }
  };

  it("does not admit a scoped grant of a permission declared without scopes", () => {
    const definitions = [{ name: "jobs.retry", description: "Retry a job" }];
    const clean = must(newCatalog("atta", definitions));
    const fromJson = must(
      parseCatalog(
        `{"service":"atta","permissions":[{"name":"jobs.retry","description":"Retry a job"}]}`,
      ),
    );
    for (const catalog of [clean, fromJson]) {
      const refusal = (text: string) => {
        const checked = polluted(() =>
          catalog.check(must(parseSet(`["${text}"]`)).grants()[0] as Grant),
        );
        return checked.ok ? "ok" : checked.error.message;
      };
      expect(refusal("atta:jobs.retry")).toBe("ok");
      expect(refusal("atta:jobs.retry.all")).toContain("Scope not allowed");
    }
    // A catalog built while the prototype is polluted does not give the permission scopes either.
    const built = polluted(() => must(newCatalog("atta", definitions)));
    expect(built.permissions()).toEqual([{ name: "jobs.retry", description: "Retry a job" }]);
  });
});

describe("the string list the scanner keeps is bounded by the cap it was given", () => {
  it("keeps one past the limit, however many empty strings follow", () => {
    const list = (count: number) => `[${Array.from({ length: count }, () => '""').join(",")}]`;
    for (const limit of [0, 1, 3]) {
      const got = new Scanner(list(500)).strings(limit);
      expect(got).toHaveLength(limit + 1);
    }
    expect(new Scanner(list(2)).strings(3)).toHaveLength(2);
    expect(new Scanner(list(0)).strings(3)).toHaveLength(0);
  });
});

describe("a set does not keep the document it was read from alive (P4)", () => {
  // Node reports no per-object size, but the heap after a full collection tells whether a thousand
  // kept sets still hold their 1 MiB documents. The control keeps the documents' slices directly.
  setFlagsFromString("--expose-gc");
  const gc = runInNewContext("gc") as () => void;
  const MIB = 1024 * 1024;
  const count = 40;

  const retained = (make: (i: number) => unknown): number => {
    gc();
    const before = process.memoryUsage().heapUsed;
    const keep: unknown[] = [];
    for (let i = 0; i < count; i++) keep.push(make(i));
    gc();
    const grown = process.memoryUsage().heapUsed - before;
    expect(keep).toHaveLength(count);
    return grown;
  };

  // Padded with white space to a megabyte inside the 1 MiB cap, a different document each time.
  const document = (id: string, i: number): string =>
    `[{"permission":"atta:agents.edit.selected","resources":["${id}${String(i).padStart(3, "0")}"]}${" ".repeat(MIB - 400)}]`;

  it("the control: slices of a padded document keep it", () => {
    const grown = retained((i) => document("0190a1b2-c3d4-7e5f-8a9b", i).slice(60, 90));
    expect(grown).toBeGreaterThan((count * MIB) / 2);
  });

  it("holds none of the documents for resource IDs of any length", () => {
    for (const id of ["a", "id-", "0190a1b2-c3d4-7e5f-8a9b-", "12"]) {
      const grown = retained((i) => must(parseSet(document(id, i))));
      expect(grown, `id ${id}`).toBeLessThan((count * MIB) / 8);
    }
  });
});
