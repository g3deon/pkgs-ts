// Benchmarks of the paths a UI takes, run on the built package (`bun run bench` builds it first), in
// plain Node: a test runner's module wrapper adds cost to every call and would not measure the library.
import { bench, do_not_optimize, group, run } from "mitata";
import {
  allows,
  denies,
  mustRequire,
  newCatalog,
  newRequirement,
  parseCatalog,
  parseSet,
} from "../dist/index.js";
import { intern } from "../dist/intern.js";

function must<T>(result: { ok: true; value: T } | { ok: false; error: Error }): T {
  if (!result.ok) throw result.error;
  return result.value;
}

function typicalDocument(): string {
  const entries: unknown[] = [];
  for (let i = 0; i < 24; i++) entries.push(`atta:feature${i}.use`);
  entries.push({ permission: "atta:agents.edit.own" });
  entries.push("atta:teams.edit.all");
  entries.push({ permission: "atta:agents.edit.selected", resources: ["12", "7", "99", "104"] });
  entries.push({ permission: "atta:agents.read.selected", resources: ["12", "7"], deny: true });
  return JSON.stringify(entries);
}

// The largest document the package reads: as many full grants (1,024 resources each) as fit in the
// 1 MiB cap.
function maxDocument(): string {
  const resources = Array.from({ length: 1024 }, (_, i) => `${i}`);
  const entries: unknown[] = [];
  for (;;) {
    entries.push({ permission: `atta:d.p${entries.length}.selected`, resources });
    if (JSON.stringify(entries).length > 1024 * 1024) {
      entries.pop();
      return JSON.stringify(entries);
    }
  }
}

const typical = typicalDocument();
const largest = maxDocument();
const withDenials = must(parseSet(typical));
const withoutDenials = must(
  parseSet(
    JSON.stringify([
      "atta:jobs.retry",
      { permission: "atta:agents.edit.selected", resources: ["12", "7", "99", "104"] },
      { permission: "atta:agents.edit.own" },
    ]),
  ),
);
const edit = mustRequire("atta:agents.edit.selected");
const hit = must(edit.on("7"));
const miss = must(edit.on("8"));
const ownedHit = must(mustRequire("atta:agents.edit.own").on("5")).owned(true);
const refused = must(mustRequire("atta:agents.read.selected").on("7"));
const plain = mustRequire("atta:jobs.retry");
const coverage = withDenials.coverage("atta:agents.edit.selected");
const catalogDocument = JSON.stringify({
  service: "atta",
  permissions: Array.from({ length: 24 }, (_, i) => ({
    name: `feature${i}.use`,
    description: `Use the feature number ${i}`,
  })),
});
const definitions = Array.from({ length: 24 }, (_, i) => ({
  name: `feature${i}.use`,
  description: "x",
}));

group("the checks a UI makes", () => {
  bench("allows, a list holds the resource (no denials)", () =>
    do_not_optimize(allows(withoutDenials, hit)),
  );
  bench("allows, a list does not hold it (no denials)", () =>
    do_not_optimize(allows(withoutDenials, miss)),
  );
  bench("allows, an own grant on an owned resource", () =>
    do_not_optimize(allows(withoutDenials, ownedHit)),
  );
  bench("allows, a requirement with no scope", () =>
    do_not_optimize(allows(withoutDenials, plain)),
  );
  bench("allows, a list hit with denials in the set", () =>
    do_not_optimize(allows(withDenials, hit)),
  );
  bench("allows, refused by a denial", () => do_not_optimize(allows(withDenials, refused)));
  bench("denies", () => do_not_optimize(denies(withDenials, refused)));
  bench("set.can, a granted text", () => do_not_optimize(withDenials.can("atta:feature7.use")));
  bench("set.can, an absent text", () => do_not_optimize(withDenials.can("atta:absent.use")));
  bench("coverage.covers", () => do_not_optimize(coverage.covers("12", false)));
});

group("building requirements and answers about lists", () => {
  bench("newRequirement(permission, resource)", () =>
    do_not_optimize(newRequirement("atta:agents.edit.selected", "7")),
  );
  bench("requirement.on(resource)", () => do_not_optimize(edit.on("7")));
  bench("requirement.on(resource).owned(true)", () =>
    do_not_optimize(must(edit.on("7")).owned(true)),
  );
  bench("set.coverage(permission)", () =>
    do_not_optimize(withDenials.coverage("atta:agents.edit.selected")),
  );
  bench("set.denied(permission)", () =>
    do_not_optimize(withDenials.denied("atta:agents.read.selected")),
  );
});

group("reading and writing documents", () => {
  bench(`parseSet, typical (28 entries, ${typical.length} bytes)`, () =>
    do_not_optimize(parseSet(typical)),
  );
  bench(
    `parseSet, the largest document (${(largest.length / 1024).toFixed(0)} KiB of full grants)`,
    () => do_not_optimize(parseSet(largest)),
  );
  bench("set.toCanonicalJSON, typical", () => do_not_optimize(withDenials.toCanonicalJSON()));
  bench("parseCatalog, 24 permissions", () => do_not_optimize(parseCatalog(catalogDocument)));
  bench("newCatalog, 24 permissions", () => do_not_optimize(newCatalog("atta", definitions)));
});

// `intern` is applied to the keys a set and a requirement build by concatenation (the `.all` and
// `.own` texts). This is where its comment's numbers come from: the same lookups in a Map whose keys
// were cut from a larger text, were concatenated, or were interned. Test runners compile template
// strings differently, so this claim is measured here, on the built package, and not in a test.
{
  const text = `${"x".repeat(5_000)}|${Array.from({ length: 64 }, (_, i) => `atta:feature${i}.use`).join("|")}`;
  const sliced = text.split("|").slice(1);
  const concatenated = sliced.map((key) => `${key.slice(0, 5)}${key.slice(5)}`);
  const interned = sliced.map(intern);
  const probes = interned.map(intern);
  const lookups = (keys: string[]) => {
    const map = new Map(keys.map((key, i) => [key, i]));
    return () => {
      let sink = 0;
      for (const key of probes) sink += map.get(key) as number;
      return do_not_optimize(sink);
    };
  };
  const sinks = [lookups(sliced), lookups(concatenated), lookups(interned)];
  group("intern: 64 Map lookups, by how the keys were made", () => {
    bench("keys cut from a larger text", () => sinks[0]?.());
    bench("keys built by concatenation", () => sinks[1]?.());
    bench("keys interned", () => sinks[2]?.());
  });
}

await run();
