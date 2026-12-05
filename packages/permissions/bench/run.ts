// Benchmarks of the paths a UI takes, run on the built package (`bun run bench` builds it first), in
// plain Node: a test runner's module wrapper adds cost to every call and would not measure the library.
import { bench, do_not_optimize, group } from "mitata";
import {
  allows,
  denies,
  limits,
  mustRequire,
  newCatalog,
  newRequirement,
  parseCatalog,
  parsePermission,
  parseSet,
} from "../dist/index.js";
import { intern } from "../dist/intern.js";
import { runAndReport } from "./report.ts";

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

// ---------------------------------------------------------------------------------------------------
// The permission text, the set document at three sizes against JSON.parse, the hot path at the caps,
// and a catalog admitting a set.

const segment31 = (c: string): string => `${c}${"x".repeat(30)}`;
const permissionTexts = {
  "short (atta:jobs.retry)": "atta:jobs.retry",
  "scoped (atta:agents.edit.selected)": "atta:agents.edit.selected",
  [`longest valid (${limits.maxPermissionBytes} B)`]: `${segment31("s")}:${segment31("d")}.${segment31("a")}.${segment31("c")}`,
  "refused (upper case)": "atta:Agents.edit",
};
for (const [label, text] of Object.entries(permissionTexts)) {
  if (parsePermission(text).ok === label.startsWith("refused")) {
    throw new Error(`setup: parsePermission(${label})`);
  }
}

group("parsePermission, by kind of text", () => {
  for (const [label, text] of Object.entries(permissionTexts)) {
    bench(`parsePermission, ${label}`, () => do_not_optimize(parsePermission(text)));
  }
});

// A set document filled to a size with what an issuer writes: plain grants, own grants, lists of 16
// resources and a denial every so often.
function setDocumentOfSize(bytes: number): string {
  const entries: string[] = [];
  let size = 2;
  for (let i = 0; entries.length < limits.maxGrants; i++) {
    const resources = Array.from({ length: 16 }, (_, j) => `"r${i}_${j}"`).join(",");
    const entry =
      i % 4 === 0
        ? `"atta:feature${i}.use"`
        : i % 4 === 1
          ? `{"permission":"atta:things${i}.edit.own"}`
          : i % 4 === 2
            ? `{"permission":"atta:things${i}.edit.selected","resources":[${resources}]}`
            : `{"permission":"atta:things${i - 1}.edit.selected","resources":["r${i - 1}_3"],"deny":true}`;
    if (size + entry.length + 1 > bytes) break;
    entries.push(entry);
    size += entry.length + 1;
  }
  return `[${entries.join(",")}]`;
}
const doc64 = setDocumentOfSize(64 << 10);
// parseSet of the typical and the largest document is measured under "reading and writing
// documents" (the README quotes those names); here are the 64 KiB one and the JSON.parse baselines.
const setDocs = [
  { label: `typical, ${typical.length} B`, doc: typical, measured: true },
  { label: `64 KiB (${JSON.parse(doc64).length} entries)`, doc: doc64, measured: false },
  {
    label: `1 MiB, the cap (${JSON.parse(largest).length} full grants)`,
    doc: largest,
    measured: true,
  },
];
for (const s of setDocs) must(parseSet(s.doc));

group(
  "parseSet by size, against JSON.parse (which checks nothing of the grammar or the caps)",
  () => {
    for (const s of setDocs) {
      if (!s.measured) bench(`parseSet, ${s.label}`, () => do_not_optimize(parseSet(s.doc)));
      bench(`JSON.parse (baseline), ${s.label}`, () => do_not_optimize(JSON.parse(s.doc)));
    }
  },
);

// The hot path at the caps: a list of 1,024 resources, the last one asked for.
const largestSet = must(parseSet(largest));
const bigList = mustRequire("atta:d.p3.selected");
const bigHit = must(bigList.on("1023"));
const bigMiss = must(bigList.on("1024"));
const bigCoverage = largestSet.coverage("atta:d.p3.selected");
if (!allows(largestSet, bigHit) || allows(largestSet, bigMiss)) throw new Error("setup: big list");

group("allows and coverage at the caps (1 MiB set, lists of 1,024 resources)", () => {
  bench("allows, 1,024-resource list holds it", () => do_not_optimize(allows(largestSet, bigHit)));
  bench("allows, 1,024-resource list does not hold it", () =>
    do_not_optimize(allows(largestSet, bigMiss)),
  );
  bench("set.coverage on the 1 MiB set", () =>
    do_not_optimize(largestSet.coverage("atta:d.p3.selected")),
  );
  bench("coverage.covers, 1,024-resource list", () =>
    do_not_optimize(bigCoverage.covers("1023", false)),
  );
});

// A catalog admitting a set: the typical set against the 24 features plus the agents and teams
// permissions, and the 1 MiB set against a catalog that declares every other one of its permissions.
const typicalCatalog = must(
  newCatalog("atta", [
    ...definitions,
    { name: "agents.edit", description: "Edit agents", scopes: ["own", "selected"] },
    { name: "agents.read", description: "Read agents", scopes: ["selected"] },
    { name: "teams.edit", description: "Edit teams", scopes: ["all"] },
  ]),
);
const largestCount = (JSON.parse(largest) as unknown[]).length;
const halfCatalog = must(
  newCatalog(
    "atta",
    Array.from({ length: Math.ceil(largestCount / 2) }, (_, i) => ({
      name: `d.p${2 * i}`,
      description: "x",
      scopes: ["selected"],
    })),
  ),
);
const fullCatalogDocument = JSON.stringify({
  service: "atta",
  permissions: Array.from({ length: limits.maxCatalogPermissions }, (_, i) => ({
    name: `domain${i}.action`,
    description: `What the permission number ${i} lets its holder do, in a sentence of moderate length.`,
    scopes: ["own", "selected", "all"],
  })),
});
{
  const t = must(typicalCatalog.admit(withDenials));
  const h = must(halfCatalog.admit(largestSet));
  if (t.refused.length !== 0 || h.refused.length === 0 || h.admitted.size === 0) {
    throw new Error("setup: admit");
  }
  must(parseCatalog(fullCatalogDocument));
}

group("catalogs: admit a set, read the largest catalog", () => {
  bench("catalog.admit, typical set (28 entries, all admitted)", () =>
    do_not_optimize(typicalCatalog.admit(withDenials)),
  );
  bench(`catalog.admit, 1 MiB set (${largestCount} grants, half refused)`, () =>
    do_not_optimize(halfCatalog.admit(largestSet)),
  );
  bench("catalog.checkSet, typical set", () =>
    do_not_optimize(typicalCatalog.checkSet(withDenials)),
  );
  bench(
    `parseCatalog, ${limits.maxCatalogPermissions} permissions (${(fullCatalogDocument.length / 1024).toFixed(0)} KiB)`,
    () => do_not_optimize(parseCatalog(fullCatalogDocument)),
  );
  bench(`JSON.parse (baseline), the same ${limits.maxCatalogPermissions}-permission catalog`, () =>
    do_not_optimize(JSON.parse(fullCatalogDocument)),
  );
});

await runAndReport("permissions");
