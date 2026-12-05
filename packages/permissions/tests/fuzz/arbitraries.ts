/**
 * Generators shared by the fast-check suites and the live Go differential driver (diff.ts): permission
 * texts on and off the grammar, resource IDs on and off the rule, valid sets as specs, set and catalog
 * documents spelled in many equivalent and broken ways, and byte mutations of them.
 */
import fc from "fast-check";
import { type Grant, newDenial, newGrant, newSet, type PermissionSet } from "../../src/index.js";

/** How many runs a property makes: FUZZ_RUNS, or about a thousand so `bun run check` stays fast. */
export function fuzzRuns(fallback = 1000): number {
  const { FUZZ_RUNS: raw } = process.env;
  const n = raw === undefined ? Number.NaN : Number(raw);
  return Number.isSafeInteger(n) && n > 0 ? n : fallback;
}

export function fuzzTimeout(runs: number, msPerRun = 3): number {
  return 30_000 + runs * msPerRun;
}

export function params(runs: number): fc.Parameters<unknown> {
  const { FUZZ_SEED } = process.env;
  const seed = FUZZ_SEED === undefined ? undefined : Number(FUZZ_SEED);
  return seed === undefined || Number.isNaN(seed) ? { numRuns: runs } : { numRuns: runs, seed };
}

export const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

const pick = <T>(pool: readonly T[]): fc.Arbitrary<T> => fc.constantFrom(...pool);

export const SERVICES = ["atta", "crm"] as const;
export const NAMES = ["agents.edit", "agents.read", "teams.edit", "jobs.retry"] as const;
export const LISTS = ["selected", "teams"] as const;
export const SCOPES = ["", "all", "own", "selected", "teams"] as const;

/** Valid resources, "7" and "007" and "-7" being three different IDs. */
export const RESOURCES = ["12", "7", "8", "3", "007", "-7", "a_B-9", "Z".repeat(64)] as const;
/** Strings that are not resources, and look-alikes of valid ones. */
export const BAD_RESOURCES = [
  "",
  " ",
  "7 ",
  "a/b",
  "../x",
  "1.2",
  "\u00e9",
  "7\u0301",
  "Z".repeat(65),
  "\u0000",
  "a,b",
  '"',
] as const;

export const resourceArb: fc.Arbitrary<string> = fc.oneof(
  { weight: 6, arbitrary: pick(RESOURCES) },
  {
    weight: 1,
    arbitrary: fc.stringMatching(/^[A-Za-z0-9_-]{1,64}$/),
  },
);

export const anyResourceArb: fc.Arbitrary<string> = fc.oneof(
  { weight: 4, arbitrary: resourceArb },
  { weight: 2, arbitrary: pick(BAD_RESOURCES) },
  { weight: 1, arbitrary: fc.string({ maxLength: 8 }) },
);

/** A valid permission text of one of the generated services. */
export const permissionArb: fc.Arbitrary<string> = fc
  .tuple(pick(SERVICES), pick(NAMES), pick(SCOPES))
  .map(([s, n, sc]) => (sc === "" ? `${s}:${n}` : `${s}:${n}.${sc}`));

/** Texts that break the grammar, each rule at least once, and some that only look broken. */
export const BAD_PERMISSIONS = [
  "",
  "atta",
  "atta:",
  ":agents.edit",
  "atta:agents",
  "atta:agents.edit.selected.x",
  "atta::agents.edit",
  "atta:agents..edit",
  "Atta:agents.edit",
  "atta:Agents.edit",
  "atta:agents.edit.Selected",
  "atta:1agents.edit",
  "atta:_agents.edit",
  "all:agents.edit",
  "atta:all.edit",
  "atta:agents.all",
  "atta:agents.all.all",
  "atta.x:agents.edit",
  "atta:agents.edit ",
  " atta:agents.edit",
  "atta:agents.edit\u0000",
  "atta:agents.\u00e9dit",
  "atta:agents.edit.*",
  `atta:${"a".repeat(32)}.edit`,
  `${"a".repeat(31)}:${"b".repeat(31)}.${"c".repeat(31)}.${"d".repeat(31)}`,
  `${"a".repeat(31)}:${"b".repeat(31)}.${"c".repeat(31)}.${"d".repeat(32)}`,
  "atta:agents.edit\ud800",
] as const;

export const anyPermissionArb: fc.Arbitrary<string> = fc.oneof(
  { weight: 5, arbitrary: permissionArb },
  { weight: 2, arbitrary: pick(BAD_PERMISSIONS) },
  { weight: 1, arbitrary: fc.stringMatching(/^[a-z_.:0-9A]{0,20}$/) },
);

/** One entry of a set in the plain form the properties reason about. */
export interface Spec {
  readonly text: string;
  readonly resources: readonly string[];
  readonly deny: boolean;
}

/** A valid entry: resources only on a list, never a denial of own. */
export const specArb: fc.Arbitrary<Spec> = fc
  .tuple(
    pick(SERVICES),
    pick(NAMES),
    pick(SCOPES),
    fc.boolean(),
    fc.uniqueArray(resourceArb, { minLength: 1, maxLength: 4 }),
  )
  .map(([s, n, sc, deny, res]) => {
    const text = sc === "" ? `${s}:${n}` : `${s}:${n}.${sc}`;
    const list = sc !== "" && sc !== "all" && sc !== "own";
    return { text, resources: list ? res : [], deny: deny && sc !== "own" };
  });

export const specsArb: fc.Arbitrary<Spec[]> = fc.array(specArb, { maxLength: 10 });

export function grantOf(s: Spec): Grant {
  const r = s.deny
    ? newDenial(s.text, s.resources.length > 0 ? s.resources : undefined)
    : newGrant(s.text, s.resources.length > 0 ? s.resources : undefined);
  if (!r.ok) throw new Error(`generator made an invalid spec: ${r.error.message}`);
  return r.value;
}

export function setOf(specs: readonly Spec[]): PermissionSet {
  const r = newSet(specs.map(grantOf));
  if (!r.ok) throw new Error(r.error.message);
  return r.value;
}

/** A key spelled exactly or through escapes, which the reader resolves before it compares. */
function key(name: string, style: number): string {
  switch (style % 4) {
    case 1:
      return `"\\u${name.charCodeAt(0).toString(16).padStart(4, "0")}${name.slice(1)}"`;
    case 2:
      return `"${name.slice(0, -1)}\\u${name
        .charCodeAt(name.length - 1)
        .toString(16)
        .toUpperCase()
        .padStart(4, "0")}"`;
    default:
      return `"${name}"`;
  }
}

const WS = ["", "", " ", "\n", "\t", "\r\n"];

/** The document of a spec list, written in one of many equivalent spellings. */
export const setDocArb: fc.Arbitrary<string> = fc
  .tuple(
    fc.array(
      fc.tuple(
        fc.oneof(
          { weight: 5, arbitrary: specArb },
          {
            weight: 1,
            arbitrary: fc.record({
              text: anyPermissionArb,
              resources: fc.array(anyResourceArb, { maxLength: 3 }),
              deny: fc.boolean(),
            }),
          },
        ),
        fc.nat(),
        fc.nat(),
      ),
      { maxLength: 8 },
    ),
    pick(WS),
  )
  .map(([entries, ws]) => {
    const parts = entries.map(([s, style, order]) => {
      if (s.resources.length === 0 && !s.deny && style % 5 === 0) return JSON.stringify(s.text);
      const members = [`${key("permission", style)}:${ws}${JSON.stringify(s.text)}`];
      if (s.resources.length > 0 || style % 7 === 3) {
        members.push(
          `${key("resources", style >> 2)}:[${s.resources.map((r) => JSON.stringify(r)).join(`,${ws}`)}]`,
        );
      }
      if (s.deny) members.push(`${key("deny", style >> 4)}:true`);
      else if (style % 3 === 0) members.push('"deny":false');
      // Members in any order: the reader takes them as they come.
      const rotated = members.map((_, i) => members[(i + order) % members.length] as string);
      return `{${ws}${rotated.join(`,${ws}`)}${ws}}`;
    });
    return `${ws}[${parts.join(`,${ws}`)}]${ws}`;
  });

/** Pieces that break a set document's structure, spliced in by the mutator. */
export const STRUCTURE_BREAKERS = [
  "null",
  "1",
  "[]",
  "{}",
  '"deny":"true"',
  '"deny":1',
  '"Deny":true',
  '"permission":null',
  '"resources":"7"',
  '"resources":[7]',
  '"resources":[null]',
  '"extra":1',
  ",",
  "]",
  "}",
  '"\\ud800"',
  '"\\udc00"',
  "\ufeff",
  "\u00a0",
  "\\u0000",
  "/*x*/",
] as const;

export const mutationsArb = fc.array(fc.tuple(fc.nat(5), fc.nat(), fc.nat()), {
  minLength: 1,
  maxLength: 4,
});

export function mutate(
  text: string,
  ops: readonly (readonly [number, number, number])[],
): Uint8Array {
  let b = Array.from(utf8(text));
  for (const [kind, x, y] of ops) {
    const at = b.length === 0 ? 0 : x % (b.length + 1);
    switch (kind) {
      case 0:
        if (b.length > 0) b[at % b.length] = ((b[at % b.length] as number) ^ (1 << (y % 8))) & 0xff;
        break;
      case 1:
        b.splice(at, 0, ...utf8(STRUCTURE_BREAKERS[y % STRUCTURE_BREAKERS.length] as string));
        break;
      case 2:
        b.splice(at, 1 + (y % 6));
        break;
      case 3:
        b.splice(at, 0, ...b.slice(at, at + 1 + (y % 24)));
        break;
      case 4:
        b.splice(at, 0, [0xef, 0xbb, 0xbf, 0xc0, 0xed, 0x80, 0xff][y % 7] as number);
        break;
      default:
        b = b.slice(0, at);
    }
  }
  return Uint8Array.from(b);
}

/** Every kind of set document the properties and the differential run on, as bytes. */
export const setBytesArb: fc.Arbitrary<Uint8Array> = fc.oneof(
  { weight: 5, arbitrary: setDocArb.map(utf8) },
  { weight: 4, arbitrary: fc.tuple(setDocArb, mutationsArb).map(([t, m]) => mutate(t, m)) },
  { weight: 1, arbitrary: fc.uint8Array({ maxLength: 48 }) },
  { weight: 1, arbitrary: fc.jsonValue({ maxDepth: 3 }).map((v) => utf8(JSON.stringify(v))) },
);

/** A catalog document: valid ones over the generated names, and broken ones. */
export const catalogDocArb: fc.Arbitrary<string> = fc
  .tuple(
    fc.oneof(
      { weight: 12, arbitrary: pick(SERVICES) },
      { weight: 1, arbitrary: pick(["all", "Atta", "", "x".repeat(32)]) },
    ),
    fc.uniqueArray(
      fc.tuple(
        fc.oneof(
          { weight: 30, arbitrary: pick(NAMES) },
          { weight: 1, arbitrary: pick(["jobs", "all.edit", "a.b.c", "", "Jobs.retry"]) },
        ),
        fc.oneof(
          { weight: 30, arbitrary: pick(["Edit things", "x", "\u00e9t\u00e9 \u{1f600}"]) },
          { weight: 1, arbitrary: pick(["", "tab\there", "\u0085", "d".repeat(257)]) },
        ),
        fc.uniqueArray(
          fc.oneof(
            { weight: 30, arbitrary: pick(["all", "own", "selected", "teams"]) },
            { weight: 1, arbitrary: pick(["All", "", "x y"]) },
          ),
          { maxLength: 4 },
        ),
      ),
      { minLength: 0, maxLength: 5, selector: (t) => t[0] },
    ),
  )
  .map(([service, defs]) =>
    JSON.stringify({
      service,
      permissions: defs.map(([name, description, scopes]) =>
        scopes.length === 0 ? { name, description } : { name, description, scopes },
      ),
    }),
  );

/** The catalogs every set is admitted with in the differential, and one random one. */
export const FIXED_CATALOGS = [
  '{"service":"atta","permissions":[{"name":"jobs.retry","description":"Retry a failed job"},{"name":"agents.edit","description":"Edit an agent","scopes":["all","own","selected"]},{"name":"agents.read","description":"Read agents","scopes":["all","own","selected"]},{"name":"teams.edit","description":"Edit teams","scopes":["all","selected"]}]}',
  '{"service":"atta","permissions":[{"name":"jobs.retry","description":"Retry"},{"name":"agents.edit","description":"Edit","scopes":["selected"]},{"name":"agents.read","description":"Read"}]}',
  '{"service":"crm","permissions":[{"name":"agents.edit","description":"Edit","scopes":["teams","own"]},{"name":"jobs.retry","description":"Retry","scopes":["all"]}]}',
] as const;

/** Requirements to ask of a set: every generated text with every probe resource. */
export const QUERY_TEXTS: readonly string[] = SERVICES.flatMap((s) =>
  NAMES.flatMap((n) => SCOPES.map((sc) => (sc === "" ? `${s}:${n}` : `${s}:${n}.${sc}`))),
);
export const PROBES: readonly string[] = ["12", "7", "8", "007", "-7", "1", "zz"];
