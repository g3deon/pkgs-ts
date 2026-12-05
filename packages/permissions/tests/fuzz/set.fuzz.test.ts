import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  newDenial,
  newGrant,
  newRequirement,
  newSet,
  PermissionsError,
  parseCatalog,
  parseSet,
} from "../../src/index.js";
import {
  anyPermissionArb,
  catalogDocArb,
  fuzzRuns,
  fuzzTimeout,
  mutate,
  mutationsArb,
  params,
  setBytesArb,
  setDocArb,
  setOf,
  specsArb,
  utf8,
} from "./arbitraries.js";

const RUNS = fuzzRuns();
const TIMEOUT = fuzzTimeout(RUNS);

const KINDS = new Set(["invalid_set", "invalid_permission", "invalid_grant"]);

describe("sets under fuzzing", () => {
  it(
    "parseSet never throws on arbitrary bytes, strings and mutated documents",
    () => {
      fc.assert(
        fc.property(fc.oneof(setBytesArb, fc.string({ unit: "binary", maxLength: 64 })), (doc) => {
          let got: ReturnType<typeof parseSet> | undefined;
          expect(() => {
            got = parseSet(doc);
          }).not.toThrow();
          if (got === undefined || got.ok) return;
          expect(got.error).toBeInstanceOf(PermissionsError);
          expect(KINDS.has(got.error.kind)).toBe(true);
          expect(got.error.reason).not.toBe("");
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "a text and its UTF-8 bytes read the same",
    () => {
      fc.assert(
        fc.property(setDocArb, (text) => {
          const a = parseSet(text);
          const b = parseSet(utf8(text));
          expect(a.ok).toBe(b.ok);
          if (a.ok && b.ok) expect(a.value.toCanonicalJSON()).toBe(b.value.toCanonicalJSON());
          if (!a.ok && !b.ok) expect(a.error.message).toBe(b.error.message);
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "parse and print round trip: canonical is a fixed point of parseSet, JSON.stringify and newSet",
    () => {
      fc.assert(
        fc.property(
          fc.oneof(
            setBytesArb,
            specsArb.map((s) => utf8(setOf(s).toCanonicalJSON())),
          ),
          (doc) => {
            const got = parseSet(doc);
            if (!got.ok) return;
            const canonical = got.value.toCanonicalJSON();
            expect(JSON.stringify(got.value)).toBe(canonical);
            const again = parseSet(canonical);
            expect(again.ok).toBe(true);
            if (!again.ok) return;
            expect(again.value.toCanonicalJSON()).toBe(canonical);
            expect(again.value.size).toBe(got.value.size);
            const rebuilt = newSet(got.value.grants());
            expect(rebuilt.ok && rebuilt.value.toCanonicalJSON()).toBe(canonical);
            // The canonical form is never longer than the document it came from.
            expect(canonical.length).toBeLessThanOrEqual(doc.length);
          },
        ),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "parseCatalog never throws, and an accepted catalog's permissions are what it declared",
    () => {
      fc.assert(
        fc.property(
          fc.oneof(
            catalogDocArb.map(utf8),
            fc.tuple(catalogDocArb, mutationsArb).map(([t, m]) => mutate(t, m)),
            fc.uint8Array({ maxLength: 48 }),
          ),
          (doc) => {
            let got: ReturnType<typeof parseCatalog> | undefined;
            expect(() => {
              got = parseCatalog(doc);
            }).not.toThrow();
            if (got === undefined) return;
            if (!got.ok) {
              expect(got.error.kind).toBe("invalid_catalog");
              return;
            }
            const declared = JSON.parse(new TextDecoder().decode(doc)) as {
              service: string;
              permissions: { name: string }[];
            };
            expect(got.value.service).toBe(declared.service);
            expect(got.value.permissions().map((p) => p.name)).toEqual(
              declared.permissions.map((p) => p.name),
            );
          },
        ),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "no error message and no printed value ever holds a resource ID from the input",
    () => {
      // Distinctive IDs, valid and invalid, that no fixed text of an error can contain by chance.
      const tokenArb = fc
        .tuple(
          fc.stringMatching(/^[A-Za-z0-9]{10,20}$/),
          fc.constantFrom("", "!", " ", "/", "é", "Q".repeat(60)),
        )
        .map(([t, bad]) => `Tk${t}${bad}`);
      fc.assert(
        fc.property(
          fc.array(tokenArb, { minLength: 1, maxLength: 4 }),
          anyPermissionArb,
          fc.boolean(),
          (tokens, permission, deny) => {
            const build = deny ? newDenial : newGrant;
            const doc = JSON.stringify([
              { permission, resources: tokens, ...(deny ? { deny: true } : {}) },
            ]);
            const texts: string[] = [];
            const g = build(permission, tokens);
            texts.push(g.ok ? `${g.value}` : g.error.message);
            const s = parseSet(doc);
            texts.push(s.ok ? `${s.value}` : s.error.message);
            if (s.ok) {
              texts.push(`${s.value.coverage(permission)}`, `${s.value.denied(permission)}`);
            }
            for (const t of tokens) {
              const r = newRequirement(permission, t);
              texts.push(r.ok ? `${r.value}` : r.error.message);
            }
            for (const text of texts) {
              for (const t of tokens) expect(text.includes(t.slice(0, 12))).toBe(false);
            }
          },
        ),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  // known: P2 (resources validated on one read, stored from a second) — flip to it() when fixed
  it.fails(
    "a grant stores the resources it validated, even from a list that changes between reads (P2)",
    () => {
      fc.assert(
        fc.property(fc.constantFrom("../x", "", "a b", "é"), fc.boolean(), (bad, deny) => {
          let reads = 0;
          const list = new Proxy(["ok"], {
            get(target, k, receiver) {
              if (k === "0") return ++reads === 1 ? "ok" : bad;
              return Reflect.get(target, k, receiver);
            },
          });
          const build = deny ? newDenial : newGrant;
          const g = build("atta:agents.edit.selected", list);
          if (!g.ok) return;
          expect(g.value.resources()).toEqual(["ok"]);
          const set = newSet([g.value]);
          expect(set.ok && parseSet(set.value.toCanonicalJSON()).ok).toBe(true);
        }),
        params(Math.min(RUNS, 100)),
      );
    },
    TIMEOUT,
  );
});
