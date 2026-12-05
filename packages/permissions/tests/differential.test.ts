import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  allows,
  denies,
  newRequirement,
  type PermissionsError,
  parseCatalog,
  parsePermission,
  parseSet,
  type Result,
} from "../src/index.js";

/**
 * Replays fixtures/permissions/differential.json: what the Go package answered to generated and
 * mutated inputs (tools/fixtures/permissions-differential). A mismatch is a bug in one of the two.
 */

interface Outcome {
  ok: boolean;
  error?: string;
  reason?: string;
  grant?: number;
  resourceIndex?: number;
  field?: string;
  index?: number;
  permission?: string;
  name?: string;
}
interface Doc {
  doc?: string;
  docHex?: string;
}
interface Fixture {
  queries: [string, string][];
  cans: string[];
  scopes: string[];
  catalogs: unknown[];
  texts: { text: string; out: Outcome; service?: string; name?: string; scope?: string }[];
  requirements: { permission: string; resource: string; out: Outcome }[];
  sets: (Doc & {
    out: Outcome;
    canonical?: string;
    len?: number;
    answers?: string;
    cans?: string;
    coverages?: string[];
    denied?: string[];
    admits?: { checkSet: Outcome; admitted?: string; refused?: string[] }[];
  })[];
  catalogDocs: (Doc & {
    out: Outcome;
    service?: string;
    permissions?: { name: string; description: string; scopes?: string[] }[];
  })[];
}

const fixture = JSON.parse(
  readFileSync(
    fileURLToPath(new URL("../../../fixtures/permissions/differential.json", import.meta.url)),
    "utf8",
  ),
) as Fixture;

function outcomeOf<T>(r: Result<T>): Outcome {
  if (r.ok) return { ok: true };
  const e: PermissionsError = r.error;
  const o: Outcome = { ok: false, error: e.kind, reason: e.reason };
  if (e.grant !== undefined) o.grant = e.grant;
  if (e.resourceIndex !== undefined) o.resourceIndex = e.resourceIndex;
  if (e.field !== undefined) o.field = e.field;
  if (e.index !== undefined) o.index = e.index;
  if (e.permission !== undefined) o.permission = e.permission;
  if (e.definition !== undefined) o.name = e.definition;
  return o;
}

/** Go omits an empty string and a missing integer; the fixture says the same. */
function same(got: Outcome, want: Outcome): boolean {
  return JSON.stringify(got) === JSON.stringify({ ...want });
}

const bytesOf = (d: Doc): Uint8Array =>
  d.docHex !== undefined
    ? Uint8Array.from(Buffer.from(d.docHex, "hex"))
    : new TextEncoder().encode(d.doc ?? "");

/** A mismatch report is only built when there is one, and only the first few are shown. */
function report(failures: string[]): string[] {
  return failures.slice(0, 5);
}

describe("differential: Go's answers", () => {
  it("has the cases it claims", () => {
    expect(fixture.texts.length).toBeGreaterThan(4000);
    expect(fixture.sets.length).toBeGreaterThan(3000);
    expect(fixture.sets.filter((s) => s.answers !== undefined).length).toBeGreaterThan(900);
    expect(fixture.catalogDocs.length).toBeGreaterThan(1000);
    expect(fixture.texts.some((t) => !t.out.ok)).toBe(true);
    expect(fixture.texts.some((t) => t.out.ok)).toBe(true);
  });

  it("parses permission texts as Go does", () => {
    const failures: string[] = [];
    for (const t of fixture.texts) {
      const r = parsePermission(t.text);
      const got = outcomeOf(r);
      if (!same(got, t.out))
        failures.push(
          `${JSON.stringify(t.text)}: ${JSON.stringify(got)} vs ${JSON.stringify(t.out)}`,
        );
      else if (r.ok) {
        const p = r.value;
        if (
          p.service !== (t.service ?? "") ||
          p.name !== (t.name ?? "") ||
          p.scope !== (t.scope ?? "")
        ) {
          failures.push(`${JSON.stringify(t.text)}: parts`);
        }
        if (p.toString() !== t.text) failures.push(`${JSON.stringify(t.text)}: toString`);
      }
    }
    expect(report(failures)).toEqual([]);
  });

  it("builds requirements as Go does", () => {
    const failures: string[] = [];
    for (const c of fixture.requirements) {
      const got = outcomeOf(newRequirement(c.permission, c.resource));
      if (!same(got, c.out))
        failures.push(
          `${c.permission} on ${JSON.stringify(c.resource)}: ${JSON.stringify(got)} vs ${JSON.stringify(c.out)}`,
        );
    }
    expect(report(failures)).toEqual([]);
  });

  it("parses set documents as Go does, from text and from bytes", () => {
    const failures: string[] = [];
    for (const [i, s] of fixture.sets.entries()) {
      const inputs: (string | Uint8Array)[] = [bytesOf(s)];
      if (s.doc !== undefined) inputs.push(s.doc);
      for (const input of inputs) {
        const r = parseSet(input);
        const got = outcomeOf(r);
        if (!same(got, s.out)) {
          failures.push(`#${i}: ${JSON.stringify(got)} vs ${JSON.stringify(s.out)}`);
        } else if (r.ok) {
          if (r.value.toCanonicalJSON() !== s.canonical) failures.push(`#${i}: canonical`);
          if (JSON.stringify(r.value) !== s.canonical) failures.push(`#${i}: stringify`);
          if (r.value.size !== (s.len ?? 0)) failures.push(`#${i}: size`);
        }
      }
    }
    expect(report(failures)).toEqual([]);
  });

  it("answers allows, denies, can, coverage and denied as Go does", () => {
    const failures: string[] = [];
    let checked = 0;
    for (const [i, s] of fixture.sets.entries()) {
      if (s.answers === undefined) continue;
      checked++;
      const r = parseSet(s.doc ?? bytesOf(s));
      if (!r.ok) {
        failures.push(`#${i}: parse`);
        continue;
      }
      const set = r.value;
      let k = 0;
      for (const [permission, resource] of fixture.queries) {
        const q = newRequirement(permission, resource);
        if (!q.ok) {
          failures.push(`#${i}: query`);
          break;
        }
        for (const owned of [false, true]) {
          const req = q.value.owned(owned);
          const want = Number(s.answers.charAt(k++));
          const got = (allows(set, req) ? 1 : 0) | (denies(set, req) ? 2 : 0);
          if (got !== want)
            failures.push(`#${i}: ${permission} on ${resource} owned ${owned}: ${got} vs ${want}`);
        }
      }
      fixture.cans.forEach((text, n) => {
        if ((set.can(text) ? "1" : "0") !== s.cans?.charAt(n)) failures.push(`#${i}: can ${text}`);
      });
      fixture.scopes.forEach((scope, n) => {
        const cv = set.coverage(scope);
        const d = set.denied(scope);
        let probes = "";
        for (const resource of ["12", "7", "8", "1", "zz-stranger"]) {
          probes += cv.covers(resource, false) ? "1" : "0";
          probes += cv.covers(resource, true) ? "1" : "0";
          probes += d.covers(resource) ? "1" : "0";
        }
        const got = `${cv.extent}|${cv.resources().join(",")}|${cv.except().join(",")}|${probes}`;
        if (got !== s.coverages?.[n])
          failures.push(`#${i}: coverage ${scope}: ${got} vs ${s.coverages?.[n]}`);
        const gotDenied = `${d.all}|${d.resources().join(",")}`;
        if (gotDenied !== s.denied?.[n]) failures.push(`#${i}: denied ${scope}`);
      });
    }
    expect(checked).toBeGreaterThan(900);
    expect(report(failures)).toEqual([]);
  });

  it("checks and admits sets under catalogs as Go does", () => {
    const catalogs = fixture.catalogs.map((doc) => {
      const r = parseCatalog(JSON.stringify(doc));
      if (!r.ok) throw new Error(r.error.message);
      return r.value;
    });
    const failures: string[] = [];
    let checked = 0;
    for (const [i, s] of fixture.sets.entries()) {
      if (s.admits === undefined) continue;
      const r = parseSet(s.doc ?? bytesOf(s));
      if (!r.ok) continue;
      s.admits.forEach((want, n) => {
        checked++;
        const c = catalogs[n];
        if (c === undefined) return;
        const check = outcomeOf(c.checkSet(r.value));
        if (!same(check, want.checkSet))
          failures.push(
            `#${i}/${n}: checkSet ${JSON.stringify(check)} vs ${JSON.stringify(want.checkSet)}`,
          );
        const admitted = c.admit(r.value);
        if (!admitted.ok) {
          failures.push(`#${i}/${n}: admit failed`);
          return;
        }
        if (admitted.value.admitted.toCanonicalJSON() !== want.admitted)
          failures.push(`#${i}/${n}: admitted`);
        const refused = admitted.value.refused.map((x) => `${x.permission}|${x.reason}`);
        if (JSON.stringify(refused) !== JSON.stringify(want.refused ?? []))
          failures.push(`#${i}/${n}: refused`);
        // checkSet is nil exactly when check accepts every entry of the catalog's service.
        for (const g of r.value.grants()) {
          if (g.permission.service !== c.service) continue;
          const one = c.check(g);
          if (one.ok === false && want.checkSet.ok) failures.push(`#${i}/${n}: check vs checkSet`);
        }
      });
    }
    expect(checked).toBeGreaterThan(900);
    expect(report(failures)).toEqual([]);
  });

  it("parses catalog documents as Go does", () => {
    const failures: string[] = [];
    for (const [i, c] of fixture.catalogDocs.entries()) {
      const inputs: (string | Uint8Array)[] = [bytesOf(c)];
      if (c.doc !== undefined) inputs.push(c.doc);
      for (const input of inputs) {
        const r = parseCatalog(input);
        const got = outcomeOf(r);
        if (!same(got, c.out)) {
          failures.push(`#${i}: ${JSON.stringify(got)} vs ${JSON.stringify(c.out)}`);
        } else if (r.ok) {
          if (r.value.service !== c.service) failures.push(`#${i}: service`);
          if (JSON.stringify(r.value.permissions()) !== JSON.stringify(c.permissions))
            failures.push(`#${i}: permissions`);
        }
      }
    }
    expect(report(failures)).toEqual([]);
  });
});
