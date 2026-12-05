import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { expect } from "vitest";
import {
  type Catalog,
  type PermissionSet,
  type PermissionsError,
  parseCatalog,
  parseSet,
  type Result,
} from "../../src/index.js";
import { jsonOf, member, type RawNode, readRaw } from "./rawjson.js";

export const vectorsPath = fileURLToPath(
  new URL("../../../../fixtures/permissions/vectors.json", import.meta.url),
);

const file = readRaw(readFileSync(vectorsPath, "utf8"));

export function group(name: string): readonly RawNode[] {
  const g = member(file, name);
  if (g?.kind !== "array") throw new Error(`vectors.json has no group ${name}`);
  return g.items;
}

export function groupNames(): string[] {
  return file.kind === "object" ? [...file.members.keys()] : [];
}

export function version(): unknown {
  const v = member(file, "version");
  return v === undefined ? undefined : jsonOf(v);
}

export function str(v: RawNode, key: string): string {
  const n = member(v, key);
  return n === undefined ? "" : jsonOf<string>(n);
}

export function bool(v: RawNode, key: string): boolean {
  const n = member(v, key);
  return n === undefined ? false : jsonOf<boolean>(n);
}

export function num(v: RawNode, key: string): number | undefined {
  const n = member(v, key);
  return n === undefined ? undefined : jsonOf<number>(n);
}

export function list(v: RawNode, key: string): string[] {
  const n = member(v, key);
  return n === undefined ? [] : jsonOf<string[]>(n);
}

export function rawOf(v: RawNode, key: string): string {
  const n = member(v, key);
  if (n === undefined) throw new Error(`vector has no ${key}`);
  return n.raw;
}

/** The document a vector's parser reads: 'raw' as it is, or 'json' as written in the file. */
export function documentOf(v: RawNode): string {
  const raw = member(v, "raw");
  if (raw !== undefined) return jsonOf<string>(raw);
  const json = member(v, "json");
  if (json !== undefined) return json.raw;
  throw new Error("vector has neither json nor raw");
}

export function set(granted: string): PermissionSet {
  const r = parseSet(granted);
  if (!r.ok) throw new Error(`parseSet(${granted}) failed: ${r.error.message}`);
  return r.value;
}

export function catalog(doc: string): Catalog {
  const r = parseCatalog(doc);
  if (!r.ok) throw new Error(`parseCatalog failed: ${r.error.message}`);
  return r.value;
}

export function pairsOf(e: PermissionsError): ReadonlyMap<string, string> {
  const pairs = new Map<string, string>([["reason", e.reason]]);
  if (e.permission !== undefined) pairs.set("permission", e.permission);
  if (e.grant !== undefined) pairs.set("grant", String(e.grant));
  if (e.resourceIndex !== undefined) pairs.set("resourceIndex", String(e.resourceIndex));
  if (e.field !== undefined) pairs.set("field", e.field);
  if (e.index !== undefined) pairs.set("index", String(e.index));
  if (e.definition !== undefined) pairs.set("name", e.definition);
  return pairs;
}

/**
 * The error is the fault `kind` with `reason`, and the pairs named in wantPairs are exactly as
 * given; a pair named with the value "-" must be absent.
 */
export function expectFault<T>(
  result: Result<T>,
  kind: string,
  reason: string,
  wantPairs: Readonly<Record<string, string>>,
): void {
  expect(result.ok, `want ${kind} ${reason}`).toBe(false);
  if (result.ok) return;
  const e = result.error;
  expect(e.kind).toBe(kind);
  const got = pairsOf(e);
  expect(got.get("reason")).toBe(reason);
  for (const [key, want] of Object.entries(wantPairs)) {
    if (want === "-") expect(got.get(key), `pair ${key} of ${e.message}`).toBeUndefined();
    else expect(got.get(key), `pair ${key} of ${e.message}`).toBe(want);
  }
}

/** The locating pairs a set or catalog vector names. */
export function wantPairs(v: RawNode): Record<string, string> {
  const grant = num(v, "grant");
  const resourceIndex = num(v, "resourceIndex");
  const field = str(v, "field");
  const index = num(v, "index");
  return {
    grant: grant === undefined ? "-" : String(grant),
    resourceIndex: resourceIndex === undefined ? "-" : String(resourceIndex),
    field: field === "" ? "-" : field,
    index: index === undefined ? "-" : String(index),
  };
}

const d = (n: number, offset = 0): string =>
  Array.from({ length: n }, (_, i) => `"${offset + i}"`).join(",");

function entryWithResources(permission: string, offset: number, count: number, tail: string) {
  return `{"permission":"${permission}","resources":[${d(count, offset)}]${tail}}`;
}

const selectedGrant = (offset: number, count: number): string =>
  entryWithResources("atta:d.p.selected", offset, count, "");
const deniedEntry = (permission: string, offset: number, count: number, deny: string): string =>
  entryWithResources(permission, offset, count, `,"deny":${deny}`);

/** The document a generated vector of 'caps' describes (see the notes of vectors.json). */
export function capsDocument(v: RawNode): string {
  const kind = str(v, "kind");
  const count = num(v, "count") ?? 0;
  const counts = member(v, "counts") === undefined ? [] : jsonOf<number[]>(rawNode(v, "counts"));
  const overlap = bool(v, "overlap");
  const size = num(v, "size") ?? 0;
  const join = (n: number, f: (i: number) => string): string =>
    Array.from({ length: n }, (_, i) => f(i)).join(",");
  switch (kind) {
    case "grants":
      return `[${join(count, (n) => `"atta:d.p${n}"`)}]`;
    case "resources":
      return `[${selectedGrant(0, count)}]`;
    case "merged_resources":
    case "merged_denied_resources": {
      let offset = 0;
      const parts = counts.map((c) => {
        const text =
          kind === "merged_resources"
            ? selectedGrant(offset, c)
            : deniedEntry("atta:d.p.selected", offset, c, "true");
        if (!overlap) offset += c;
        return text;
      });
      return `[${parts.join(",")}]`;
    }
    case "bytes":
      return `[${" ".repeat(size - 2)}]`;
    case "bytes_unclosed":
      return `[${" ".repeat(size - 1)}`;
    case "repeated_grants":
      return `[${join(count, () => '"atta:d.p"')}]`;
    case "repeated_resources":
      return `[{"permission":"atta:d.p.selected","resources":[${join(count, () => '"7"')}]}]`;
    case "grants_after_bad":
      return `[${join(count, (n) => (n === 0 ? '"atta:d.*"' : `"atta:d.p${n}"`))}]`;
    case "resources_after_bad":
      return `[{"permission":"atta:d.p.selected","resources":[${join(count, (n) =>
        n === 0 ? '"*"' : `"${n}"`,
      )}]}]`;
    case "resources_bad_text":
    case "resources_scope_all":
    case "resources_scope_own": {
      const permission =
        kind === "resources_scope_all"
          ? "atta:d.p.all"
          : kind === "resources_scope_own"
            ? "atta:d.p.own"
            : "atta:d.*";
      return `[{"permission":"${permission}","resources":[${d(count)}]}]`;
    }
    case "grants_then_number":
      return `[${Array.from({ length: count }, (_, n) => `"atta:d.p${n}",`).join("")}5]`;
    case "denied_resources":
      return `[${deniedEntry("atta:d.p.selected", 0, count, "true")}]`;
    case "own_denied_resources":
      return `[${deniedEntry("atta:d.p.own", 0, count, "true")}]`;
    case "denied_resources_bad_deny":
      return `[${deniedEntry("atta:d.p.selected", 0, count, "1")}]`;
    case "grant_and_denial":
      return `[${selectedGrant(0, count)},${deniedEntry("atta:d.p.selected", 0, count, "true")}]`;
    case "grants_and_denials":
      return `[${join(count, (n) =>
        n % 2 === 0 ? `"atta:d.p${n}"` : `{"permission":"atta:d.p${n}","deny":true}`,
      )}]`;
    case "repeated_denials":
      return `[${join(count, () => '{"permission":"atta:d.p","deny":true}')}]`;
    case "denied_scopes":
      return `[${join(
        count,
        (n) => `{"permission":"atta:d.p.s${n}","resources":["${n}"],"deny":true}`,
      )}]`;
  }
  throw new Error(`caps kind ${kind} has no generator here`);
}

function rawNode(v: RawNode, key: string): RawNode {
  const n = member(v, key);
  if (n === undefined) throw new Error(`no ${key}`);
  return n;
}

/** The permissions a 'catalog_permissions' caps vector declares. */
export function capsCatalogDocument(count: number): string {
  const parts = Array.from({ length: count }, (_, n) => `{"name":"d.p${n}","description":"x"}`);
  return `{"service":"atta","permissions":[${parts.join(",")}]}`;
}
