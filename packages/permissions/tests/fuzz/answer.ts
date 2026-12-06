/**
 * What the TypeScript package answers to one differential input, in the shape the Go oracle
 * (tools/fuzz-oracle) answers it, and the comparison of the two. Shared by the live driver (diff.ts)
 * and the replay of saved regressions (regressions.fuzz.test.ts).
 */
import {
  allows,
  denies,
  newRequirement,
  parseCatalog,
  parsePermission,
  parseSet,
} from "../../src/index.js";

export type Input =
  | { readonly op: "perm"; readonly text: string }
  | { readonly op: "req"; readonly perm: string; readonly res: string }
  | { readonly op: "catalog"; readonly doc: string }
  | {
      readonly op: "set";
      readonly doc: string;
      readonly queries: readonly (readonly [string, string])[];
      readonly cans: readonly string[];
      readonly scopes: readonly string[];
      readonly probes: readonly string[];
      readonly catalogs: readonly string[];
    };

export type Answer = Record<string, unknown>;

const unhex = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s, "hex"));
const bits = (bs: readonly boolean[]): string => bs.map((b) => (b ? "1" : "0")).join("");

export function tsAnswer(input: Input): Answer {
  const out: Answer = {};
  const put = (k: string, v: unknown) => {
    out[k] = v;
  };
  const set = (k: string, v: unknown) => {
    if (v !== undefined && v !== "" && v !== false && v !== 0) out[k] = v;
  };
  try {
    switch (input.op) {
      case "perm": {
        const p = parsePermission(input.text);
        put("ok", p.ok);
        if (!p.ok) set("msg", p.error.message);
        else {
          set("service", p.value.service);
          set("name", p.value.name);
          set("scope", p.value.scope);
        }
        return out;
      }
      case "req": {
        const r = newRequirement(input.perm, input.res);
        put("ok", r.ok);
        if (!r.ok) set("msg", r.error.message);
        return out;
      }
      case "catalog": {
        const c = parseCatalog(unhex(input.doc));
        put("ok", c.ok);
        if (!c.ok) {
          set("msg", c.error.message);
          return out;
        }
        set("service", c.value.service);
        const definitions = c.value.permissions().map((d) => ({
          name: d.name,
          description: d.description,
          scopes: d.scopes ?? [],
        }));
        put("definitions", definitions);
        return out;
      }
      case "set": {
        const s = parseSet(unhex(input.doc));
        put("ok", s.ok);
        if (!s.ok) {
          set("msg", s.error.message);
          return out;
        }
        const ps = s.value;
        set("canon", ps.toCanonicalJSON());
        set("len", ps.size);
        let answers = "";
        for (const [perm, res] of input.queries) {
          const r = newRequirement(perm, res);
          if (!r.ok) {
            answers += "x";
            continue;
          }
          for (const owned of [false, true]) {
            const rr = r.value.owned(owned);
            answers += String((allows(ps, rr) ? 1 : 0) | (denies(ps, rr) ? 2 : 0));
          }
        }
        set("answers", answers);
        set("cans", bits(input.cans.map((t) => ps.can(t))));
        const coverages = input.scopes.map((t) => {
          const cv = ps.coverage(t);
          const d = ps.denied(t);
          const probes = input.probes.flatMap((p) => [
            cv.covers(p, false),
            cv.covers(p, true),
            d.covers(p),
          ]);
          return `${cv.extent}|${cv.resources().join(",")}|${cv.except().join(",")}|${bits(probes)}`;
        });
        const denied = input.scopes.map((t) => {
          const d = ps.denied(t);
          return `${d.all}|${d.resources().join(",")}`;
        });
        const admits = input.catalogs.map((doc) => {
          const c = parseCatalog(unhex(doc));
          // Key order as the oracle writes it: the comparison is of JSON texts.
          if (!c.ok) return { ok: false, msg: c.error.message, checkSet: "", refused: [] };
          const check = c.value.checkSet(ps);
          const a = c.value.admit(ps);
          if (!a.ok) throw new Error(`admit failed on a parsed catalog: ${a.error.message}`);
          return {
            ok: true,
            checkSet: check.ok ? "" : check.error.message,
            admitted: a.value.admitted.toCanonicalJSON(),
            refused: a.value.refused.map((r) => `${r.permission}|${r.reason}`),
          };
        });
        put("coverages", coverages);
        put("denied", denied);
        if (admits.length > 0) put("admits", admits);
        return out;
      }
    }
  } catch (e) {
    return { ok: false, throw: String(e) };
  }
}

/** The fields on which the two answers differ, or [] when they agree. */
export function differences(go: Answer, ts: Answer): string[] {
  const keys = new Set([...Object.keys(go), ...Object.keys(ts)]);
  const out: string[] = [];
  for (const k of keys) {
    if (JSON.stringify(go[k]) !== JSON.stringify(ts[k])) out.push(k);
  }
  return out;
}

/** One field of an answer (answers are records: the oracle's fields vary by op). */
export function field(a: Answer, k: string): unknown {
  return a[k];
}
