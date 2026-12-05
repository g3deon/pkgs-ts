/**
 * What the TypeScript package answers to one differential input, in the shape the Go oracle
 * (tools/fuzz-oracle) answers it, and the comparison of the two. Shared by the live driver (diff.ts)
 * and the replay of saved regressions (regressions.fuzz.test.ts).
 */
import {
  argsHash,
  jcs,
  parseReceipt,
  type Statement,
  statementChallenge,
  statementJson,
} from "../../src/index.js";

export interface StmtIn {
  readonly suite: string;
  readonly deployment: string;
  readonly host: string;
  readonly proposal: string;
  readonly capability: string;
  readonly argsHash: string;
  readonly evidenceHash: string;
  readonly jobVersion: string;
  readonly nonce: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
}

export type Input =
  | { readonly op: "jcs"; readonly doc: string; readonly max: number }
  | { readonly op: "stmt"; readonly s: StmtIn }
  | { readonly op: "receipt"; readonly doc: string };

export type Answer = Record<string, unknown>;

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const unhex = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s, "hex"));

export function toStatement(s: StmtIn): Statement {
  return {
    suite: s.suite,
    deployment: s.deployment,
    host: s.host,
    proposal: s.proposal,
    capability: s.capability,
    argsHash: unhex(s.argsHash),
    evidenceHash: unhex(s.evidenceHash),
    jobVersion: s.jobVersion,
    nonce: unhex(s.nonce),
    issuedAt: s.issuedAt,
    expiresAt: s.expiresAt,
  };
}

function fromStatement(s: Statement): StmtIn {
  return {
    suite: s.suite,
    deployment: s.deployment,
    host: s.host,
    proposal: s.proposal,
    capability: s.capability,
    argsHash: hex(s.argsHash),
    evidenceHash: hex(s.evidenceHash),
    jobVersion: s.jobVersion,
    nonce: hex(s.nonce),
    issuedAt: s.issuedAt,
    expiresAt: s.expiresAt,
  };
}

/** The TypeScript answer, with the oracle's field names and its "absent when empty" rule. */
export function tsAnswer(input: Input): Answer {
  const out: Answer = {};
  const put = (k: string, v: unknown) => {
    out[k] = v;
  };
  const set = (k: string, v: unknown) => {
    if (v !== undefined && v !== "" && v !== false) out[k] = v;
  };
  try {
    switch (input.op) {
      case "jcs": {
        const doc = unhex(input.doc);
        const c = jcs.canonicalizeBytes(doc, input.max);
        put("ok", c.ok);
        if (c.ok) set("canon", hex(c.value));
        else set("msg", c.error.message);
        const a = jcs.canonicalizeArgs(doc, input.max);
        set("argsOk", a.ok);
        if (!a.ok) set("argsMsg", a.error.message);
        const h = argsHash(doc);
        if (h.ok) set("argsHash", hex(h.value));
        else set("hashMsg", h.error.message);
        return out;
      }
      case "stmt": {
        const s = toStatement(input.s);
        const j = statementJson(s);
        put("ok", j.ok);
        if (!j.ok) {
          set("msg", j.error.message);
          return out;
        }
        set("bytes", j.value);
        const c = statementChallenge(s);
        if (c.ok) set("challenge", hex(c.value));
        return out;
      }
      case "receipt": {
        const r = parseReceipt(unhex(input.doc));
        put("ok", r.ok);
        if (!r.ok) {
          set("msg", r.error.message);
          return out;
        }
        set("keyId", r.value.keyId);
        put("s", fromStatement(r.value.statement));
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
