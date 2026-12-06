import { inspect } from "node:util";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  buildReceipt,
  encodeBase64Url,
  parseReceipt,
  parseStatement,
  type Statement,
  statementBytes,
  statementChallenge,
  statementJson,
} from "../../src/index.js";
import { anyStatementArb, fuzzRuns, fuzzTimeout, params } from "./arbitraries.js";

// Decided by the founder on 2026-12-05: redact on print, wire untouched. For any statement and any
// receipt, what the package returns prints no byte field, and everything that is the wire (its JSON,
// the canonical bytes, the challenge) is byte for byte what a plain object of the same members gives.

const RUNS = fuzzRuns();
const TIMEOUT = fuzzTimeout(RUNS);

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

/** The statement as a plain object, members in the order the reader gives them. */
function plain(s: Statement): Record<string, unknown> {
  return {
    suite: s.suite,
    deployment: s.deployment,
    host: s.host,
    proposal: s.proposal,
    capability: s.capability,
    argsHash: s.argsHash,
    evidenceHash: s.evidenceHash,
    jobVersion: s.jobVersion,
    ...(s.factors === undefined || s.factors.length === 0 ? {} : { factors: [...s.factors] }),
    nonce: s.nonce,
    issuedAt: s.issuedAt,
    expiresAt: s.expiresAt,
  };
}

function expectNoBytes(texts: readonly string[], secrets: readonly Uint8Array[]): void {
  for (const t of texts) {
    for (const b of secrets) {
      expect(t).not.toContain(encodeBase64Url(b));
      expect(t).not.toContain(hex(b));
      expect(t).not.toContain(Array.from(b).join(", "));
    }
  }
}

const assertionArb = fc.record({
  authenticatorData: fc.uint8Array({ minLength: 37, maxLength: 64 }),
  clientDataJSON: fc.uint8Array({ minLength: 1, maxLength: 64 }),
  signature: fc.uint8Array({ minLength: 8, maxLength: 72 }),
});

describe("redact on print, wire untouched", () => {
  it(
    "a parsed statement prints no byte field, and its JSON, bytes and challenge are unchanged",
    () => {
      fc.assert(
        fc.property(anyStatementArb, (s) => {
          const json = statementJson(s);
          if (!json.ok) return;
          const p = parseStatement(json.value);
          expect(p.ok).toBe(true);
          if (!p.ok) return;
          const got = p.value;
          expect(JSON.stringify(got)).toBe(JSON.stringify(plain(s)));
          expect(Object.keys(got)).toEqual(Object.keys(plain(s)));
          const again = statementJson(got);
          expect(again.ok && again.value).toBe(json.value);
          const bytes = [statementBytes(got), statementBytes(s)];
          expect(bytes.map((b) => (b.ok ? hex(b.value) : "refused"))).toEqual([
            hex(new TextEncoder().encode(json.value)),
            hex(new TextEncoder().encode(json.value)),
          ]);
          const challenges = [statementChallenge(got), statementChallenge(s)];
          const [a, b] = challenges.map((c) => (c.ok ? hex(c.value) : "refused"));
          expect(a).toBe(b);
          const texts = [inspect(got), String(got), `${got}`, inspect({ got }, { depth: 9 })];
          for (const t of texts) expect(t).toContain("approvals.Statement{");
          expectNoBytes(texts, [got.nonce, got.argsHash, got.evidenceHash]);
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "a parsed receipt prints no byte field and no proof, and its JSON is a plain object's",
    () => {
      fc.assert(
        fc.property(
          anyStatementArb,
          assertionArb,
          fc.uint8Array({ minLength: 1, maxLength: 1024 }),
          (statement, assertion, proof) => {
            const built = buildReceipt({ statement, keyId: "k_1", assertion });
            if (!built.ok) return;
            const doc =
              statement.factors === undefined
                ? built.value
                : `{"factors":[{"proof":"${encodeBase64Url(proof)}","type":"otp"}],${built.value.slice(1)}`;
            const r = parseReceipt(doc);
            expect(r.ok).toBe(true);
            if (!r.ok) return;
            const got = r.value;
            const expected = {
              statement: plain(got.statement),
              keyId: got.keyId,
              webauthn: {
                authenticatorData: got.webauthn.authenticatorData,
                clientDataJSON: got.webauthn.clientDataJSON,
                signature: got.webauthn.signature,
              },
              ...(got.factors === undefined
                ? {}
                : { factors: got.factors.map((f) => ({ type: f.type, proof: f.proof })) }),
            };
            expect(JSON.stringify(got)).toBe(JSON.stringify(expected));
            const texts = [inspect(got), String(got), inspect(got.webauthn), inspect(got.factors)];
            const secrets = [
              got.statement.nonce,
              got.statement.argsHash,
              got.webauthn.signature,
              got.webauthn.authenticatorData,
              ...(got.factors?.map((f) => f.proof) ?? []),
            ].filter((b) => b.length >= 8);
            expectNoBytes(texts, secrets);
          },
        ),
        params(Math.max(100, Math.floor(RUNS / 2))),
      );
    },
    TIMEOUT,
  );
});
