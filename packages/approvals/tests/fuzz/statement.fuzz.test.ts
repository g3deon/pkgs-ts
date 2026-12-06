import { createHash } from "node:crypto";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  argsHash,
  buildReceipt,
  type Expectation,
  encodeBase64Url,
  evidenceHash,
  jcs,
  parseReceipt,
  parseStatement,
  reviewApproval,
  type Statement,
  statementBytes,
  statementChallenge,
  statementJson,
  TAGS,
} from "../../src/index.js";
import {
  anyStatementArb,
  badIdentifierArb,
  factorListArb,
  fuzzRuns,
  fuzzTimeout,
  identifierArb,
  params,
  statementArb,
  utf8,
} from "./arbitraries.js";

const RUNS = fuzzRuns();
const TIMEOUT = fuzzTimeout(RUNS);

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

type Field = Exclude<keyof Statement, "suite">;
const TEXT_FIELDS = ["deployment", "host", "proposal", "capability", "jobVersion"] as const;
const GO_NAME: Record<Field, string> = {
  deployment: "Deployment",
  host: "Host",
  proposal: "Proposal",
  capability: "Capability",
  jobVersion: "JobVersion",
  argsHash: "ArgsHash",
  evidenceHash: "EvidenceHash",
  factors: "Factors",
  nonce: "Nonce",
  issuedAt: "IssuedAt",
  expiresAt: "ExpiresAt",
};

function sameStatement(a: Statement, b: Statement): void {
  expect({
    ...a,
    argsHash: hex(a.argsHash),
    evidenceHash: hex(a.evidenceHash),
    nonce: hex(a.nonce),
  }).toEqual({
    ...b,
    argsHash: hex(b.argsHash),
    evidenceHash: hex(b.evidenceHash),
    nonce: hex(b.nonce),
  });
}

/** A different valid value for one field of a valid statement. */
const mutationArb = fc.tuple(
  statementArb,
  fc.constantFrom<Field>(
    "deployment",
    "host",
    "proposal",
    "capability",
    "jobVersion",
    "argsHash",
    "evidenceHash",
    "nonce",
    "issuedAt",
    "expiresAt",
  ),
  identifierArb,
  fc.uint8Array({ minLength: 32, maxLength: 32 }),
  fc.integer({ min: 1, max: 1000 }),
);

function changed(
  s: Statement,
  field: Field,
  text: string,
  bytes: Uint8Array,
  n: number,
): Statement {
  switch (field) {
    case "argsHash":
    case "evidenceHash": {
      const b = bytes.slice();
      if (hex(b) === hex(s[field]) || b.every((x) => x === 0))
        b[0] = ((s[field][0] ?? 0) + 1) & 0xff;
      if (b.every((x) => x === 0)) b[1] = 1;
      return { ...s, [field]: b };
    }
    case "nonce": {
      const b = s.nonce.slice();
      b[n % b.length] = ((b[n % b.length] as number) + n) & 0xff;
      if (n % 256 === 0) return { ...s, nonce: Uint8Array.from([...s.nonce, 1]) };
      return { ...s, nonce: b };
    }
    case "issuedAt":
      return {
        ...s,
        issuedAt: s.issuedAt > 0 ? s.issuedAt - 1 : s.issuedAt,
        expiresAt: s.expiresAt + 1,
      };
    case "expiresAt":
      return { ...s, expiresAt: s.expiresAt + n };
    default:
      if (text !== s[field]) return { ...s, [field]: text };
      return {
        ...s,
        [field]:
          text.length < 128 ? `${text}!` : `${text.slice(0, 127)}${text.endsWith("!") ? "#" : "!"}`,
      };
  }
}

describe("statements under fuzzing", () => {
  it(
    "a valid statement's bytes are canonical JSON equal to themselves and read back to it",
    () => {
      fc.assert(
        fc.property(statementArb, (s) => {
          const json = statementJson(s);
          expect(json.ok).toBe(true);
          if (!json.ok) return;
          const canonical = jcs.canonicalize(json.value, 1 << 16);
          expect(canonical.ok && canonical.value).toBe(json.value);
          const bytes = statementBytes(s);
          expect(bytes.ok && new TextDecoder().decode(bytes.value)).toBe(json.value);
          const back = parseStatement(json.value);
          expect(back.ok).toBe(true);
          if (back.ok) sameStatement(back.value, s);
          const challenge = statementChallenge(s);
          const want = createHash("sha256").update(TAGS.approval).update(json.value).digest("hex");
          expect(challenge.ok && hex(challenge.value)).toBe(want);
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "changing any one field changes the bytes and the challenge",
    () => {
      fc.assert(
        fc.property(mutationArb, ([s, field, text, bytes, n]) => {
          const t = changed(s, field, text, bytes, n);
          const a = statementChallenge(s);
          const b = statementChallenge(t);
          fc.pre(b.ok);
          expect(a.ok).toBe(true);
          if (!a.ok || !b.ok) return;
          expect(hex(a.value)).not.toBe(hex(b.value));
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "a broken field is refused, naming the field as Go does",
    () => {
      fc.assert(
        fc.property(
          statementArb,
          fc.constantFrom(
            ...TEXT_FIELDS,
            "argsHash",
            "evidenceHash",
            "nonce",
            "issuedAt",
            "expiresAt",
            "suite",
          ),
          badIdentifierArb,
          fc.oneof(fc.nat(31), fc.integer({ min: 33, max: 80 })),
          fc.oneof(fc.nat(15), fc.integer({ min: 65, max: 100 })),
          fc.constantFrom(-1, 0.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1, Infinity, 2 ** 60),
          (s, field, bad, hashLen, nonceLen, badTime) => {
            let t: Statement;
            switch (field) {
              case "argsHash":
              case "evidenceHash":
                t = {
                  ...s,
                  [field]: hashLen === 0 ? new Uint8Array(32) : new Uint8Array(hashLen).fill(7),
                };
                break;
              case "nonce":
                t = { ...s, nonce: new Uint8Array(nonceLen).fill(7) };
                break;
              case "issuedAt":
              case "expiresAt":
                t = { ...s, [field]: badTime };
                break;
              case "suite":
                t = { ...s, suite: bad === "webauthn-es256" ? "" : bad };
                break;
              default:
                t = { ...s, [field]: bad };
            }
            const got = statementJson(t);
            expect(got.ok).toBe(false);
            if (got.ok) return;
            if (field === "suite") {
              expect(got.error.kind).toBe("unsupported_suite");
              return;
            }
            expect(got.error.kind).toBe("invalid_call");
            // A broken issuedAt can also be reported as an ExpiresAt that is not after it.
            const allowed =
              field === "issuedAt"
                ? ["Statement.IssuedAt", "Statement.ExpiresAt"]
                : [`Statement.${GO_NAME[field]}`];
            expect(allowed).toContain(got.error.argument);
          },
        ),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "parseStatement never throws on mutated statement documents and refuses with part statement or json",
    () => {
      fc.assert(
        fc.property(
          statementArb,
          fc.array(fc.tuple(fc.nat(), fc.integer({ min: 0, max: 255 })), {
            minLength: 1,
            maxLength: 3,
          }),
          (s, flips) => {
            const json = statementJson(s);
            if (!json.ok) return;
            const b = utf8(json.value);
            for (const [at, v] of flips) b[at % b.length] = v;
            const got = parseStatement(b);
            if (!got.ok) {
              expect(got.error.kind).toBe("malformed");
              expect(["statement", "json"]).toContain(got.error.part);
            }
          },
        ),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "reviewApproval refuses a review whose expectation leaves out who the action is for (A3)",
    () => {
      const now = 1_800_000_000;
      fc.assert(
        fc.property(
          statementArb,
          fc.constantFrom<"none" | "empty" | "undefined">("none", "empty", "undefined"),
          (s0, mode) => {
            const args = '{"id":1}';
            const hash = argsHash(args);
            if (!hash.ok) return;
            const evidence = new Uint8Array([1]);
            const s = {
              ...s0,
              argsHash: hash.value,
              evidenceHash: evidenceHash(evidence),
              issuedAt: now - 5,
              expiresAt: now + 60,
            };
            const challenge = statementChallenge(s);
            const json = statementJson(s);
            if (!challenge.ok || !json.ok) return;
            const expect_ =
              mode === "none"
                ? undefined
                : mode === "empty"
                  ? {}
                  : {
                      deployment: undefined,
                      host: undefined,
                      proposal: undefined,
                      capability: undefined,
                    };
            const review = reviewApproval(
              { statement: json.value, args, evidence, challenge: challenge.value },
              { now, expect: expect_ as unknown as Expectation },
            );
            expect(review.ok).toBe(false);
          },
        ),
        params(Math.min(RUNS, 200)),
      );
    },
    TIMEOUT,
  );

  it(
    "statementJson never throws on fields of the wrong run-time type (A4)",
    () => {
      fc.assert(
        fc.property(
          statementArb,
          fc.constantFrom(...TEXT_FIELDS),
          fc.constantFrom(null, ["a"], {}),
          (s, f, v) => {
            expect(() => statementJson({ ...s, [f]: v } as unknown as Statement)).not.toThrow();
          },
        ),
        params(Math.min(RUNS, 200)),
      );
    },
    TIMEOUT,
  );

  it(
    "what statementJson accepts, parseStatement reads back to the same statement, whatever the run-time types (A4)",
    () => {
      const wrong: fc.Arbitrary<[string, unknown]> = fc.oneof(
        fc.tuple(
          fc.constantFrom(...TEXT_FIELDS),
          fc.oneof(
            fc.integer(),
            fc.constant({ length: 1, charCodeAt: () => 65, toString: () => '"}' }),
          ),
        ),
        fc.tuple(
          fc.constantFrom("argsHash", "evidenceHash"),
          fc.oneof(fc.constant("x".repeat(32)), fc.constant(Array(32).fill(1))),
        ),
        fc.tuple(fc.constant("nonce"), fc.constant(Array(16).fill(300))),
      );
      fc.assert(
        fc.property(statementArb, wrong, (s, [f, v]) => {
          const t = { ...s, [f]: v } as unknown as Statement;
          const json = statementJson(t);
          if (!json.ok) return;
          const back = parseStatement(json.value);
          expect(back.ok).toBe(true);
          if (back.ok)
            expect(statementJson(back.value).ok && statementJson(back.value)).toEqual(json);
          expect(
            typeof (t as unknown as Record<string, unknown>)[f] === "string" ||
              v instanceof Uint8Array,
          ).toBe(true);
        }),
        params(Math.min(RUNS, 200)),
      );
    },
    TIMEOUT,
  );
});

/** An assertion of lengths an authenticator produces; the receipt does not verify it. */
const assertionArb = fc.record({
  authenticatorData: fc.uint8Array({ minLength: 37, maxLength: 64 }),
  clientDataJSON: fc.uint8Array({ minLength: 1, maxLength: 64 }),
  signature: fc.uint8Array({ minLength: 8, maxLength: 72 }),
});

/** The proof of one factor, as the calling system hands it. */
const proofArb = fc.uint8Array({ minLength: 1, maxLength: 1024 });

/** Go's rule for a statement's factors (validFactors and the suite tie): only `["otp"]` exists. */
function factorsAccepted(suite: string, factors: unknown): boolean {
  if (factors === undefined) return suite === "webauthn-es256";
  if (!Array.isArray(factors)) return false;
  if (factors.length === 0) return suite === "webauthn-es256";
  return suite === "webauthn-es256+factors" && factors.length === 1 && factors[0] === "otp";
}

describe("second factors under fuzzing (DEVOPS-575)", () => {
  it(
    "a statement with or without factors reads back to itself, factors included",
    () => {
      fc.assert(
        fc.property(anyStatementArb, (s) => {
          const json = statementJson(s);
          expect(json.ok).toBe(true);
          if (!json.ok) return;
          expect(json.value.includes(`"factors":["otp"],"host":`)).toBe(s.factors !== undefined);
          const back = parseStatement(json.value);
          expect(back.ok).toBe(true);
          if (back.ok) sameStatement(back.value, s);
        }),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  it(
    "statementJson accepts exactly the factor lists and suites Go accepts, else Statement.Factors",
    () => {
      fc.assert(
        fc.property(
          statementArb,
          fc.constantFrom("webauthn-es256", "webauthn-es256+factors"),
          factorListArb,
          (s, suite, factors) => {
            const t = { ...s, suite, factors } as unknown as Statement;
            const got = statementJson(t);
            expect(got.ok).toBe(factorsAccepted(suite, factors));
            if (!got.ok) {
              expect(got.error.kind).toBe("invalid_call");
              expect(got.error.argument).toBe("Statement.Factors");
            }
          },
        ),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  // Decided by the founder on 2026-12-05: a required ceremony gate.
  it(
    "a factor statement never passes review without factorsConfirmed: true, nor a plain one with it",
    () => {
      const now = 1_800_000_000;
      const absent = Symbol("absent");
      fc.assert(
        fc.property(
          anyStatementArb,
          factorListArb,
          fc.oneof(
            fc.constant<unknown>(absent),
            fc.constant<unknown>(undefined),
            fc.boolean(),
            fc.constantFrom<unknown>("true", "false", 1, 0, null, [true], {}),
            fc.anything(),
          ),
          (s0, factors, confirmed) => {
            const args = '{"id":1}';
            const hash = argsHash(args);
            if (!hash.ok) return;
            const evidence = new Uint8Array([1]);
            const s = {
              ...s0,
              argsHash: hash.value,
              evidenceHash: evidenceHash(evidence),
              issuedAt: now - 5,
              expiresAt: now + 60,
            };
            const challenge = statementChallenge(s);
            const json = statementJson(s);
            if (!challenge.ok || !json.ok) return;
            const expect_: Record<string, unknown> = {
              deployment: s.deployment,
              host: s.host,
              proposal: s.proposal,
              capability: s.capability,
              jobVersion: s.jobVersion,
              ...(factors === undefined ? {} : { factors }),
              ...(confirmed === absent ? {} : { factorsConfirmed: confirmed }),
            };
            const review = reviewApproval(
              { statement: json.value, args, evidence, challenge: challenge.value },
              { now, expect: expect_ as unknown as Expectation },
            );
            const required = s.factors !== undefined;
            if (review.ok) {
              expect(confirmed === true).toBe(required);
              expect(review.value.statement.factors !== undefined).toBe(required);
            }
            // And the gate opens for the one right answer: declared factors, confirmed.
            const declaredOtp =
              Array.isArray(factors) && factors.length === 1 && factors[0] === "otp";
            const declaredNone =
              factors === undefined || (Array.isArray(factors) && factors.length === 0);
            const passes = required
              ? declaredOtp && confirmed === true
              : declaredNone &&
                (confirmed === absent || confirmed === undefined || confirmed === false);
            expect(review.ok).toBe(passes);
          },
        ),
        params(RUNS),
      );
    },
    TIMEOUT,
  );

  // Decided by the founder on 2026-12-05: only the server puts factor proofs in a receipt.
  it(
    "a receipt reads back to its statement once the server adds the proofs, and takes no factors input",
    () => {
      fc.assert(
        fc.property(
          anyStatementArb,
          assertionArb,
          proofArb,
          fc.nat(3),
          (statement, assertion, proof, extra) => {
            const required = statement.factors !== undefined;
            const got = buildReceipt({ statement, keyId: "k_1", assertion });
            expect(got.ok).toBe(true);
            if (!got.ok) return;
            expect(got.value.startsWith(`{"keyId":"k_1",`)).toBe(true);
            // A factor statement's receipt waits for the server's proofs, as Go's ParseReceipt does.
            const direct = parseReceipt(got.value);
            expect(direct.ok).toBe(!required);
            if (!direct.ok) expect(direct.error.reason).toBe("Factors disagree");
            const completed = required
              ? `{"factors":[{"proof":"${encodeBase64Url(proof)}","type":"otp"}],${got.value.slice(1)}`
              : got.value;
            const back = parseReceipt(completed);
            expect(back.ok).toBe(true);
            if (!back.ok) return;
            sameStatement(back.value.statement, statement);
            expect(back.value.factors?.map((f) => [f.type, hex(f.proof)])).toEqual(
              required ? [["otp", hex(proof)]] : undefined,
            );
            // Any factors input is refused, the right proofs included.
            const offered = extra === 0 ? undefined : Array(extra).fill({ type: "otp", proof });
            const refused = buildReceipt({
              statement,
              keyId: "k_1",
              assertion,
              factors: offered,
            } as never);
            expect(!refused.ok && refused.error.argument).toBe("input.factors");
          },
        ),
        params(Math.max(100, Math.floor(RUNS / 2))),
      );
    },
    TIMEOUT,
  );
});
