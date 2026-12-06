import { describe, expect, it } from "vitest";
import {
  type Assertion,
  argsHash,
  buildReceipt,
  evidenceHash,
  FACTOR_OTP,
  parseReceipt,
  parseStatement,
  reviewApproval,
  type Statement,
  SUITE_WEBAUTHN_ES256,
  SUITE_WEBAUTHN_ES256_FACTORS,
  statementChallenge,
  statementJson,
} from "../src/index.js";
import { b64, statement, text, toHex } from "./helpers.js";

/**
 * The second-factor extension point of the Go twin (DEVOPS-575, approvals/v0.1.0): a statement may
 * require factors (the signed member "factors", suite webauthn-es256+factors), a receipt carries one
 * opaque proof per factor, and the review compares the statement's factors with the app's own.
 */

const FACTORS_SUITE = "webauthn-es256+factors";

function factorStatement(overrides: Partial<Statement> = {}): Statement {
  return statement({ suite: FACTORS_SUITE, factors: ["otp"], ...overrides });
}

function failure(result: { ok: boolean; error?: { message: string } }): string {
  return result.ok ? "ok" : (result.error?.message ?? "");
}

function must<T>(result: { ok: true; value: T } | { ok: false; error: { message: string } }): T {
  if (!result.ok) throw new Error(result.error.message);
  return result.value;
}

const INVALID_FACTORS = "91916 Invalid call to approvals argument=Statement.Factors";

describe("the constants of the second factor", () => {
  it("are Go's", () => {
    expect(SUITE_WEBAUTHN_ES256).toBe("webauthn-es256");
    expect(SUITE_WEBAUTHN_ES256_FACTORS).toBe("webauthn-es256+factors");
    expect(FACTOR_OTP).toBe("otp");
  });
});

describe("statementJson with factors", () => {
  it("writes factors between expiresAt and host, and the factors suite", () => {
    const json = must(statementJson(factorStatement()));
    expect(json).toBe(
      `{"argsHash":"${b64(new Uint8Array(32).fill(1))}","capability":"crm.contacts.update",` +
        `"deployment":"mejia-prod","evidenceHash":"${b64(new Uint8Array(32).fill(2))}",` +
        `"expiresAt":1764700000,"factors":["otp"],"host":"host_01","issuedAt":1764699880,` +
        `"jobVersion":"7","nonce":"${b64(new Uint8Array(16).fill(3))}","proposal":"p_123",` +
        `"suite":"webauthn-es256+factors","type":"g3deon.approvals.approval"}`,
    );
  });

  it("leaves a v1 statement byte for byte as it was, with no factors or an empty list", () => {
    const v1 = must(statementJson(statement()));
    expect(v1).not.toContain("factors");
    expect(must(statementJson(statement({ factors: [] })))).toBe(v1);
    expect(must(statementJson(statement({ factors: undefined })))).toBe(v1);
  });

  it("gives a factor statement another challenge than its v1 twin", () => {
    const a = must(statementChallenge(statement()));
    const b = must(statementChallenge(factorStatement()));
    expect(toHex(a)).not.toBe(toHex(b));
  });

  it("ties the suite and the factors both ways, as invalid_call Statement.Factors", () => {
    expect(failure(statementJson(statement({ suite: FACTORS_SUITE })))).toBe(INVALID_FACTORS);
    expect(failure(statementJson(statement({ suite: FACTORS_SUITE, factors: [] })))).toBe(
      INVALID_FACTORS,
    );
    expect(failure(statementJson(statement({ factors: ["otp"] })))).toBe(INVALID_FACTORS);
  });

  it("refuses a list that is not 1 to 4 known types, sorted, each once", () => {
    for (const factors of [
      ["otp", "otp"],
      ["OTP"],
      ["sms"],
      [""],
      ["otp", "otp", "otp", "otp", "otp"],
    ]) {
      expect(failure(statementJson(factorStatement({ factors }))), JSON.stringify(factors)).toBe(
        INVALID_FACTORS,
      );
    }
  });

  it("refuses factors of the wrong run-time type", () => {
    for (const factors of ["otp", [1], [null], { 0: "otp", length: 1 }, 7]) {
      const s = { ...factorStatement(), factors } as unknown as Statement;
      expect(failure(statementJson(s)), JSON.stringify(factors)).toBe(INVALID_FACTORS);
    }
  });

  it("judges the suite first, then the factors, then the other fields, as Go does", () => {
    expect(failure(statementJson(statement({ suite: "webauthn-es384", factors: ["sms"] })))).toBe(
      "91902 The approval suite is not supported",
    );
    expect(failure(statementJson(factorStatement({ factors: ["sms"], host: "" })))).toBe(
      INVALID_FACTORS,
    );
    expect(failure(statementJson(factorStatement({ host: "" })))).toBe(
      "91916 Invalid call to approvals argument=Statement.Host",
    );
  });

  it("writes the factors it judged, even from a list that changes when read again", () => {
    let reads = 0;
    const shifty = new Proxy(["otp"], {
      get(target, key, receiver) {
        if (key === "0") {
          reads++;
          return reads === 1 ? "otp" : 'otp","injected';
        }
        return Reflect.get(target, key, receiver);
      },
    });
    const json = statementJson(factorStatement({ factors: shifty }));
    expect(json.ok && json.value).toContain(`"factors":["otp"]`);
  });
});

describe("parseStatement with factors", () => {
  const json = () => must(statementJson(factorStatement()));
  const v1 = () => must(statementJson(statement()));
  const reason = (doc: string) => {
    const got = parseStatement(doc);
    return got.ok ? "ok" : `${got.error.part}/${got.error.reason}`;
  };

  it("reads a factor statement back to its fields, and a v1 one with no factors member", () => {
    expect(must(parseStatement(json()))).toEqual(factorStatement());
    const old = must(parseStatement(v1()));
    expect("factors" in old).toBe(false);
    expect(old).toEqual(statement());
  });

  it("refuses factors that are not 1 to 4 known types, sorted, each once", () => {
    for (const value of [
      `[]`,
      `"otp"`,
      `null`,
      `[1]`,
      `["sms"]`,
      `["otp","otp"]`,
      `{}`,
      `["OTP"]`,
    ]) {
      expect(reason(json().replace(`"factors":["otp"]`, `"factors":${value}`)), value).toBe(
        "statement/Invalid factors",
      );
    }
  });

  it("ties the suite and the factors both ways", () => {
    expect(reason(json().replace(FACTORS_SUITE, "webauthn-es256"))).toBe(
      "statement/Suite and factors disagree",
    );
    expect(reason(v1().replace(`"suite":"webauthn-es256"`, `"suite":"${FACTORS_SUITE}"`))).toBe(
      "statement/Suite and factors disagree",
    );
  });

  it("leaves an unknown suite to the verifier, with or without factors", () => {
    expect(reason(json().replace(FACTORS_SUITE, "webauthn-es384"))).toBe("ok");
    expect(reason(v1().replace(`"suite":"webauthn-es256"`, `"suite":"webauthn-es384"`))).toBe("ok");
  });

  it("judges in Go's order: members, factors, text members, suite agreement, type, bytes, times", () => {
    const badFactors = json().replace(`"factors":["otp"]`, `"factors":[]`);
    // Members come first.
    expect(reason(badFactors.replace(/}$/, `,"x":1}`))).toBe("statement/Unknown member");
    // Then the factors, before every other member's value.
    expect(reason(badFactors.replace(`"host":"host_01"`, `"host":""`))).toBe(
      "statement/Invalid factors",
    );
    expect(reason(badFactors.replace(`"type":"g3deon.approvals.approval"`, `"type":"x"`))).toBe(
      "statement/Invalid factors",
    );
    // A text member before the suite's agreement.
    const disagree = json().replace(FACTORS_SUITE, "webauthn-es256");
    expect(reason(disagree.replace(`"host":"host_01"`, `"host":""`))).toBe(
      "statement/Invalid text",
    );
    expect(reason(json().replace(FACTORS_SUITE, "a b"))).toBe("statement/Invalid text");
    // The suite's agreement before the type, the hashes and the times.
    expect(reason(disagree.replace(`"type":"g3deon.approvals.approval"`, `"type":"x"`))).toBe(
      "statement/Suite and factors disagree",
    );
    expect(reason(disagree.replace(/"argsHash":"[^"]+"/, `"argsHash":"x"`))).toBe(
      "statement/Suite and factors disagree",
    );
    expect(reason(disagree.replace(/"issuedAt":\d+/, `"issuedAt":-1`))).toBe(
      "statement/Suite and factors disagree",
    );
  });
});

const assertion = (): Assertion => ({
  authenticatorData: new Uint8Array(37).fill(5),
  clientDataJSON: text("{}"),
  signature: new Uint8Array(70).fill(6),
});

const PROOF = new Uint8Array(32).fill(9);

describe("parseReceipt with factors", () => {
  // The calling system's server adds the proofs to the receipt the app built: the receipt's
  // leading factors member (base64url holds no bracket), replaced by another one.
  const stripFactors = (doc: string) => doc.replace(/^\{"factors":\[[^\]]*\],/, "{");
  const withFactors = (doc: string, factors: string) =>
    `{"factors":${factors},${stripFactors(doc).slice(1)}`;
  const good = () =>
    withFactors(
      must(buildReceipt({ statement: factorStatement(), keyId: "k_1", assertion: assertion() })),
      `[{"proof":"${b64(PROOF)}","type":"otp"}]`,
    );
  const v1 = () =>
    must(buildReceipt({ statement: statement(), keyId: "k_1", assertion: assertion() }));
  const reason = (doc: string) => {
    const got = parseReceipt(doc);
    return got.ok ? "ok" : `${got.error.part}/${got.error.reason}`;
  };
  const proof = (p: string, type = `"otp"`) => `[{"proof":${p},"type":${type}}]`;

  it("reads the proofs, in the statement's order", () => {
    const r = must(parseReceipt(good()));
    expect(r.statement).toEqual(factorStatement());
    expect(r.factors).toEqual([{ type: "otp", proof: PROOF }]);
    expect(good().startsWith(`{"factors":[{"proof":"${b64(PROOF)}","type":"otp"}],"keyId":`)).toBe(
      true,
    );
  });

  it("reads a v1 receipt with no factors member", () => {
    const r = must(parseReceipt(v1()));
    expect("factors" in r).toBe(false);
  });

  it("requires proofs exactly when the statement requires factors", () => {
    expect(reason(stripFactors(good()))).toBe("receipt/Factors disagree");
    expect(reason(withFactors(v1(), proof(`"${b64(PROOF)}"`)))).toBe("receipt/Factors disagree");
    expect(
      reason(
        withFactors(
          good(),
          `[{"proof":"${b64(PROOF)}","type":"otp"},{"proof":"${b64(PROOF)}","type":"otp"}]`,
        ),
      ),
    ).toBe("receipt/Factors disagree");
  });

  it("judges a proof by the factor rules alone: every damage is Invalid factors", () => {
    for (const factors of [
      `[]`,
      `{}`,
      `null`,
      `"otp"`,
      `[1]`,
      `[{}]`,
      proof(`"abc="`),
      proof(`"ab+/"`),
      proof(`""`),
      proof(`"${b64(new Uint8Array(1025).fill(1))}"`),
      proof(`1`),
      proof(`"${b64(PROOF)}"`, `"sms"`),
      proof(`"${b64(PROOF)}"`, `1`),
      proof(`"${b64(PROOF)}"`, `"OTP"`),
      `[{"proof":"${b64(PROOF)}"}]`,
      `[{"type":"otp"}]`,
      `[{"proof":"${b64(PROOF)}","type":"otp","x":1}]`,
      `[${Array(5)
        .fill(`{"proof":"${b64(PROOF)}","type":"otp"}`)
        .join(",")}]`,
    ]) {
      expect(reason(withFactors(good(), factors)), factors).toBe("receipt/Invalid factors");
    }
  });

  it("takes a proof of 1 to 1024 bytes", () => {
    expect(reason(withFactors(good(), proof(`"${b64(new Uint8Array(1).fill(1))}"`)))).toBe("ok");
    expect(reason(withFactors(good(), proof(`"${b64(new Uint8Array(1024).fill(1))}"`)))).toBe("ok");
  });

  it("reads in Go's order: receipt members, keyId, statement, webauthn, factors, agreement", () => {
    const badFactors = withFactors(good(), "[]");
    expect(reason(badFactors.replace(/}$/, `,"x":1}`))).toBe("receipt/Unknown member");
    expect(reason(badFactors.replace(`"keyId":"k_1"`, `"keyId":""`))).toBe(
      "receipt/Invalid key ID",
    );
    expect(reason(badFactors.replace(`"host":"host_01"`, `"host":""`))).toBe(
      "statement/Invalid text",
    );
    // webauthn is read before the receipt's own factors.
    expect(reason(badFactors.replace(/"signature":"[^"]+"/, `"signature":"x="`))).toBe(
      "webauthn/Invalid base64url",
    );
    // A statement's broken factors is the statement's, before the receipt's agreement.
    expect(reason(good().replace(`"factors":["otp"]`, `"factors":[]`))).toBe(
      "statement/Invalid factors",
    );
    // The keyId's kind before a broken proof.
    expect(reason(withFactors(good(), proof(`"abc="`)).replace(/"keyId":"k_1"/, `"keyId":1`))).toBe(
      "receipt/Not a string",
    );
    // A broken proof before the agreement: two proofs, one broken, for one required factor.
    expect(
      reason(
        withFactors(
          good(),
          `[{"proof":"${b64(PROOF)}","type":"otp"},{"proof":"abc=","type":"otp"}]`,
        ),
      ),
    ).toBe("receipt/Invalid factors");
  });
});

// Decided by the founder on 2026-12-05: only the server puts factor proofs in a receipt. The app
// builds the receipt of a factor statement without them, and the calling system's server adds them
// before Go's Verify; Go's ParseReceipt refuses the receipt until it does.
describe("buildReceipt with factors", () => {
  const INPUT_FACTORS = "91916 Invalid call to approvals argument=input.factors";

  it("refuses a factors input, whatever its value, as invalid_call input.factors", () => {
    for (const factors of [
      [{ type: "otp", proof: PROOF }],
      [],
      undefined,
      null,
      "otp",
      [{ type: "sms", proof: PROOF }],
    ]) {
      for (const s of [factorStatement(), statement()]) {
        const input = { statement: s, keyId: "k_1", assertion: assertion(), factors };
        expect(failure(buildReceipt(input as never)), `${s.suite} ${String(factors)}`).toBe(
          INPUT_FACTORS,
        );
      }
    }
  });

  it("refuses the factors input before anything else it could refuse", () => {
    const input = {
      statement: factorStatement({ host: "" }),
      keyId: "",
      assertion: assertion(),
      factors: [],
    };
    expect(failure(buildReceipt(input as never))).toBe(INPUT_FACTORS);
  });

  it("refuses a factors member a plain JavaScript caller reaches through the prototype", () => {
    const input = Object.create({ factors: [{ type: "otp", proof: PROOF }] });
    Object.assign(input, { statement: factorStatement(), keyId: "k_1", assertion: assertion() });
    expect(failure(buildReceipt(input))).toBe(INPUT_FACTORS);
  });

  it("builds a factor statement's receipt without proofs, the statement holding its factors", () => {
    const doc = must(
      buildReceipt({ statement: factorStatement(), keyId: "k_1", assertion: assertion() }),
    );
    expect(doc.startsWith(`{"keyId":"k_1","statement":`)).toBe(true);
    expect(doc).not.toContain(`"proof"`);
    expect(doc).toContain(`,"statement":${must(statementJson(factorStatement()))},"webauthn":{`);
  });

  it("leaves Go's ParseReceipt to refuse that receipt until the server adds the proofs", () => {
    const doc = must(
      buildReceipt({ statement: factorStatement(), keyId: "k_1", assertion: assertion() }),
    );
    expect(failure(parseReceipt(doc))).toBe(
      "91901 The approval receipt is malformed part=receipt reason=Factors disagree",
    );
    // The server writes the member first: "factors" sorts before "keyId".
    const completed = `{"factors":[{"proof":"${b64(PROOF)}","type":"otp"}],${doc.slice(1)}`;
    const r = must(parseReceipt(completed));
    expect(r.factors).toEqual([{ type: "otp", proof: PROOF }]);
    expect(r.statement).toEqual(factorStatement());
  });

  it("still refuses what Go's ParseReceipt would refuse, factors aside", () => {
    expect(
      failure(buildReceipt({ statement: factorStatement(), keyId: "", assertion: assertion() })),
    ).toBe("91901 The approval receipt is malformed part=receipt reason=Invalid key ID");
    expect(
      failure(
        buildReceipt({
          statement: factorStatement(),
          keyId: "k_1",
          assertion: { ...assertion(), signature: new Uint8Array(7) },
        }),
      ),
    ).toBe("91901 The approval receipt is malformed part=webauthn reason=Wrong length");
    expect(
      failure(
        buildReceipt({
          statement: statement({ suite: FACTORS_SUITE }),
          keyId: "k_1",
          assertion: assertion(),
        }),
      ),
    ).toBe(INVALID_FACTORS);
  });

  it("writes no factors member for a v1 statement, which Go reads as it is", () => {
    const plain = must(
      buildReceipt({ statement: statement(), keyId: "k_1", assertion: assertion() }),
    );
    expect(plain.startsWith(`{"keyId":"k_1",`)).toBe(true);
    expect("factors" in must(parseReceipt(plain))).toBe(false);
  });
});

describe("reviewApproval with factors", () => {
  const args = `{"contactId":"c_42"}`;
  const evidence = text("evidence");
  const expectAction = {
    deployment: "mejia-prod",
    host: "host_01",
    proposal: "p_123",
    capability: "crm.contacts.update",
    jobVersion: "7",
  };
  const request = (s: Statement, overrides: Record<string, unknown> = {}) => ({
    statement: must(statementJson(s)),
    args,
    evidence,
    challenge: must(statementChallenge(s)),
    ...overrides,
  });
  // The statement over these arguments and this evidence, so only the field under test can differ.
  const bound = (s: Statement): Statement => ({
    ...s,
    argsHash: must(argsHash(args)),
    evidenceHash: evidenceHash(evidence),
  });
  const now = 1764699900;
  const review = (s: Statement, expect: Record<string, unknown>, overrides = {}) =>
    reviewApproval(request(s, overrides) as never, { now, expect: expect as never });

  it("accepts a factor statement the app declares, and shows its factors", () => {
    const s = bound(factorStatement());
    const got = review(s, { ...expectAction, factors: ["otp"], factorsConfirmed: true });
    expect(failure(got)).toBe("ok");
    if (got.ok) {
      expect(got.value.statement.factors).toEqual(["otp"]);
      expect(got.value.display.statement).toContain(`"factors":["otp"]`);
      expect(got.value.canonical.statement).toContain(`"suite":"webauthn-es256+factors"`);
    }
  });

  it("refuses a factor statement an app does not declare, and a downgrade, as mismatch factors", () => {
    expect(failure(review(bound(factorStatement()), expectAction))).toBe(
      "91903 The approval is for another action field=factors",
    );
    expect(failure(review(bound(factorStatement()), { ...expectAction, factors: [] }))).toBe(
      "91903 The approval is for another action field=factors",
    );
    expect(
      failure(
        review(bound(statement()), { ...expectAction, factors: ["otp"], factorsConfirmed: true }),
      ),
    ).toBe("91903 The approval is for another action field=factors");
    expect(failure(review(bound(statement()), { ...expectAction, factors: [] }))).toBe("ok");
  });

  it("compares factors after evidenceHash and before the binding", () => {
    const s = bound(factorStatement());
    expect(failure(review(s, expectAction, { evidence: text("other") }))).toBe(
      "91903 The approval is for another action field=evidenceHash",
    );
    expect(
      failure(
        review(s, {
          ...expectAction,
          nonce: new Uint8Array(16).fill(8),
          issuedAt: s.issuedAt,
          expiresAt: s.expiresAt,
        }),
      ),
    ).toBe("91903 The approval is for another action field=factors");
  });

  it("refuses a factor declaration that is not known types each once, as invalid_call want.Factors", () => {
    for (const factors of [["sms"], ["otp", "otp"], "otp", [1], ["OTP"], null]) {
      expect(
        failure(review(bound(factorStatement()), { ...expectAction, factors })),
        JSON.stringify(factors),
      ).toBe("91916 Invalid call to approvals argument=want.Factors");
    }
  });

  it("judges the declaration after the binding and before the arguments", () => {
    const s = bound(factorStatement());
    expect(
      failure(review(s, { ...expectAction, nonce: new Uint8Array(16), factors: ["sms"] })),
    ).toBe("91916 Invalid call to approvals argument=want.IssuedAt");
    expect(failure(review(s, { ...expectAction, factors: ["sms"] }, { args: "{" }))).toBe(
      "91916 Invalid call to approvals argument=want.Factors",
    );
  });

  it("refuses evidence that is not bytes as invalid_call want.Evidence, where Go does", () => {
    const s = bound(statement());
    for (const bad of [undefined, null, "evidence", [1, 2]]) {
      expect(failure(review(s, expectAction, { evidence: bad })), String(bad)).toBe(
        "91916 Invalid call to approvals argument=want.Evidence",
      );
    }
    // After the action's fields, before the binding.
    expect(failure(review(s, { ...expectAction, host: "" }, { evidence: undefined }))).toBe(
      "91916 Invalid call to approvals argument=want.Host",
    );
    expect(
      failure(review(s, { ...expectAction, nonce: new Uint8Array(16) }, { evidence: undefined })),
    ).toBe("91916 Invalid call to approvals argument=want.Evidence");
    // Empty evidence is evidence.
    const empty = { ...s, evidenceHash: evidenceHash(new Uint8Array(0)) };
    expect(failure(review(empty, expectAction, { evidence: new Uint8Array(0) }))).toBe("ok");
  });
});
// Decided by the founder on 2026-12-05: a required ceremony gate. The app passes
// expect.factorsConfirmed === true only after its server has confirmed the code; the review refuses a
// factor statement without it, and refuses true for a statement without factors.
describe("reviewApproval's ceremony gate, expect.factorsConfirmed", () => {
  const args = `{"contactId":"c_42"}`;
  const evidence = text("evidence");
  const action = {
    deployment: "mejia-prod",
    host: "host_01",
    proposal: "p_123",
    capability: "crm.contacts.update",
    jobVersion: "7",
  };
  const bound = (s: Statement): Statement => ({
    ...s,
    argsHash: must(argsHash(args)),
    evidenceHash: evidenceHash(evidence),
  });
  const review = (s: Statement, expect: Record<string, unknown>, overrides = {}) =>
    reviewApproval(
      {
        statement: must(statementJson(s)),
        args,
        evidence,
        challenge: must(statementChallenge(s)),
        ...overrides,
      } as never,
      { now: 1764699900, expect: expect as never },
    );
  const GATE = "91916 Invalid call to approvals argument=expect.factorsConfirmed";

  it("passes a factor statement only with factorsConfirmed exactly true", () => {
    const s = bound(factorStatement());
    expect(failure(review(s, { ...action, factors: ["otp"], factorsConfirmed: true }))).toBe("ok");
    for (const confirmed of [undefined, false, "true", 1, null, {}, [true], new Boolean(true)]) {
      const expect_ = { ...action, factors: ["otp"], factorsConfirmed: confirmed };
      expect(failure(review(s, expect_)), String(confirmed)).toBe(GATE);
    }
    // Left out entirely.
    expect(failure(review(s, { ...action, factors: ["otp"] }))).toBe(GATE);
  });

  it("refuses true for a statement without factors, and takes false or nothing", () => {
    const s = bound(statement());
    expect(failure(review(s, { ...action, factorsConfirmed: true }))).toBe(GATE);
    expect(failure(review(s, { ...action, factors: [], factorsConfirmed: true }))).toBe(GATE);
    expect(failure(review(s, { ...action, factorsConfirmed: false }))).toBe("ok");
    expect(failure(review(s, { ...action, factors: [], factorsConfirmed: false }))).toBe("ok");
    expect(failure(review(s, action))).toBe("ok");
    for (const confirmed of ["false", 0, null]) {
      expect(
        failure(review(s, { ...action, factorsConfirmed: confirmed })),
        String(confirmed),
      ).toBe(GATE);
    }
  });

  it("catches an app that confirms factors it does not declare, whatever the statement", () => {
    expect(failure(review(bound(factorStatement()), { ...action, factorsConfirmed: true }))).toBe(
      GATE,
    );
    // Without the confirmation, an undeclared factor statement stays mismatch factors.
    expect(failure(review(bound(factorStatement()), action))).toBe(
      "91903 The approval is for another action field=factors",
    );
    // A declared factor the statement drops is still a downgrade.
    expect(
      failure(review(bound(statement()), { ...action, factors: ["otp"], factorsConfirmed: true })),
    ).toBe("91903 The approval is for another action field=factors");
  });

  it("judges the gate after want.Factors and before the arguments and the statement", () => {
    const s = bound(factorStatement());
    expect(failure(review(s, { ...action, factors: ["sms"], factorsConfirmed: "x" }))).toBe(
      "91916 Invalid call to approvals argument=want.Factors",
    );
    expect(failure(review(s, { ...action, factors: ["otp"] }, { args: "{" }))).toBe(GATE);
    expect(failure(review(s, { ...action, factors: ["otp"] }, { statement: "{}" }))).toBe(GATE);
  });

  it("opens the gate only on an own factorsConfirmed, never an inherited one", () => {
    const s = bound(factorStatement());
    const inherited = Object.assign(Object.create({ factorsConfirmed: true }), {
      ...action,
      factors: ["otp"],
    });
    expect(failure(review(s, inherited))).toBe(GATE);
    const proto = Object.prototype as Record<string, unknown>;
    proto["factorsConfirmed"] = true;
    try {
      expect(failure(review(s, { ...action, factors: ["otp"] }))).toBe(GATE);
    } finally {
      delete proto["factorsConfirmed"];
    }
    expect(failure(review(s, { ...action, factors: ["otp"], factorsConfirmed: true }))).toBe("ok");
  });

  it("reads expect.factors once", () => {
    let reads = 0;
    const expect_ = {
      ...action,
      factorsConfirmed: true,
      get factors() {
        reads++;
        return reads === 1 ? ["otp"] : [];
      },
    };
    const got = review(bound(factorStatement()), expect_);
    expect(reads).toBe(1);
    expect(failure(got)).toBe("ok");
  });

  it("reads the request's evidence and challenge once", () => {
    const s = bound(factorStatement());
    const expect_ = { ...action, factors: ["otp"], factorsConfirmed: true };
    let evidenceReads = 0;
    let challengeReads = 0;
    const goodChallenge = must(statementChallenge(s));
    // Built here, not through review(): spreading the request would call the getters before the
    // package sees them.
    const request = {
      statement: must(statementJson(s)),
      args,
      get evidence() {
        evidenceReads++;
        return evidenceReads === 1 ? evidence : "x";
      },
      get challenge() {
        challengeReads++;
        return challengeReads === 1 ? goodChallenge : "x";
      },
    };
    const got = reviewApproval(request as never, { now: 1764699900, expect: expect_ as never });
    expect([evidenceReads, challengeReads]).toEqual([1, 1]);
    expect(failure(got)).toBe("ok");
  });

  it("reads factorsConfirmed once, as it reads the factors", () => {
    let reads = 0;
    const expect_ = {
      ...action,
      factors: ["otp"],
      get factorsConfirmed() {
        reads++;
        return reads === 1;
      },
    };
    const got = review(bound(factorStatement()), expect_);
    expect(reads).toBe(1);
    expect(failure(got)).toBe("ok");
  });
});
// Decided by the founder on 2026-12-05: expect.factors is the factor types alone, fail-closed, and
// the package has no check: the code's secret must never be in the browser.
describe("expect.factors, types only and fail-closed", () => {
  const args = `{"contactId":"c_42"}`;
  const evidence = text("evidence");
  const action = {
    deployment: "mejia-prod",
    host: "host_01",
    proposal: "p_123",
    capability: "crm.contacts.update",
    jobVersion: "7",
  };
  const s = {
    ...factorStatement(),
    argsHash: must(argsHash(args)),
    evidenceHash: evidenceHash(evidence),
  };
  const review = (expect: Record<string, unknown>) =>
    reviewApproval(
      {
        statement: must(statementJson(s)),
        args,
        evidence,
        challenge: must(statementChallenge(s)),
      },
      { now: 1764699900, expect: expect as never },
    );

  it("refuses Go's {type, check} pairs: a declaration is the types alone", () => {
    for (const factors of [[{ type: "otp", check: () => true }], [{ type: "otp" }]]) {
      expect(failure(review({ ...action, factors }))).toBe(
        "91916 Invalid call to approvals argument=want.Factors",
      );
    }
  });

  it("has no check member to hand a secret to", () => {
    expect(failure(review({ ...action, factors: ["otp"], check: () => true }))).toBe(
      "91916 Invalid call to approvals argument=expect",
    );
  });

  it("treats an absent declaration as none, so an undeclared factor statement is refused", () => {
    expect(failure(review(action))).toBe("91903 The approval is for another action field=factors");
  });
});

// Decided by the founder on 2026-12-05: the review compares the challenge first.
describe("the factor comparison, after the challenge", () => {
  const args = `{"contactId":"c_42"}`;
  const evidence = text("evidence");
  const action = {
    deployment: "mejia-prod",
    host: "host_01",
    proposal: "p_123",
    capability: "crm.contacts.update",
    jobVersion: "7",
  };
  const s = {
    ...factorStatement(),
    argsHash: must(argsHash(args)),
    evidenceHash: evidenceHash(evidence),
  };
  const review = (expect: Record<string, unknown>, challenge: Uint8Array) =>
    reviewApproval(
      { statement: must(statementJson(s)), args, evidence, challenge },
      { now: 1764699900, expect: expect as never },
    );
  const wrong = new Uint8Array(32).fill(4);

  it("reports a wrong challenge before an undeclared or a declared factor", () => {
    expect(failure(review(action, wrong))).toBe(
      "91903 The approval is for another action field=challenge",
    );
    expect(failure(review({ ...action, factors: ["otp"], factorsConfirmed: true }, wrong))).toBe(
      "91903 The approval is for another action field=challenge",
    );
    expect(failure(review(action, must(statementChallenge(s))))).toBe(
      "91903 The approval is for another action field=factors",
    );
  });

  it("still judges the ceremony gate, in step 1, before the challenge", () => {
    expect(failure(review({ ...action, factors: ["otp"] }, wrong))).toBe(
      "91916 Invalid call to approvals argument=expect.factorsConfirmed",
    );
  });
});
