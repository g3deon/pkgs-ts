// Blind tests for @g3deon/approvals (approvals/v0.1.0): statement second factors, receipt factor
// proofs, the review of factors, and the client-data folded member names (S2-2). Written from the
// public contract alone, never from the implementation.
//
// Sources, by group:
// - "statement factors": types/statement.d.ts (SUITE_WEBAUTHN_ES256_FACTORS, FACTOR_OTP,
//   Statement.factors, statementJson, readStatement, parseStatement); README.md "Statement and
//   challenge"; spec/approvals-doc.go "The statement", "Domain tags", "Limits", "Faults"
//   (ErrMalformed reasons, ErrInvalidCall Statement.<field>).
// - "receipt factors": types/receipt.d.ts (FactorProof, Receipt.factors, RECEIPT_LIMITS,
//   parseReceipt steps 1-7, buildReceipt); README.md "Receipt and client data";
//   spec/approvals-receipt-doc-comments.txt (ParseReceipt order and the proof rules);
//   spec/approvals-doc.go "The statement" and "Limits".
// - "review factors": types/review.d.ts (ExpectedAction.factors, reviewApproval steps 1-7);
//   README.md "The review"; spec/approvals-doc.go "Verify and what the caller records"
//   (Expected.Factors, want.Evidence) and "Faults" (ErrMismatch field factors).
// - "client data S2-2": types/client-data.d.ts (checkClientData); README.md "Receipt and client
//   data"; spec/approvals-doc.go "Faults" (ErrAssertion check list).

import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import {
  type ApprovalRequest,
  type ApprovalsError,
  type Assertion,
  argsHash,
  buildReceipt,
  checkClientData,
  type Expectation,
  evidenceHash,
  FACTOR_OTP,
  parseReceipt,
  parseStatement,
  RECEIPT_LIMITS,
  type Result,
  reviewApproval,
  STATEMENT_TYPE,
  type Statement,
  SUITE_WEBAUTHN_ES256,
  SUITE_WEBAUTHN_ES256_FACTORS,
  statementChallenge,
  statementJson,
} from "@g3deon/approvals";
import { describe, expect, it } from "vitest";

// ---------------------------------------------------------------------------------------------
// Helpers

function value<T>(r: Result<T>): T {
  if (!r.ok) throw new Error(`expected a value, got: ${r.error.message}`);
  return r.value;
}

function refusal<T>(r: Result<T>): ApprovalsError {
  if (r.ok) throw new Error("expected a refusal, got a value");
  return r.error;
}

function expectMalformed<T>(r: Result<T>, part: string, reason: string, label = ""): void {
  const e = refusal(r);
  expect({ kind: e.kind, code: e.code, part: e.part, reason: e.reason }, label).toEqual({
    kind: "malformed",
    code: 91901,
    part,
    reason,
  });
}

function expectCall<T>(r: Result<T>, argument: string, label = ""): void {
  const e = refusal(r);
  expect({ kind: e.kind, code: e.code, argument: e.argument }, label).toEqual({
    kind: "invalid_call",
    code: 91916,
    argument,
  });
}

function expectMismatch<T>(r: Result<T>, field: string, label = ""): void {
  const e = refusal(r);
  expect({ kind: e.kind, code: e.code, field: e.field }, label).toEqual({
    kind: "mismatch",
    code: 91903,
    field,
  });
}

function expectCheck<T>(r: Result<T>, check: string, label = ""): void {
  const e = refusal(r);
  expect({ kind: e.kind, code: e.code, check: e.check }, label).toEqual({
    kind: "assertion",
    code: 91910,
    check,
  });
}

const enc = new TextEncoder();
const b64 = (u: Uint8Array): string => Buffer.from(u).toString("base64url");
const hex = (u: Uint8Array | undefined): string =>
  u === undefined ? "undefined" : Buffer.from(u).toString("hex");
function sha256(...parts: Uint8Array[]): Uint8Array {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

// ---------------------------------------------------------------------------------------------
// Fixtures

const ARGS = `{"contactId":"c_42","patch":{"name":"Ana"}}`;
const OTHER_ARGS = `{"contactId":"c_42","patch":{"name":"Eve"}}`;
const EVIDENCE = enc.encode("the customer's request, as received");
const ISSUED = 1764699880;
const EXPIRES = ISSUED + 120;
const NOW = ISSUED + 10;
const NONCE = new Uint8Array(16).fill(7);
const ARGS_HASH = value(argsHash(ARGS));
const EVIDENCE_HASH = evidenceHash(EVIDENCE);
const AH = b64(ARGS_HASH);
const EH = b64(EVIDENCE_HASH);
const NB = b64(NONCE);
const ZERO32 = b64(new Uint8Array(32));

const PLAIN_JSON =
  `{"argsHash":"${AH}","capability":"crm.contacts.update","deployment":"mejia-prod",` +
  `"evidenceHash":"${EH}","expiresAt":${EXPIRES},"host":"host_01","issuedAt":${ISSUED},` +
  `"jobVersion":"7","nonce":"${NB}","proposal":"p_123","suite":"webauthn-es256",` +
  `"type":"g3deon.approvals.approval"}`;

const FACTORED_JSON =
  `{"argsHash":"${AH}","capability":"crm.contacts.update","deployment":"mejia-prod",` +
  `"evidenceHash":"${EH}","expiresAt":${EXPIRES},"factors":["otp"],"host":"host_01",` +
  `"issuedAt":${ISSUED},"jobVersion":"7","nonce":"${NB}","proposal":"p_123",` +
  `"suite":"webauthn-es256+factors","type":"g3deon.approvals.approval"}`;

const APPROVAL_TAG = enc.encode("g3deon.approvals.v1.approval\0");

/** A statement value, with or without the one valid factor list, and overrides. */
function stmt(withFactors: boolean, over: Partial<Statement> = {}): Statement {
  const base = {
    deployment: "mejia-prod",
    host: "host_01",
    proposal: "p_123",
    capability: "crm.contacts.update",
    argsHash: ARGS_HASH,
    evidenceHash: EVIDENCE_HASH,
    jobVersion: "7",
    nonce: NONCE,
    issuedAt: ISSUED,
    expiresAt: EXPIRES,
  };
  const s: Statement = withFactors
    ? { ...base, suite: SUITE_WEBAUTHN_ES256_FACTORS, factors: [FACTOR_OTP] }
    : { ...base, suite: SUITE_WEBAUTHN_ES256 };
  return { ...s, ...over };
}

/** A statement as a JSON object written by hand (never by the package), with overrides. */
function stmtObj(
  withFactors: boolean,
  over: Record<string, unknown> = {},
  drop: readonly string[] = [],
): Record<string, unknown> {
  const o: Record<string, unknown> = {
    argsHash: AH,
    capability: "crm.contacts.update",
    deployment: "mejia-prod",
    evidenceHash: EH,
    expiresAt: EXPIRES,
    ...(withFactors ? { factors: ["otp"] } : {}),
    host: "host_01",
    issuedAt: ISSUED,
    jobVersion: "7",
    nonce: NB,
    proposal: "p_123",
    suite: withFactors ? SUITE_WEBAUTHN_ES256_FACTORS : SUITE_WEBAUTHN_ES256,
    type: STATEMENT_TYPE,
    ...over,
  };
  for (const k of drop) delete o[k];
  return o;
}

function sdoc(
  withFactors: boolean,
  over: Record<string, unknown> = {},
  drop: readonly string[] = [],
): string {
  return JSON.stringify(stmtObj(withFactors, over, drop));
}

const AD_BYTES = new Uint8Array(37).fill(1);
const CDJ_BYTES = enc.encode("{}");
const SIG_BYTES = new Uint8Array(70).fill(2);
const AD = b64(AD_BYTES);
const CDJ = b64(CDJ_BYTES);
const SIG = b64(SIG_BYTES);
const ASSERTION: Assertion = {
  authenticatorData: AD_BYTES,
  clientDataJSON: CDJ_BYTES,
  signature: SIG_BYTES,
};
const PROOF_BYTES = new Uint8Array(32).fill(9);
const PROOF = b64(PROOF_BYTES);

function proofOf(n: number): { proof: string; type: string } {
  return { proof: b64(new Uint8Array(n).fill(9)), type: "otp" };
}

/** A receipt document written by hand: one otp proof by default. */
function rcpt(
  statement: Record<string, unknown>,
  over: Record<string, unknown> = {},
  drop: readonly string[] = [],
): string {
  const o: Record<string, unknown> = {
    keyId: "k_p1",
    statement,
    webauthn: { authenticatorData: AD, clientDataJSON: CDJ, signature: SIG },
    factors: [{ proof: PROOF, type: "otp" }],
    ...over,
  };
  for (const k of drop) delete o[k];
  return JSON.stringify(o);
}

const ACTION = {
  deployment: "mejia-prod",
  host: "host_01",
  proposal: "p_123",
  capability: "crm.contacts.update",
  jobVersion: "7",
};
const WITH_OTP: Expectation = { ...ACTION, factors: [FACTOR_OTP] };
const WITHOUT: Expectation = { ...ACTION };

function request(s: Statement, over: Partial<ApprovalRequest> = {}): ApprovalRequest {
  return {
    statement: value(statementJson(s)),
    args: ARGS,
    evidence: EVIDENCE,
    challenge: value(statementChallenge(s)),
    ...over,
  };
}

function review(req: ApprovalRequest, expectation: Expectation, now: number = NOW) {
  return reviewApproval(req, { now, expect: expectation });
}

// ---------------------------------------------------------------------------------------------

describe("statement factors", () => {
  it("blind: the factor constants are the Go twin's strings", () => {
    expect(SUITE_WEBAUTHN_ES256).toBe("webauthn-es256");
    expect(SUITE_WEBAUTHN_ES256_FACTORS).toBe("webauthn-es256+factors");
    expect(FACTOR_OTP).toBe("otp");
  });

  it("blind: statementJson writes factors between expiresAt and host, with the factors suite", () => {
    expect(value(statementJson(stmt(true)))).toBe(FACTORED_JSON);
  });

  it("blind: a statement without factors, or with an empty or undefined list, keeps its v1 bytes", () => {
    expect(value(statementJson(stmt(false)))).toBe(PLAIN_JSON);
    expect(value(statementJson(stmt(false, { factors: [] })))).toBe(PLAIN_JSON);
    expect(value(statementJson(stmt(false, { factors: undefined })))).toBe(PLAIN_JSON);
    const c = hex(sha256(APPROVAL_TAG, enc.encode(PLAIN_JSON)));
    expect(hex(value(statementChallenge(stmt(false, { factors: [] }))))).toBe(c);
  });

  it("blind: the challenge commits to the factors: SHA-256(tag || bytes), unlike the v1 one", () => {
    const factored = hex(value(statementChallenge(stmt(true))));
    expect(factored).toBe(hex(sha256(APPROVAL_TAG, enc.encode(FACTORED_JSON))));
    expect(factored).not.toBe(hex(value(statementChallenge(stmt(false)))));
  });

  it("blind: statementJson refuses a suite not tied to the list as invalid_call Statement.Factors", () => {
    expectCall(
      statementJson(stmt(false, { factors: [FACTOR_OTP] })),
      "Statement.Factors",
      "plain suite with otp",
    );
    expectCall(
      statementJson(stmt(false, { suite: SUITE_WEBAUTHN_ES256_FACTORS })),
      "Statement.Factors",
      "factors suite, list left out",
    );
    expectCall(
      statementJson(stmt(true, { factors: [] })),
      "Statement.Factors",
      "factors suite, empty list",
    );
  });

  it("blind: statementJson refuses repeated, unknown, miscased and too many types", () => {
    const lists: readonly (readonly string[])[] = [
      ["otp", "otp"],
      ["sms"],
      ["OTP"],
      ["otp", "otp", "otp", "otp", "otp"],
    ];
    for (const factors of lists) {
      expectCall(
        statementJson(stmt(true, { factors })),
        "Statement.Factors",
        JSON.stringify(factors),
      );
    }
  });

  it("blind: statementJson and parseStatement round-trip a statement with factors", () => {
    const parsed = value(parseStatement(FACTORED_JSON));
    expect(parsed.suite).toBe(SUITE_WEBAUTHN_ES256_FACTORS);
    expect(parsed.factors).toEqual(["otp"]);
    expect(value(statementJson(parsed))).toBe(FACTORED_JSON);
    expect(hex(value(statementChallenge(parsed)))).toBe(hex(value(statementChallenge(stmt(true)))));
    // Without the member, parseStatement sets no factors and the v1 bytes come back.
    const plain = value(parseStatement(PLAIN_JSON));
    expect("factors" in plain).toBe(false);
    expect(value(statementJson(plain))).toBe(PLAIN_JSON);
  });

  it("blind: parseStatement refuses a bad factors member as Invalid factors", () => {
    const bad: readonly unknown[] = [
      [],
      ["otp", "otp"],
      ["sms"],
      ["OTP"],
      ["otp", "otp", "otp", "otp", "otp"],
      "otp",
      [1],
      {},
      null,
    ];
    for (const factors of bad) {
      expectMalformed(
        parseStatement(sdoc(true, { factors })),
        "statement",
        "Invalid factors",
        JSON.stringify(factors),
      );
    }
  });

  it("blind: parseStatement judges the members before factors", () => {
    expectMalformed(
      parseStatement(sdoc(true, { factors: [], extra: 1 })),
      "statement",
      "Unknown member",
    );
    expectMalformed(
      parseStatement(sdoc(true, { factors: [] }, ["host"])),
      "statement",
      "Missing member",
    );
  });

  it("blind: parseStatement judges factors before text, type, hashes and times", () => {
    const others: readonly Record<string, unknown>[] = [
      { host: "" },
      { capability: "a b" },
      { suite: 5 },
      { type: "other" },
      { argsHash: ZERO32 },
      { nonce: "AA" },
      { issuedAt: -1 },
    ];
    for (const other of others) {
      expectMalformed(
        parseStatement(sdoc(true, { factors: ["sms"], ...other })),
        "statement",
        "Invalid factors",
        JSON.stringify(other),
      );
    }
  });

  it("blind: parseStatement refuses a known suite not tied to factors, both ways", () => {
    expectMalformed(
      parseStatement(sdoc(true, { suite: SUITE_WEBAUTHN_ES256 })),
      "statement",
      "Suite and factors disagree",
      "plain suite with factors",
    );
    expectMalformed(
      parseStatement(sdoc(false, { suite: SUITE_WEBAUTHN_ES256_FACTORS })),
      "statement",
      "Suite and factors disagree",
      "factors suite without factors",
    );
  });

  it("blind: parseStatement judges the text members before the suite's agreement", () => {
    expectMalformed(
      parseStatement(sdoc(true, { suite: SUITE_WEBAUTHN_ES256, host: "a b" })),
      "statement",
      "Invalid text",
    );
    expectMalformed(
      parseStatement(sdoc(false, { suite: SUITE_WEBAUTHN_ES256_FACTORS, capability: 7 })),
      "statement",
      "Not a string",
    );
    expectMalformed(
      parseStatement(sdoc(true, { suite: SUITE_WEBAUTHN_ES256, proposal: "" })),
      "statement",
      "Invalid text",
    );
  });

  it("blind: parseStatement judges the suite's agreement before type, hashes and times", () => {
    const others: readonly Record<string, unknown>[] = [
      { type: "other" },
      { evidenceHash: ZERO32 },
      { argsHash: "AA" },
      { nonce: "AA" },
      { expiresAt: -1 },
      { issuedAt: "1" },
    ];
    for (const other of others) {
      expectMalformed(
        parseStatement(sdoc(true, { suite: SUITE_WEBAUTHN_ES256, ...other })),
        "statement",
        "Suite and factors disagree",
        JSON.stringify(other),
      );
    }
  });

  it("blind: parseStatement ties no unknown suite to factors (only checked as text)", () => {
    const withF = value(parseStatement(sdoc(true, { suite: "webauthn-es512" })));
    expect(withF.suite).toBe("webauthn-es512");
    expect(withF.factors).toEqual(["otp"]);
    const without = value(parseStatement(sdoc(false, { suite: "webauthn-es512+factors" })));
    expect(without.suite).toBe("webauthn-es512+factors");
    expect("factors" in without).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------

describe("receipt factors", () => {
  it("blind: RECEIPT_LIMITS bounds a proof to 1..1024 bytes and a receipt to 4 proofs", () => {
    expect(RECEIPT_LIMITS.factorProof).toEqual({ min: 1, max: 1024 });
    expect(RECEIPT_LIMITS.maxFactors).toBe(4);
    expect(RECEIPT_LIMITS.maxBytes).toBe(16384);
  });

  it("blind: buildReceipt writes factors first, in RFC 8785 order, with the statement's bytes", () => {
    const doc = value(
      buildReceipt({
        statement: stmt(true),
        keyId: "k_p1",
        assertion: ASSERTION,
        factors: [{ type: FACTOR_OTP, proof: PROOF_BYTES }],
      }),
    );
    expect(doc).toBe(
      `{"factors":[{"proof":"${PROOF}","type":"otp"}],"keyId":"k_p1",` +
        `"statement":${FACTORED_JSON},"webauthn":{"authenticatorData":"${AD}",` +
        `"clientDataJSON":"${CDJ}","signature":"${SIG}"}}`,
    );
  });

  it("blind: buildReceipt writes no factors member for an empty or left-out list", () => {
    const none = value(
      buildReceipt({ statement: stmt(false), keyId: "k_p1", assertion: ASSERTION }),
    );
    const empty = value(
      buildReceipt({ statement: stmt(false), keyId: "k_p1", assertion: ASSERTION, factors: [] }),
    );
    expect(empty).toBe(none);
    expect(none).toBe(
      `{"keyId":"k_p1","statement":${PLAIN_JSON},"webauthn":{"authenticatorData":"${AD}",` +
        `"clientDataJSON":"${CDJ}","signature":"${SIG}"}}`,
    );
  });

  it("blind: buildReceipt refuses proofs that do not match the statement or the proof rules", () => {
    const otp = { type: FACTOR_OTP, proof: PROOF_BYTES };
    const cases: readonly [string, Result<string>][] = [
      [
        "factored, no proofs",
        buildReceipt({ statement: stmt(true), keyId: "k_p1", assertion: ASSERTION }),
      ],
      [
        "plain, one proof",
        buildReceipt({
          statement: stmt(false),
          keyId: "k_p1",
          assertion: ASSERTION,
          factors: [otp],
        }),
      ],
      [
        "proof of 1025 bytes",
        buildReceipt({
          statement: stmt(true),
          keyId: "k_p1",
          assertion: ASSERTION,
          factors: [{ type: FACTOR_OTP, proof: new Uint8Array(1025).fill(9) }],
        }),
      ],
      [
        "proof of 0 bytes",
        buildReceipt({
          statement: stmt(true),
          keyId: "k_p1",
          assertion: ASSERTION,
          factors: [{ type: FACTOR_OTP, proof: new Uint8Array(0) }],
        }),
      ],
      [
        "unknown type",
        buildReceipt({
          statement: stmt(true),
          keyId: "k_p1",
          assertion: ASSERTION,
          factors: [{ type: "sms", proof: PROOF_BYTES }],
        }),
      ],
    ];
    for (const [label, r] of cases) expect(r.ok, label).toBe(false);
  });

  it("blind: parseReceipt reads the proofs and the statement's factors", () => {
    const r = value(parseReceipt(rcpt(stmtObj(true))));
    expect(r.statement.factors).toEqual(["otp"]);
    expect(r.factors?.length).toBe(1);
    expect(r.factors?.[0]?.type).toBe("otp");
    expect(hex(r.factors?.[0]?.proof)).toBe(hex(PROOF_BYTES));
    expect(r.keyId).toBe("k_p1");
    // A v1 receipt has no factors field, on the receipt or on its statement.
    const v1 = value(parseReceipt(rcpt(stmtObj(false), {}, ["factors"])));
    expect("factors" in v1).toBe(false);
    expect(v1.factors).toBeUndefined();
    expect("factors" in v1.statement).toBe(false);
  });

  it("blind: buildReceipt with factors reads back through parseReceipt", () => {
    const doc = value(
      buildReceipt({
        statement: stmt(true),
        keyId: "k_p1",
        assertion: ASSERTION,
        factors: [{ type: FACTOR_OTP, proof: PROOF_BYTES }],
      }),
    );
    const r = value(parseReceipt(doc));
    expect(hex(r.factors?.[0]?.proof)).toBe(hex(PROOF_BYTES));
    expect(value(statementJson(r.statement))).toBe(FACTORED_JSON);
  });

  it("blind: a proof of 1 and of 1024 bytes is accepted, 0 and 1025 are Invalid factors", () => {
    expect(parseReceipt(rcpt(stmtObj(true), { factors: [proofOf(1)] })).ok).toBe(true);
    expect(parseReceipt(rcpt(stmtObj(true), { factors: [proofOf(1024)] })).ok).toBe(true);
    expectMalformed(
      parseReceipt(rcpt(stmtObj(true), { factors: [proofOf(0)] })),
      "receipt",
      "Invalid factors",
      "0 bytes",
    );
    expectMalformed(
      parseReceipt(rcpt(stmtObj(true), { factors: [proofOf(1025)] })),
      "receipt",
      "Invalid factors",
      "1025 bytes",
    );
  });

  it("blind: a proof not in canonical base64url is Invalid factors, never Invalid base64url", () => {
    for (const proof of ["AA==", "AB", "A+A", "A/A", "AA\nAA", "A"]) {
      expectMalformed(
        parseReceipt(rcpt(stmtObj(true), { factors: [{ proof, type: "otp" }] })),
        "receipt",
        "Invalid factors",
        JSON.stringify(proof),
      );
    }
  });

  it("blind: a factors member of the wrong shape is Invalid factors, part receipt", () => {
    const p = proofOf(8);
    const bad: readonly unknown[] = [
      [],
      {},
      "otp",
      null,
      ["x"],
      [{ proof: p.proof, type: "otp", extra: 1 }],
      [{ proof: p.proof }],
      [{ type: "otp" }],
      [{ proof: p.proof, type: "sms" }],
      [{ proof: p.proof, type: 1 }],
      [{ proof: 5, type: "otp" }],
      [p, p, p, p, p],
    ];
    for (const factors of bad) {
      expectMalformed(
        parseReceipt(rcpt(stmtObj(true), { factors })),
        "receipt",
        "Invalid factors",
        JSON.stringify(factors),
      );
    }
  });

  it("blind: well-formed proofs that differ in number from the statement are Factors disagree", () => {
    const p = proofOf(8);
    expectMalformed(
      parseReceipt(rcpt(stmtObj(true), { factors: [p, p] })),
      "receipt",
      "Factors disagree",
      "two proofs",
    );
    expectMalformed(
      parseReceipt(rcpt(stmtObj(true), { factors: [p, p, p, p] })),
      "receipt",
      "Factors disagree",
      "four proofs, the most step 6 lets through",
    );
  });

  it("blind: proofs present exactly when the statement has factors, else Factors disagree", () => {
    expectMalformed(
      parseReceipt(rcpt(stmtObj(true), {}, ["factors"])),
      "receipt",
      "Factors disagree",
      "factored statement, no proofs",
    );
    expectMalformed(
      parseReceipt(rcpt(stmtObj(false))),
      "receipt",
      "Factors disagree",
      "plain statement, one proof",
    );
  });

  it("blind: Invalid factors is judged before Factors disagree", () => {
    expectMalformed(
      parseReceipt(rcpt(stmtObj(false), { factors: [] })),
      "receipt",
      "Invalid factors",
    );
    expectMalformed(
      parseReceipt(rcpt(stmtObj(false), { factors: [{ proof: PROOF, type: "sms" }] })),
      "receipt",
      "Invalid factors",
    );
  });

  it("blind: a broken assertion is reported before the receipt's invalid factors", () => {
    expectMalformed(
      parseReceipt(
        rcpt(stmtObj(true), {
          webauthn: {
            authenticatorData: AD,
            clientDataJSON: CDJ,
            signature: b64(new Uint8Array(7)),
          },
          factors: [],
        }),
      ),
      "webauthn",
      "Wrong length",
    );
    expectMalformed(
      parseReceipt(
        rcpt(stmtObj(true), {
          webauthn: { authenticatorData: `${AD}=`, clientDataJSON: CDJ, signature: SIG },
          factors: [{ proof: "AB", type: "otp" }],
        }),
      ),
      "webauthn",
      "Invalid base64url",
    );
  });

  it("blind: the statement step, factors included, is judged before webauthn and the proofs", () => {
    expectMalformed(
      parseReceipt(
        rcpt(stmtObj(true, { suite: SUITE_WEBAUTHN_ES256 }), {
          webauthn: { authenticatorData: AD, clientDataJSON: CDJ, signature: "AA" },
          factors: [],
        }),
      ),
      "statement",
      "Suite and factors disagree",
    );
    expectMalformed(
      parseReceipt(rcpt(stmtObj(true, { factors: ["otp", "otp"] }), { factors: [] })),
      "statement",
      "Invalid factors",
    );
  });

  it("blind: the key ID is judged before the statement's factors", () => {
    const e = refusal(parseReceipt(rcpt(stmtObj(true, { factors: [] }), { keyId: "k p1" })));
    expect(e.kind).toBe("malformed");
    expect(e.reason).toBe("Invalid key ID");
  });

  it("blind: the receipt's members are judged before its factors", () => {
    expectMalformed(
      parseReceipt(rcpt(stmtObj(true), { factors: [], extra: 1 })),
      "receipt",
      "Unknown member",
    );
    expectMalformed(
      parseReceipt(rcpt(stmtObj(true), { factors: [] }, ["webauthn"])),
      "receipt",
      "Missing member",
    );
    expectMalformed(
      parseReceipt(rcpt(stmtObj(false), { Factors: [proofOf(8)] }, ["factors"])),
      "receipt",
      "Unknown member",
      "Factors is not factors",
    );
  });

  it("blind: the strict reader refuses a repeated or case-colliding factors member first", () => {
    const inner = rcpt(stmtObj(true));
    const p = JSON.stringify([proofOf(8)]);
    expectMalformed(parseReceipt(`{"factors":${p},${inner.slice(1)}`), "json", "Duplicate name");
    expectMalformed(
      parseReceipt(`{"Factors":${p},${inner.slice(1)}`),
      "json",
      "Case-colliding name",
    );
  });
});

// ---------------------------------------------------------------------------------------------

describe("review factors", () => {
  it("blind: both suites are accepted when the expectation declares the same factors", () => {
    const factored = value(review(request(stmt(true)), WITH_OTP));
    expect(factored.statement.factors).toEqual(["otp"]);
    expect(factored.statement.suite).toBe(SUITE_WEBAUTHN_ES256_FACTORS);
    const plain = value(review(request(stmt(false)), WITHOUT));
    expect(plain.statement.suite).toBe(SUITE_WEBAUTHN_ES256);
    expect("factors" in plain.statement).toBe(false);
    expect(value(review(request(stmt(false)), { ...ACTION, factors: [] })).statement.suite).toBe(
      SUITE_WEBAUTHN_ES256,
    );
  });

  it("blind: a statement that requires an undeclared factor is mismatch field factors", () => {
    const r = review(request(stmt(true)), WITHOUT);
    expectMismatch(r, "factors");
    expect(refusal(r).message).toBe("91903 The approval is for another action field=factors");
    expectMismatch(
      review(request(stmt(true)), { ...ACTION, factors: [] }),
      "factors",
      "empty list",
    );
  });

  it("blind: a statement that drops a declared factor (a downgrade) is mismatch field factors", () => {
    expectMismatch(review(request(stmt(false)), WITH_OTP), "factors");
  });

  it("blind: the action fields, argsHash and evidenceHash are compared before factors", () => {
    expectMismatch(review(request(stmt(true)), { ...ACTION, jobVersion: "8" }), "jobVersion");
    expectMismatch(review(request(stmt(true), { args: OTHER_ARGS }), WITHOUT), "argsHash");
    expectMismatch(
      review(request(stmt(true), { evidence: enc.encode("other evidence") }), WITHOUT),
      "evidenceHash",
    );
    expectMismatch(
      review(request(stmt(false), { evidence: new Uint8Array(0) }), WITH_OTP),
      "evidenceHash",
      "downgrade",
    );
  });

  it("blind: factors are compared before the nonce binding", () => {
    const binding = { nonce: new Uint8Array(16).fill(8), issuedAt: ISSUED, expiresAt: EXPIRES };
    expectMismatch(review(request(stmt(true)), { ...ACTION, ...binding }), "factors");
    expectMismatch(
      review(request(stmt(true)), { ...ACTION, factors: [FACTOR_OTP], ...binding }),
      "nonce",
      "factors agree, so the nonce is next",
    );
  });

  it("blind: factors are compared before the time checks and the challenge", () => {
    expectMismatch(review(request(stmt(true)), WITHOUT, EXPIRES + 60), "factors", "expired");
    expectMismatch(review(request(stmt(true)), WITHOUT, ISSUED - 600), "factors", "not yet valid");
    expectMismatch(
      review(request(stmt(true), { challenge: new Uint8Array(32).fill(3) }), WITHOUT),
      "factors",
      "wrong challenge",
    );
    expectMismatch(
      review(request(stmt(true), { challenge: new Uint8Array(32).fill(3) }), WITH_OTP),
      "challenge",
      "factors agree, so the challenge is next",
    );
  });

  it("blind: an unknown suite with factors is unsupported_suite before factors are compared", () => {
    const r = review(
      {
        statement: sdoc(true, { suite: "webauthn-es512" }),
        args: ARGS,
        evidence: EVIDENCE,
        challenge: new Uint8Array(32),
      },
      WITHOUT,
    );
    const e = refusal(r);
    expect({ kind: e.kind, code: e.code }).toEqual({ kind: "unsupported_suite", code: 91902 });
  });

  it("blind: a statement whose suite and factors disagree is malformed, not a factors mismatch", () => {
    const doc = sdoc(true, { suite: SUITE_WEBAUTHN_ES256 });
    expectMalformed(
      review(
        { statement: doc, args: ARGS, evidence: EVIDENCE, challenge: new Uint8Array(32) },
        WITHOUT,
      ),
      "statement",
      "Suite and factors disagree",
    );
  });

  it("blind: expect.factors with unknown, repeated or too many types is invalid_call want.Factors", () => {
    const lists: readonly (readonly string[])[] = [
      ["sms"],
      ["OTP"],
      [""],
      ["otp", "otp"],
      ["otp", "otp", "otp", "otp", "otp"],
    ];
    for (const factors of lists) {
      expectCall(
        review(request(stmt(true)), { ...ACTION, factors }),
        "want.Factors",
        JSON.stringify(factors),
      );
    }
  });

  it("blind: want.Factors is refused before the arguments, the statement and any mismatch", () => {
    const bad: Expectation = { ...ACTION, factors: ["sms"] };
    expectCall(review(request(stmt(true), { args: "{" }), bad), "want.Factors", "bad args");
    expectCall(
      review(request(stmt(true), { statement: "{}" }), bad),
      "want.Factors",
      "bad statement",
    );
    expectCall(
      review(request(stmt(true)), { ...bad, deployment: "other-prod" }),
      "want.Factors",
      "deployment mismatch",
    );
  });

  it("blind: evidence that is not a Uint8Array is want.Evidence, before arguments and statement", () => {
    const notBytes = "the evidence" as unknown as Uint8Array;
    expectCall(
      review(request(stmt(true), { evidence: notBytes, args: "{" }), WITH_OTP),
      "want.Evidence",
      "bad args",
    );
    expectCall(
      review(request(stmt(true), { evidence: notBytes, statement: "{}" }), WITH_OTP),
      "want.Evidence",
      "bad statement",
    );
  });

  it("blind: the display shows the factors, and differs between a factored and a plain statement", () => {
    const factored = value(review(request(stmt(true)), WITH_OTP));
    const plain = value(review(request(stmt(false)), WITHOUT));
    expect(factored.canonical.statement).toBe(FACTORED_JSON);
    expect(factored.display.statement).toContain(
      `"expiresAt":${EXPIRES},"factors":["otp"],"host":`,
    );
    expect(factored.display.statement).toContain(`"suite":"webauthn-es256+factors"`);
    expect(plain.display.statement).not.toContain("factors");
    expect(factored.display.statement).not.toBe(plain.display.statement);
    expect(factored.display.args).toBe(plain.display.args);
  });
});

// ---------------------------------------------------------------------------------------------

describe("client data S2-2", () => {
  const CHALLENGE = new Uint8Array(32).fill(5);
  const CH = b64(CHALLENGE);
  const ORIGIN = "https://app.example.com";

  function cd(
    extra: string,
    over: { type?: string; challenge?: string; origin?: string } = {},
  ): Uint8Array {
    const type = over.type ?? "webauthn.get";
    const challenge = over.challenge ?? CH;
    const origin = over.origin ?? ORIGIN;
    return enc.encode(
      `{"type":"${type}","challenge":"${challenge}","origin":"${origin}","crossOrigin":false${extra}}`,
    );
  }

  function check(doc: Uint8Array) {
    return checkClientData(doc, { challenge: CHALLENGE, origins: [ORIGIN] });
  }

  it("blind: client data with the exact names is accepted", () => {
    const r = value(check(cd("")));
    expect(r).toMatchObject({ type: "webauthn.get", challenge: CH, origin: ORIGIN });
  });

  it("blind: case variants of a known name are refused as clientData", () => {
    for (const extra of [
      `,"CrossOrigin":false`,
      `,"crossorigin":false`,
      `,"CROSSORIGIN":false`,
      `,"TopOrigin":"${ORIGIN}"`,
      `,"toporigin":"${ORIGIN}"`,
      `,"TYPE":"webauthn.get"`,
      `,"Origin":"${ORIGIN}"`,
      `,"CHALLENGE":"${CH}"`,
    ]) {
      expectCheck(check(cd(extra)), "clientData", extra);
    }
  });

  it("blind: names that become a known name once _ and - are dropped are refused as clientData", () => {
    for (const extra of [
      `,"cross_origin":false`,
      `,"cross-origin":false`,
      `,"-crossOrigin_":false`,
      `,"top-Origin":"${ORIGIN}"`,
      `,"top_origin":"${ORIGIN}"`,
      `,"_type":"webauthn.get"`,
      `,"t_Y-p_E":"webauthn.get"`,
      `,"ori-gin":"${ORIGIN}"`,
      `,"chal_lenge":"${CH}"`,
    ]) {
      expectCheck(check(cd(extra)), "clientData", extra);
    }
  });

  it("blind: a long s (U+017F) for the s of crossOrigin is refused as clientData", () => {
    for (const extra of [
      `,"cro\u017fsOrigin":false`,
      `,"cros\u017fOrigin":false`,
      `,"cro\u017fs_origin":false`,
      `,"CRO\u017fS-ORIGIN":false`,
      `,"cro\\u017fsOrigin":false`,
      `,"cro\\u017f\\u017f-origin":false`,
    ]) {
      expectCheck(check(cd(extra)), "clientData", JSON.stringify(extra));
    }
  });

  it("blind: escaped spellings that decode to a folded name are refused as clientData", () => {
    for (const extra of [
      `,"Cross\\u004frigin":false`,
      `,"cross\\u005forigin":false`,
      `,"top\\u002dOrigin":"${ORIGIN}"`,
      `,"\\u0054ype":"webauthn.get"`,
      `,"\\u0043hallenge":"${CH}"`,
    ]) {
      expectCheck(check(cd(extra)), "clientData", extra);
    }
  });

  it("blind: exact names written with escapes are the names themselves and are accepted", () => {
    const doc = enc.encode(
      `{"\\u0074ype":"webauthn.get","challenge":"${CH}","orig\\u0069n":"${ORIGIN}",` +
        `"cross\\u004frigin":false}`,
    );
    expect(value(check(doc))).toMatchObject({
      type: "webauthn.get",
      challenge: CH,
      origin: ORIGIN,
    });
  });

  it("blind: unrelated names, and names a space or a dot keeps apart, are accepted", () => {
    for (const extra of [
      `,"crossOrigin ":true`,
      `,"cross.origin":true`,
      `,"top Origin":"https://evil.example.com"`,
      `,"other_keys_can_be_added_here":"do not compare clientDataJSON against a template"`,
      `,"typed":"x"`,
      `,"origins":"x"`,
      `,"challenge2":"x"`,
      `,"\u212aey":"x"`,
    ]) {
      expect(check(cd(extra)).ok, JSON.stringify(extra)).toBe(true);
    }
  });

  it("blind: a folded name is clientData before the type, challenge and origin checks", () => {
    expectCheck(check(cd("", { type: "webauthn.create" })), "type", "control: wrong type alone");
    expectCheck(
      check(cd(`,"cross_origin":false`, { type: "webauthn.create" })),
      "clientData",
      "type",
    );
    expectCheck(
      check(cd("", { challenge: "AAAA" })),
      "challenge",
      "control: wrong challenge alone",
    );
    expectCheck(
      check(cd(`,"Top-Origin":"${ORIGIN}"`, { challenge: "AAAA" })),
      "clientData",
      "challenge",
    );
    expectCheck(
      check(cd("", { origin: "https://evil.example.com" })),
      "origin",
      "control: origin alone",
    );
    expectCheck(
      check(cd(`,"cro\u017fsOrigin":false`, { origin: "https://evil.example.com" })),
      "clientData",
      "origin",
    );
  });
});
