import { spawnSync } from "node:child_process";
import { Console } from "node:console";
import { Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { format, inspect } from "node:util";
import { describe, expect, it } from "vitest";
import {
  type Assertion,
  argsHash,
  buildReceipt,
  checkClientData,
  encodeBase64Url,
  evidenceHash,
  parseReceipt,
  parseStatement,
  reviewApproval,
  type Statement,
  statementBytes,
  statementChallenge,
  statementJson,
} from "../src/index.js";
import { statement, text, toHex } from "./helpers.js";

// Decided by the founder on 2026-12-05: redact on print, wire untouched. A statement, a receipt, a
// factor proof and every result that holds a nonce, a hash, a challenge or a proof print their type
// and non-secret members, with the bytes as a length, as Go's print.go does. Nothing enumerable
// changes, so JSON.stringify, the canonical bytes and the challenge stay byte for byte.

const INSPECT = Symbol.for("nodejs.util.inspect.custom");

function must<T>(result: { ok: true; value: T } | { ok: false; error: { message: string } }): T {
  if (!result.ok) throw new Error(result.error.message);
  return result.value;
}

/** What console.log writes for the values, through a console of its own. */
function logged(...values: unknown[]): string {
  let out = "";
  const sink = new Writable({
    write(chunk, _encoding, done) {
      out += String(chunk);
      done();
    },
  });
  new Console(sink).log(...values);
  return out;
}

/** Every way a value is turned into text for a log. */
function printed(value: unknown): string[] {
  return [
    inspect(value),
    inspect(value, { showHidden: true, depth: Number.POSITIVE_INFINITY }),
    format("%o", value),
    format("%O", value),
    format("%s", value),
    // Not format("%j"): that is JSON, the wire, which stays untouched by design.
    logged(value),
    logged({ wrapped: value }),
    String(value),
    `${value}`,
  ];
}

/** The ways bytes could leak: base64url, hex, and the decimal list inspect would print. */
function spellings(bytes: Uint8Array): string[] {
  return [encodeBase64Url(bytes), toHex(bytes), Array.from(bytes).join(", ")];
}

function expectNoLeak(texts: readonly string[], secrets: readonly Uint8Array[]): void {
  for (const t of texts) {
    for (const secret of secrets) {
      for (const s of spellings(secret)) expect(t, s).not.toContain(s);
    }
  }
}

const FACTORS_SUITE = "webauthn-es256+factors";
const PROOF = new Uint8Array(32).fill(9);
const assertion = (): Assertion => ({
  authenticatorData: new Uint8Array(37).fill(5),
  clientDataJSON: text("{}"),
  signature: new Uint8Array(70).fill(6),
});

const STATEMENT_TEXT =
  `approvals.Statement{suite: "webauthn-es256", deployment: "mejia-prod", host: "host_01", ` +
  `proposal: "p_123", capability: "crm.contacts.update", jobVersion: "7", nonce: 16 bytes, ` +
  `issuedAt: 2025-12-02T18:24:40Z, expiresAt: 2025-12-02T18:26:40Z}`;

describe("a parsed statement prints redacted", () => {
  const doc = must(statementJson(statement()));

  it("prints its type, its names and the length of the nonce, never a hash or the nonce", () => {
    const s = must(parseStatement(doc));
    expect(inspect(s)).toBe(STATEMENT_TEXT);
    expect(String(s)).toBe(STATEMENT_TEXT);
    expect(`${s}`).toBe(STATEMENT_TEXT);
    expect(logged(s)).toBe(`${STATEMENT_TEXT}\n`);
    expectNoLeak(printed(s), [s.nonce, s.argsHash, s.evidenceHash]);
  });

  it("prints the factor types of a factor statement", () => {
    const s = must(
      parseStatement(must(statementJson(statement({ suite: FACTORS_SUITE, factors: ["otp"] })))),
    );
    expect(inspect(s)).toContain(`suite: "webauthn-es256+factors"`);
    expect(inspect(s)).toContain(`, jobVersion: "7", factors: [otp], nonce: 16 bytes,`);
  });

  it("keeps every enumerable member, and so its JSON, as it was", () => {
    const s = must(parseStatement(doc));
    expect(Object.keys(s)).toEqual(Object.keys(statement()));
    expect(JSON.stringify(s)).toBe(JSON.stringify(statement()));
    expect(JSON.stringify(s)).toBe(JSON.stringify({ ...s }));
    expect("toJSON" in s).toBe(false);
    expect(Object.getPrototypeOf(s)).toBe(Object.prototype);
    expect(Object.isFrozen(s)).toBe(false);
    // The printing members are own, non-enumerable and unchangeable.
    for (const key of [INSPECT, "toString"] as const) {
      const d = Object.getOwnPropertyDescriptor(s, key);
      expect(d?.enumerable, String(key)).toBe(false);
      expect(d?.writable, String(key)).toBe(false);
      expect(d?.configurable, String(key)).toBe(false);
    }
    expect(Object.getOwnPropertySymbols(s)).toEqual([INSPECT]);
    expect(Object.prototype.toString.call(s)).toBe("[object Object]");
  });

  it("writes the same canonical bytes and challenge, and clones as a plain object", () => {
    const s = must(parseStatement(doc));
    expect(must(statementJson(s))).toBe(doc);
    expect(toHex(must(statementBytes(s)))).toBe(toHex(must(statementBytes(statement()))));
    expect(toHex(must(statementChallenge(s)))).toBe(toHex(must(statementChallenge(statement()))));
    const clone = structuredClone(s);
    expect(clone).toEqual(statement());
    expect(Object.getOwnPropertySymbols(clone)).toEqual([]);
  });

  it("prints a value set by hand after parsing on one line, never its bytes", () => {
    type Loose = { -readonly [K in keyof Statement]: unknown };
    const s = must(parseStatement(doc)) as unknown as Loose;
    s.host = 'a"b\nc\u202e';
    s.nonce = "AAAA-secret";
    s.issuedAt = Number.MAX_SAFE_INTEGER;
    s.expiresAt = 1.5;
    s.factors = ["otp", "a b"];
    const t = inspect(s);
    expect(t).toContain(`host: "a\\"b\\u000ac\\u202e"`);
    expect(t).toContain("nonce: not bytes");
    expect(t).toContain("issuedAt: 285428751-11-12T07:36:31Z");
    expect(t).toContain("expiresAt: not a time");
    expect(t).toContain(`factors: [otp, "a b"]`);
    expect(t).not.toContain("AAAA-secret");
    expect(t).not.toContain("\n");
  });

  it("prints as Go's print.go does inside a result", () => {
    const result = parseStatement(doc);
    expect(inspect(result).replace(/\s+/g, " ")).toBe(`{ ok: true, value: ${STATEMENT_TEXT} }`);
  });
});

describe("a printed time is Go's RFC 3339 text", () => {
  // From time.Unix(t, 0).UTC().Format(time.RFC3339) under go1.27.4.
  const go: readonly (readonly [number, string])[] = [
    [951782400, "2000-02-29T00:00:00Z"],
    [4107542400, "2100-03-01T00:00:00Z"],
    [99999999999, "5138-11-16T09:46:39Z"],
    [253402300799, "9999-12-31T23:59:59Z"],
    [253402300800, "10000-01-01T00:00:00Z"],
    [8640000000000, "275760-09-13T00:00:00Z"],
    [9007199254740991, "285428751-11-12T07:36:31Z"],
  ];
  it.each(go)("prints %d as %s", (time, want) => {
    const s = must(
      parseStatement(must(statementJson(statement({ issuedAt: 0, expiresAt: time })))),
    );
    expect(inspect(s)).toContain(`expiresAt: ${want}}`);
  });
});

describe("a parsed receipt prints redacted", () => {
  const completed = () => {
    const doc = must(
      buildReceipt({
        statement: statement({ suite: FACTORS_SUITE, factors: ["otp"] }),
        keyId: "k_1",
        assertion: assertion(),
      }),
    );
    return `{"factors":[{"proof":"${encodeBase64Url(PROOF)}","type":"otp"}],${doc.slice(1)}`;
  };

  it("prints the key ID, the statement, the assertion's lengths and each proof's length", () => {
    const r = must(parseReceipt(completed()));
    const statementText = inspect(r.statement);
    const want =
      `approvals.Receipt{keyId: "k_1", statement: ${statementText}, webauthn: ` +
      `{authenticatorData: 37 bytes, clientDataJSON: 2 bytes, signature: 70 bytes}, ` +
      `factors: [otp: 32 bytes]}`;
    expect(inspect(r)).toBe(want);
    expect(String(r)).toBe(want);
    expectNoLeak(printed(r), [
      PROOF,
      r.statement.nonce,
      r.statement.argsHash,
      r.webauthn.signature,
      r.webauthn.authenticatorData,
    ]);
  });

  it("prints a factor proof and the assertion redacted on their own", () => {
    const r = must(parseReceipt(completed()));
    const proof = r.factors?.[0];
    expect(inspect(proof)).toBe(`approvals.FactorProof{type: "otp", proof: 32 bytes}`);
    expect(String(proof)).toBe(`approvals.FactorProof{type: "otp", proof: 32 bytes}`);
    expect(inspect(r.factors)).toBe(`[ approvals.FactorProof{type: "otp", proof: 32 bytes} ]`);
    expect(inspect(r.webauthn)).toBe(
      "approvals.Assertion{authenticatorData: 37 bytes, clientDataJSON: 2 bytes, signature: 70 bytes}",
    );
    expectNoLeak(printed(proof), [PROOF]);
    expectNoLeak(printed(r.webauthn), [r.webauthn.signature]);
  });

  it("keeps the receipt's members and JSON as they were", () => {
    const r = must(parseReceipt(completed()));
    expect(Object.keys(r)).toEqual(["statement", "keyId", "webauthn", "factors"]);
    expect(Object.keys(r.webauthn)).toEqual(["authenticatorData", "clientDataJSON", "signature"]);
    expect(Object.keys(r.factors?.[0] ?? {})).toEqual(["type", "proof"]);
    const plain = {
      statement: { ...r.statement },
      keyId: r.keyId,
      webauthn: { ...r.webauthn },
      factors: r.factors?.map((p) => ({ ...p })),
    };
    expect(JSON.stringify(r)).toBe(JSON.stringify(plain));
    expect(structuredClone(r)).toEqual(plain);
  });

  it("prints a v1 receipt without a factors member", () => {
    const r = must(
      parseReceipt(
        must(buildReceipt({ statement: statement(), keyId: "k_1", assertion: assertion() })),
      ),
    );
    expect(inspect(r)).toMatch(/signature: 70 bytes\}\}$/);
    expect(inspect(r)).not.toContain("factors");
  });
});

describe("a review prints redacted", () => {
  const ARGS = `{"contactId":"c_42","iban":"ES9121000418450200051332"}`;
  const EVIDENCE = text("the customer's request");
  const s: Statement = statement({
    argsHash: must(argsHash(ARGS)),
    evidenceHash: evidenceHash(EVIDENCE),
  });
  const review = () =>
    must(
      reviewApproval(
        {
          statement: must(statementJson(s)),
          args: ARGS,
          evidence: EVIDENCE,
          challenge: must(statementChallenge(s)),
        },
        {
          now: 1764699890,
          expect: {
            deployment: s.deployment,
            host: s.host,
            proposal: s.proposal,
            capability: s.capability,
            jobVersion: s.jobVersion,
          },
        },
      ),
    );

  it("prints the statement, the lengths of the challenge and the texts, and the times", () => {
    const r = review();
    const json = r.canonical.statement.length;
    const want =
      `approvals.ApprovalReview{statement: ${STATEMENT_TEXT}, challenge: 32 bytes, canonical: {statement: ${json} bytes, args: ${ARGS.length} bytes}, ` +
      `display: {statement: ${json} bytes, args: ${ARGS.length} bytes}, lifetimeSeconds: 120, ` +
      `secondsLeft: 110}`;
    expect(inspect(r)).toBe(want);
    expect(String(r)).toBe(want);
    for (const t of printed(r)) {
      expect(t).not.toContain("ES9121000418450200051332");
      expect(t).not.toContain(r.canonical.statement);
    }
    expectNoLeak(printed(r), [r.challenge, s.nonce, s.argsHash, s.evidenceHash]);
  });

  it("prints its canonical and display texts as lengths when printed as objects", () => {
    const r = review();
    expect(inspect(r.canonical)).toMatch(
      /^approvals\.ApprovalReview\.canonical\{statement: \d+ bytes, args: \d+ bytes\}$/,
    );
    expect(inspect(r.display)).toMatch(
      /^approvals\.ApprovalReview\.display\{statement: \d+ bytes, args: \d+ bytes\}$/,
    );
    // The texts themselves are what the app shows, and stay plain strings.
    expect(typeof r.display.statement).toBe("string");
  });

  it("keeps the review's members and JSON as they were", () => {
    const r = review();
    expect(Object.keys(r)).toEqual([
      "statement",
      "challenge",
      "canonical",
      "display",
      "lifetimeSeconds",
      "secondsLeft",
    ]);
    expect(Object.keys(r.canonical)).toEqual(["statement", "args"]);
    const plain = {
      statement: { ...r.statement },
      challenge: r.challenge,
      canonical: { ...r.canonical },
      display: { ...r.display },
      lifetimeSeconds: r.lifetimeSeconds,
      secondsLeft: r.secondsLeft,
    };
    expect(JSON.stringify(r)).toBe(JSON.stringify(plain));
  });
});

describe("checked client data prints redacted", () => {
  it("prints the type and the origin, and the challenge as a length", () => {
    const challenge = new Uint8Array(32).fill(7);
    const data = text(
      `{"type":"webauthn.get","challenge":"${encodeBase64Url(challenge)}","origin":"https://app.example.org"}`,
    );
    const c = must(checkClientData(data, { challenge, origins: ["https://app.example.org"] }));
    const want = `approvals.ClientData{type: "webauthn.get", challenge: 43 bytes, origin: "https://app.example.org"}`;
    expect(inspect(c)).toBe(want);
    expect(String(c)).toBe(want);
    expectNoLeak(printed(c), [challenge]);
    expect(JSON.stringify(c)).toBe(JSON.stringify({ ...c }));
    expect(Object.keys(c)).toEqual(["type", "challenge", "origin"]);
  });
});

describe("under Bun", () => {
  it("Bun.inspect, util.inspect, console.log and String print a statement and a proof redacted", () => {
    const index = fileURLToPath(new URL("../src/index.ts", import.meta.url));
    const script = `
      import { inspect } from "node:util";
      const a = await import(${JSON.stringify(index)});
      const doc = ${JSON.stringify(must(statementJson(statement())))};
      const s = a.parseStatement(doc).value;
      const r = a.parseReceipt(${JSON.stringify(
        `{"factors":[{"proof":"${encodeBase64Url(PROOF)}","type":"otp"}],` +
          must(
            buildReceipt({
              statement: statement({ suite: FACTORS_SUITE, factors: ["otp"] }),
              keyId: "k_1",
              assertion: assertion(),
            }),
          ).slice(1),
      )}).value;
      console.log(JSON.stringify([Bun.inspect(s), inspect(s), String(s), Bun.inspect(r), Bun.inspect(r.factors[0]), JSON.stringify(s)]));
      console.log(s);
      console.log(r);
    `;
    const run = spawnSync("bun", ["-e", script], { encoding: "utf8" });
    expect(run.error, "bun must be installed, as the repository's package manager").toBeUndefined();
    expect(run.status, run.stderr).toBe(0);
    const [first, ...rest] = run.stdout.split("\n");
    const [bunInspect, nodeInspect, asString, receipt, proof, json] = JSON.parse(first ?? "[]");
    expect(bunInspect).toBe(STATEMENT_TEXT);
    expect(nodeInspect).toBe(STATEMENT_TEXT);
    expect(asString).toBe(STATEMENT_TEXT);
    expect(receipt).toContain("factors: [otp: 32 bytes]}");
    expect(proof).toBe(`approvals.FactorProof{type: "otp", proof: 32 bytes}`);
    expect(json).toBe(JSON.stringify(statement()));
    const logs = rest.join("\n");
    expect(logs).toContain(STATEMENT_TEXT);
    expect(logs).toContain("approvals.Receipt{");
    const s = statement();
    expectNoLeak([logs, bunInspect, receipt, proof], [PROOF, s.nonce, s.argsHash, s.evidenceHash]);
  });
});
