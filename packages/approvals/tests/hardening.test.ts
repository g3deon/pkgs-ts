import { describe, expect, it } from "vitest";
import {
  checkClientData,
  evidenceHash,
  isValidText,
  parseStatement,
  type Statement,
  statementJson,
} from "../src/index.js";
import { statement, text } from "./helpers.js";

// The functions are typed, and a caller from plain JavaScript (or through a cast) is not: what the
// types promise has to be checked where it matters, because a value that passes as the wrong kind
// reaches a signed document or a security decision.

describe("the text rule, at run time", () => {
  it("refuses what is not a string", () => {
    for (const value of [5, {}, null, undefined, ["a"], { length: 3 }, true]) {
      expect(isValidText(value as unknown as string), String(value)).toBe(false);
    }
    expect(isValidText("host_01")).toBe(true);
  });
});

describe("statementJson, at run time", () => {
  const refusal = (s: unknown): string => {
    const got = statementJson(s as Statement);
    return got.ok ? "ok" : got.error.message;
  };

  it("never writes an object as a text, or adds a member through a crafted toString", () => {
    const crafted = { toString: () => 'x","admin":"1' };
    for (const field of ["deployment", "host", "proposal", "capability", "jobVersion"] as const) {
      expect(refusal({ ...statement(), [field]: crafted }), field).toBe(
        `91916 Invalid call to approvals argument=Statement.${field[0]?.toUpperCase()}${field.slice(1)}`,
      );
      expect(refusal({ ...statement(), [field]: {} }), field).toContain("argument=Statement.");
    }
  });

  it("refuses a hash or a nonce that is not a Uint8Array", () => {
    const base = statement();
    for (const [field, argument] of [
      ["argsHash", "ArgsHash"],
      ["evidenceHash", "EvidenceHash"],
      ["nonce", "Nonce"],
    ] as const) {
      for (const value of [
        new ArrayBuffer(32),
        Array.from(base[field]),
        "A".repeat(32),
        { length: 32 },
        null,
      ]) {
        expect(refusal({ ...base, [field]: value }), `${field} ${typeof value}`).toBe(
          `91916 Invalid call to approvals argument=Statement.${argument}`,
        );
      }
    }
  });

  it("refuses times that are not numbers, and a statement that is not an object", () => {
    expect(refusal({ ...statement(), issuedAt: "1764699880" })).toContain("Statement.IssuedAt");
    expect(refusal({ ...statement(), expiresAt: null })).toContain("Statement.ExpiresAt");
    expect(refusal(null)).toContain("argument=Statement");
    expect(refusal(undefined)).toContain("argument=Statement");
  });
});

describe("the reason for a bad time, in the order of Go's parser", () => {
  const document = (issuedAt: string, expiresAt: string): string =>
    (statementJson(statement()) as { ok: true; value: string }).value
      .replace('"issuedAt":1764699880', `"issuedAt":${issuedAt}`)
      .replace('"expiresAt":1764700000', `"expiresAt":${expiresAt}`);

  const reason = (issuedAt: string, expiresAt: string): string => {
    const got = parseStatement(document(issuedAt, expiresAt));
    return got.ok ? "ok" : (got.error.reason ?? got.error.message);
  };

  it("judges issuedAt whole (kind, then range) before expiresAt", () => {
    expect(reason("-1", '"1"')).toBe("Time out of range");
    expect(reason('"1"', "-1")).toBe("Not an integer");
    expect(reason("1764699880", '"1"')).toBe("Not an integer");
    expect(reason("1764699880", "-1")).toBe("Time out of range");
    expect(reason("1.5", "1764700000")).toBe("Not an integer");
    expect(reason("-1", "-1")).toBe("Time out of range");
  });
});

describe("checkClientData, at run time", () => {
  const challenge = new Uint8Array(32).fill(7);
  const clientData = (origin: string): Uint8Array =>
    text(
      `{"type":"webauthn.get","challenge":"${Buffer.from(challenge).toString("base64url")}","origin":"${origin}"}`,
    );
  const argument = (data: Uint8Array, expect_: unknown): string => {
    const got = checkClientData(data, expect_ as Parameters<typeof checkClientData>[1]);
    return got.ok ? "ok" : (got.error.argument ?? got.error.check ?? got.error.message);
  };

  it("takes the origins as a list, never as a string a substring of which matches", () => {
    const data = clientData("https://app.example.org");
    expect(argument(data, { challenge, origins: ["https://app.example.org"] })).toBe("ok");
    expect(argument(data, { challenge, origins: "https://app.example.org" })).toBe(
      "expect.origins",
    );
    expect(argument(clientData(""), { challenge, origins: "https://app.example.org" })).toBe(
      "expect.origins",
    );
    expect(argument(data, { challenge, origins: [] })).toBe("expect.origins");
    expect(argument(data, { challenge })).toBe("expect.origins");
  });

  it("refuses an empty or missing expected challenge instead of matching an empty one", () => {
    const data = clientData("https://app.example.org");
    const origins = ["https://app.example.org"];
    expect(argument(data, { challenge: new Uint8Array(0), origins })).toBe("expect.challenge");
    expect(argument(data, { origins })).toBe("expect.challenge");
    expect(argument(data, { challenge: "AAAA", origins })).toBe("expect.challenge");
  });

  it("refuses client data that is not bytes", () => {
    expect(
      argument("{}" as unknown as Uint8Array, { challenge, origins: ["https://a.example"] }),
    ).toBe("clientData");
  });
});

describe("evidenceHash", () => {
  it("hashes bytes, and the empty evidence too", () => {
    expect(evidenceHash(new Uint8Array(0))).toHaveLength(32);
  });
});
