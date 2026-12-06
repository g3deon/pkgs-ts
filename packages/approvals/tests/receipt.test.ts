import { describe, expect, it } from "vitest";
import {
  type Assertion,
  buildReceipt,
  checkClientData,
  encodeBase64Url,
  parseReceipt,
  RECEIPT_LIMITS,
  statementChallenge,
} from "../src/index.js";
import { b64, statement, text } from "./helpers.js";

const assertion = (): Assertion => ({
  authenticatorData: new Uint8Array(37).fill(5),
  clientDataJSON: text("{}"),
  signature: new Uint8Array(70).fill(6),
});

function must<T>(result: { ok: true; value: T } | { ok: false; error: { message: string } }): T {
  if (!result.ok) throw new Error(result.error.message);
  return result.value;
}

describe("buildReceipt", () => {
  it("writes the members in RFC 8785 order, the statement as the challenge was made from it", () => {
    const doc = must(
      buildReceipt({ statement: statement(), keyId: "k_9f2c", assertion: assertion() }),
    );
    expect(doc.startsWith(`{"keyId":"k_9f2c","statement":{"argsHash":"`)).toBe(true);
    expect(doc).toContain(
      `"webauthn":{"authenticatorData":"${b64(assertion().authenticatorData)}","clientDataJSON":"e30","signature":"`,
    );
    expect(doc).not.toMatch(/\s/);
  });

  it("is read back by the parser to the very statement and assertion it was made from", () => {
    const s = statement({ issuedAt: 0, expiresAt: 5 });
    const doc = must(buildReceipt({ statement: s, keyId: "k", assertion: assertion() }));
    const back = must(parseReceipt(doc));
    expect(back.statement).toEqual(s);
    expect(back.keyId).toBe("k");
    expect(back.webauthn).toEqual(assertion());
    // So Host rebuilds the challenge the passkey signed.
    expect(must(statementChallenge(back.statement))).toEqual(must(statementChallenge(s)));
  });

  it("refuses what Host would refuse, before it is sent", () => {
    const build = (overrides: Partial<Assertion> = {}, keyId = "k") =>
      buildReceipt({ statement: statement(), keyId, assertion: { ...assertion(), ...overrides } });
    const reason = (r: ReturnType<typeof build>) =>
      r.ok ? "ok" : `${r.error.part}/${r.error.reason}`;
    expect(reason(build({}, ""))).toBe("receipt/Invalid key ID");
    expect(reason(build({}, "k k"))).toBe("receipt/Invalid key ID");
    expect(reason(build({}, 'k"'))).toBe("receipt/Invalid key ID");
    expect(reason(build({}, "k".repeat(129)))).toBe("receipt/Invalid key ID");
    expect(reason(build({ authenticatorData: new Uint8Array(36) }))).toBe("webauthn/Wrong length");
    expect(reason(build({ authenticatorData: new Uint8Array(1025) }))).toBe(
      "webauthn/Wrong length",
    );
    expect(reason(build({ clientDataJSON: new Uint8Array(0) }))).toBe("webauthn/Wrong length");
    expect(reason(build({ clientDataJSON: new Uint8Array(4097) }))).toBe("webauthn/Wrong length");
    expect(reason(build({ signature: new Uint8Array(7) }))).toBe("webauthn/Wrong length");
    expect(reason(build({ signature: new Uint8Array(73) }))).toBe("webauthn/Wrong length");
    expect(reason(build())).toBe("ok");
  });

  it("refuses a statement that is itself refused, with that statement's fault", () => {
    const got = buildReceipt({
      statement: statement({ suite: "other" }),
      keyId: "k",
      assertion: assertion(),
    });
    expect(!got.ok && got.error.kind).toBe("unsupported_suite");
    const zero = buildReceipt({
      statement: statement({ argsHash: new Uint8Array(32) }),
      keyId: "k",
      assertion: assertion(),
    });
    expect(!zero.ok && zero.error.argument).toBe("Statement.ArgsHash");
  });

  it("refuses a receipt over 16 KiB, as the reader does", () => {
    expect(RECEIPT_LIMITS.maxBytes).toBe(16384);
    const big = buildReceipt({
      statement: statement(),
      keyId: "k",
      assertion: {
        ...assertion(),
        authenticatorData: new Uint8Array(1024),
        clientDataJSON: new Uint8Array(4096),
      },
    });
    expect(big.ok).toBe(true);
    const limit = RECEIPT_LIMITS.maxBytes;
    const padded = `${must(big)}${" ".repeat(limit)}`;
    const got = parseReceipt(padded);
    expect(!got.ok && got.error.reason).toBe("Too long");
  });
});

describe("parseReceipt", () => {
  const good = () =>
    must(buildReceipt({ statement: statement(), keyId: "k_1", assertion: assertion() }));
  const refusal = (doc: string) => {
    const got = parseReceipt(doc);
    return got.ok ? "ok" : `${got.error.part}/${got.error.reason}`;
  };

  it("takes the document in any spelling the reader accepts, members in any order", () => {
    const parsed = JSON.parse(good()) as { webauthn: unknown; statement: unknown; keyId: unknown };
    const reordered = JSON.stringify(
      { webauthn: parsed.webauthn, statement: parsed.statement, keyId: parsed.keyId },
      null,
      2,
    );
    expect(refusal(reordered)).toBe("ok");
  });

  it("requires every member but factors and refuses any other; an empty factors is invalid", () => {
    expect(refusal("{}")).toBe("receipt/Missing member");
    expect(refusal("[]")).toBe("receipt/Not an object");
    // Since approvals/v0.1.0 "factors" is a known member (DEVOPS-575): 1 to 4 proofs or nothing.
    expect(refusal(good().replace(/}$/, ',"factors":[]}'))).toBe("receipt/Invalid factors");
    expect(refusal(good().replace(/}$/, ',"factors":[],"x":1}'))).toBe("receipt/Unknown member");
    expect(refusal(good().replace('"webauthn":{', '"webauthn":{"x":1,'))).toBe(
      "webauthn/Unknown member",
    );
    expect(refusal(good().replace('"keyId"', '"KeyId"'))).toBe("receipt/Unknown member");
  });

  it("refuses a duplicated member as the reader does, so there is one reading", () => {
    expect(refusal(good().replace('{"keyId":"k_1"', '{"keyId":"a","keyId":"k_1"'))).toBe(
      "json/Duplicate name",
    );
  });

  it("holds each byte field to its canonical spelling and its length", () => {
    const field = (name: string, value: string) =>
      good().replace(new RegExp(`"${name}":"[^"]*"`), `"${name}":"${value}"`);
    expect(refusal(field("signature", "AAAA="))).toBe("webauthn/Invalid base64url");
    expect(refusal(field("signature", "ab+/"))).toBe("webauthn/Invalid base64url");
    expect(refusal(field("signature", "AAAAAAAAAAB"))).toBe("webauthn/Invalid base64url");
    expect(refusal(field("signature", encodeBase64Url(new Uint8Array(7))))).toBe(
      "webauthn/Wrong length",
    );
    expect(refusal(field("authenticatorData", encodeBase64Url(new Uint8Array(36))))).toBe(
      "webauthn/Wrong length",
    );
    expect(refusal(field("clientDataJSON", ""))).toBe("webauthn/Wrong length");
  });
});

describe("checkClientData", () => {
  const challenge = new Uint8Array(32).fill(7);
  const origin = "https://app.example.org";
  const doc = (extra = "", c = encodeBase64Url(challenge), o = origin, type = "webauthn.get") =>
    text(`{"type":"${type}","challenge":"${c}","origin":"${o}"${extra}}`);
  const check = (bytes: Uint8Array, origins = [origin]) => {
    const got = checkClientData(bytes, { challenge, origins });
    return got.ok ? "ok" : got.error.check;
  };

  it("accepts the client data of a ceremony over this challenge, on this origin", () => {
    expect(check(doc())).toBe("ok");
    expect(check(doc(`,"crossOrigin":false,"extra":{"a":[1]}`))).toBe("ok");
    const got = checkClientData(doc(), { challenge, origins: [origin] });
    expect(got.ok && got.value).toEqual({
      type: "webauthn.get",
      challenge: encodeBase64Url(challenge),
      origin,
    });
  });

  it("strips a leading byte order mark, as WebAuthn requires", () => {
    expect(check(new Uint8Array([0xef, 0xbb, 0xbf, ...doc()]))).toBe("ok");
  });

  it("names the first check that fails", () => {
    expect(check(doc("", encodeBase64Url(challenge), origin, "webauthn.create"))).toBe("type");
    expect(check(doc("", encodeBase64Url(new Uint8Array(32).fill(8))))).toBe("challenge");
    expect(check(doc("", `${encodeBase64Url(challenge)}=`))).toBe("challenge");
    expect(check(doc("", encodeBase64Url(challenge), "https://evil.example"))).toBe("origin");
    expect(check(doc("", encodeBase64Url(challenge), `${origin}/`))).toBe("origin");
    expect(check(doc(`,"crossOrigin":true`))).toBe("crossOrigin");
    expect(check(doc(`,"topOrigin":"${origin}"`))).toBe("topOrigin");
    expect(check(doc(`,"topOrigin":"${origin}","crossOrigin":true`))).toBe("topOrigin");
  });

  it("fails closed on client data with two readings, however it is damaged", () => {
    const base = `"type":"webauthn.get","challenge":"${encodeBase64Url(challenge)}","origin":"${origin}"`;
    for (const damaged of [
      `{${base},"challenge":"x"}`,
      `{${base},"x":1.5}`,
      `{${base},"x":"\\ud800"}`,
      `{${base},"crossOrigin":"false"}`,
      `{${base},"crossOrigin":null}`,
      `{${base}}x`,
      `["webauthn.get"]`,
      `{"type":"webauthn.get","origin":"${origin}"}`,
      `{"type":1,"challenge":"x","origin":"${origin}"}`,
      "",
    ]) {
      expect(check(text(damaged)), damaged).toBe("clientData");
    }
    expect(check(new Uint8Array([...doc(), 0xff]))).toBe("clientData");
  });

  it("reads names exactly: Challenge is not challenge", () => {
    const folded = text(
      `{"type":"webauthn.get","Challenge":"${encodeBase64Url(challenge)}","origin":"${origin}"}`,
    );
    expect(check(folded)).toBe("clientData");
  });
});
