// Blind tests of the receipt and of the client-data checks, from the README ("Receipt and client data",
// "Errors"), spec/approvals-doc.go ("The statement" receipt shape, "Limits", "Faults") and the design's
// "The assertion (webauthn)" step 1 (client data).

import {
  type ApprovalsErrorKind,
  type Assertion,
  argsHash,
  buildReceipt,
  checkClientData,
  evidenceHash,
  MAX_CLIENT_DATA_BYTES,
  parseReceipt,
  RECEIPT_LIMITS,
  type Result,
  type Statement,
  SUITE_WEBAUTHN_ES256,
  statementJson,
} from "@g3deon/approvals";
import { describe, expect, it } from "vitest";

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const T = 1764699880;

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
function b64url(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const n = ((bytes[i] ?? 0) << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    const left = bytes.length - i;
    out += ALPHABET.charAt((n >> 18) & 63) + ALPHABET.charAt((n >> 12) & 63);
    if (left > 1) out += ALPHABET.charAt((n >> 6) & 63);
    if (left > 2) out += ALPHABET.charAt(n & 63);
  }
  return out;
}

function must<T>(r: Result<T>): T {
  if (!r.ok) throw new Error(`unexpected refusal: ${r.error.message}`);
  return r.value;
}

interface Want {
  code: number;
  kind: ApprovalsErrorKind;
  part?: string;
  reason?: string;
  check?: string;
  message?: string;
}
function refused<T>(r: Result<T>, want: Want, label = ""): void {
  expect(r.ok, `${label} expected ${JSON.stringify(want)}`).toBe(false);
  if (r.ok) return;
  const e = r.error;
  expect(e.code, label).toBe(want.code);
  expect(e.kind, label).toBe(want.kind);
  if (want.part !== undefined) expect(e.part, label).toBe(want.part);
  if (want.reason !== undefined) expect(e.reason, label).toBe(want.reason);
  if (want.check !== undefined) expect(e.check, label).toBe(want.check);
  if (want.message !== undefined) expect(e.message, label).toBe(want.message);
}

function swap(text: string, from: string, to: string): string {
  expect(text.includes(from), `"${from}" not found`).toBe(true);
  return text.replace(from, to);
}

const STATEMENT: Statement = {
  suite: SUITE_WEBAUTHN_ES256,
  deployment: "mejia-prod",
  host: "host_01",
  proposal: "p_123",
  capability: "crm.contacts.update",
  argsHash: must(argsHash(`{"contactId":"c_42"}`)),
  evidenceHash: evidenceHash(enc("evidence")),
  jobVersion: "7",
  nonce: new Uint8Array(16).fill(7),
  issuedAt: T,
  expiresAt: T + 120,
};
const AD = new Uint8Array(37).fill(1);
const CDJ = enc(`{"type":"webauthn.get"}`);
const SIG = new Uint8Array(70).fill(2);
const ASSERTION: Assertion = { authenticatorData: AD, clientDataJSON: CDJ, signature: SIG };

function build(
  assertion: Assertion = ASSERTION,
  keyId = "k_p1",
  statement: Statement = STATEMENT,
): Result<string> {
  return buildReceipt({ statement, keyId, assertion });
}

const receiptPart = (part: string, reason: string): Want => ({
  code: 91901,
  kind: "malformed",
  part,
  reason,
});

describe("blind: receipt (README 'Receipt and client data')", () => {
  it("blind: RECEIPT_LIMITS and MAX_CLIENT_DATA_BYTES are the documented values", () => {
    expect(RECEIPT_LIMITS.maxBytes).toBe(16384);
    expect(RECEIPT_LIMITS.authenticatorData).toEqual({ min: 37, max: 1024 });
    expect(RECEIPT_LIMITS.clientDataJSON).toEqual({ min: 1, max: 4096 });
    expect(RECEIPT_LIMITS.signature).toEqual({ min: 8, max: 72 });
    expect(MAX_CLIENT_DATA_BYTES).toBe(4096);
  });

  it("blind: buildReceipt writes the documented document, members in RFC 8785 order, no whitespace", () => {
    const doc = must(build());
    const want =
      `{"keyId":"k_p1","statement":${must(statementJson(STATEMENT))},` +
      `"webauthn":{"authenticatorData":"${b64url(AD)}","clientDataJSON":"${b64url(CDJ)}","signature":"${b64url(SIG)}"}}`;
    expect(doc).toBe(want);
  });

  it("blind: parseReceipt reads back exactly what buildReceipt wrote", () => {
    const r = must(parseReceipt(must(build())));
    expect(r.keyId).toBe("k_p1");
    expect(Array.from(r.webauthn.authenticatorData)).toEqual(Array.from(AD));
    expect(Array.from(r.webauthn.clientDataJSON)).toEqual(Array.from(CDJ));
    expect(Array.from(r.webauthn.signature)).toEqual(Array.from(SIG));
    expect(must(statementJson(r.statement))).toBe(must(statementJson(STATEMENT)));
    expect(must(parseReceipt(enc(must(build())))).keyId).toBe("k_p1");
  });

  it("blind: assertion lengths are held to their bounds (37\u20131024, 1\u20134096, 8\u201372)", () => {
    const sizes: [keyof Assertion, number, boolean][] = [
      ["authenticatorData", 36, false],
      ["authenticatorData", 37, true],
      ["authenticatorData", 1024, true],
      ["authenticatorData", 1025, false],
      ["clientDataJSON", 0, false],
      ["clientDataJSON", 1, true],
      ["clientDataJSON", 4096, true],
      ["clientDataJSON", 4097, false],
      ["signature", 7, false],
      ["signature", 8, true],
      ["signature", 72, true],
      ["signature", 73, false],
    ];
    for (const [member, n, ok] of sizes) {
      const assertion: Assertion = { ...ASSERTION, [member]: new Uint8Array(n).fill(5) };
      expect(build(assertion).ok, `${member} ${n}`).toBe(ok);
    }
    // A received receipt with a short authenticator data is refused by parseReceipt the same way.
    const doc = must(build());
    refused(
      parseReceipt(
        swap(
          doc,
          `"authenticatorData":"${b64url(AD)}"`,
          `"authenticatorData":"${b64url(new Uint8Array(36).fill(1))}"`,
        ),
      ),
      receiptPart("webauthn", "Wrong length"),
    );
    refused(
      parseReceipt(
        swap(
          doc,
          `"signature":"${b64url(SIG)}"`,
          `"signature":"${b64url(new Uint8Array(73).fill(2))}"`,
        ),
      ),
      receiptPart("webauthn", "Wrong length"),
    );
  });

  it("blind: buildReceipt refuses a key ID outside the text rule and a statement the verifier would refuse", () => {
    for (const keyId of ["", "k p1", 'k"1', "k\\1", "\u00e9", "x".repeat(129)]) {
      expect(build(ASSERTION, keyId).ok, JSON.stringify(keyId)).toBe(false);
    }
    expect(build(ASSERTION, "x".repeat(128)).ok).toBe(true);
    expect(build(ASSERTION, "k_p1", { ...STATEMENT, suite: "webauthn-es384" }).ok).toBe(false);
    expect(build(ASSERTION, "k_p1", { ...STATEMENT, argsHash: new Uint8Array(32) }).ok).toBe(false);
  });

  it("blind: parseReceipt requires every member and refuses any other, factors included", () => {
    const doc = must(build());
    // blind-fix (approvals/v0.1.0): "factors" stopped being reserved when the Go twin added the
    // second factor (DEVOPS-575); an empty list is now "Invalid factors". See NOTES.md.
    refused(
      parseReceipt(`${doc.slice(0, -1)},"factors":[]}`),
      receiptPart("receipt", "Invalid factors"),
      "factors",
    );
    refused(
      parseReceipt(swap(doc, `"keyId":"k_p1",`, "")),
      receiptPart("receipt", "Missing member"),
      "no keyId",
    );
    refused(
      parseReceipt(`${doc.slice(0, -2)},"x":1}}`),
      receiptPart("webauthn", "Unknown member"),
      "webauthn extra",
    );
    refused(parseReceipt("[]"), receiptPart("receipt", "Not an object"), "array");
    // ambiguity: the closed list has both "Invalid text" and "Invalid key ID"; the latter exists for this case.
    refused(
      parseReceipt(swap(doc, `"keyId":"k_p1"`, `"keyId":"k p1"`)),
      receiptPart("receipt", "Invalid key ID"),
      "key ID",
    );
  });

  it("blind: parseReceipt holds byte fields to their one base64url spelling and refuses a zero hash", () => {
    const sig = new Uint8Array(70).fill(0xfb);
    const doc = must(build({ ...ASSERTION, signature: sig }));
    const text = b64url(sig);
    expect(text).toContain("-");
    const last = text.charAt(text.length - 1);
    const tweaked = text.slice(0, -1) + ALPHABET.charAt(ALPHABET.indexOf(last) ^ 1);
    for (const [label, bad] of [
      ["padding", `${text}==`],
      ["standard alphabet", text.replaceAll("-", "+").replaceAll("_", "/")],
      ["trailing bits", tweaked],
      ["line break", `${text.slice(0, 40)}\\n${text.slice(40)}`],
    ] as const) {
      refused(
        parseReceipt(swap(doc, `"signature":"${text}"`, `"signature":"${bad}"`)),
        receiptPart("webauthn", "Invalid base64url"),
        label,
      );
    }
    const zero = "A".repeat(43);
    refused(
      parseReceipt(swap(doc, `"argsHash":"${b64url(STATEMENT.argsHash)}"`, `"argsHash":"${zero}"`)),
      receiptPart("statement", "Zero hash"),
      "zero argsHash",
    );
    refused(
      parseReceipt(
        swap(doc, `"evidenceHash":"${b64url(STATEMENT.evidenceHash)}"`, `"evidenceHash":"${zero}"`),
      ),
      receiptPart("statement", "Zero hash"),
      "zero evidenceHash",
    );
  });

  it("blind: parseReceipt is at most 16 KiB and refuses the reader's ambiguities as part json", () => {
    const doc = must(build());
    expect(parseReceipt(doc + " ".repeat(16384 - doc.length)).ok).toBe(true);
    refused(parseReceipt(doc + " ".repeat(16385 - doc.length)), receiptPart("json", "Too long"));
    refused(
      parseReceipt(swap(doc, `"keyId":"k_p1",`, `"keyId":"k_p1","keyId":"k_p1",`)),
      receiptPart("json", "Duplicate name"),
    );
    refused(
      parseReceipt(swap(doc, `"keyId":"k_p1",`, `"keyId":"k_p1","KeyId":"k_p1",`)),
      receiptPart("json", "Case-colliding name"),
    );
    refused(parseReceipt(`\ufeff${doc}`), receiptPart("json", "Byte order mark"));
    refused(
      parseReceipt(swap(doc, `"issuedAt":${T}`, `"issuedAt":${T}.0`)),
      receiptPart("json", "Not an integer"),
    );
  });
});

describe("blind: client data (README 'Receipt and client data'; WebAuthn \u00a77.2 client-data steps)", () => {
  const CH = new Uint8Array(32).fill(0xfb);
  const ORIGIN = "https://approvals.example.com";
  const ORIGINS = [ORIGIN, "https://other.example.com"];
  const good = `"type":"webauthn.get","challenge":"${b64url(CH)}","origin":"${ORIGIN}"`;
  const cd = (members: string): Uint8Array => enc(`{${members}}`);
  const check = (bytes: Uint8Array) => checkClientData(bytes, { challenge: CH, origins: ORIGINS });
  const failed = (name: string): Want => ({
    code: 91910,
    kind: "assertion",
    check: name,
    message: `91910 The passkey assertion is invalid check=${name}`,
  });

  it("blind: the browser's client data passes and gives type, challenge and origin; unknown members, crossOrigin false and a BOM are fine", () => {
    const v = must(check(cd(`${good},"crossOrigin":false`)));
    expect(v).toMatchObject({ type: "webauthn.get", challenge: b64url(CH), origin: ORIGIN });
    expect(check(cd(good)).ok).toBe(true);
    expect(
      check(
        cd(
          `${good},"other_keys_can_be_added_here":"do not compare clientDataJSON against a template"`,
        ),
      ).ok,
    ).toBe(true);
    const bom = new Uint8Array([0xef, 0xbb, 0xbf, ...cd(good)]);
    expect(check(bom).ok).toBe(true);
    expect(
      check(
        cd(
          `"origin":"https://other.example.com","challenge":"${b64url(CH)}","type":"webauthn.get"`,
        ),
      ).ok,
    ).toBe(true);
  });

  it("blind: type must be webauthn.get", () => {
    for (const type of ["webauthn.create", "WebAuthn.get", "webauthn.get ", "payment.get"]) {
      refused(
        check(cd(`"type":"${type}","challenge":"${b64url(CH)}","origin":"${ORIGIN}"`)),
        failed("type"),
        type,
      );
    }
  });

  it("blind: challenge must be exactly the unpadded base64url of the expected bytes", () => {
    const text = b64url(CH);
    const other = b64url(new Uint8Array(32).fill(0xfa));
    for (const bad of [
      `${text}=`,
      text.replaceAll("-", "+").replaceAll("_", "/"),
      other,
      text.slice(0, -1),
      "",
      b64url(new Uint8Array(31).fill(0xfb)),
    ]) {
      refused(
        check(cd(`"type":"webauthn.get","challenge":"${bad}","origin":"${ORIGIN}"`)),
        failed("challenge"),
        bad,
      );
    }
  });

  it("blind: origin is compared as exact text against the list", () => {
    for (const origin of [
      `${ORIGIN}/`,
      "HTTPS://approvals.example.com",
      "https://Approvals.example.com",
      `${ORIGIN}:443`,
      "http://approvals.example.com",
      "https://evil.example.com",
      "https://approvals.example.com.evil.net",
      "",
    ]) {
      refused(
        check(cd(`"type":"webauthn.get","challenge":"${b64url(CH)}","origin":"${origin}"`)),
        failed("origin"),
        origin,
      );
    }
  });

  it("blind: a cross-origin iframe is refused: topOrigin present, crossOrigin true; topOrigin is reported first", () => {
    refused(check(cd(`${good},"topOrigin":"${ORIGIN}"`)), failed("topOrigin"));
    refused(check(cd(`${good},"crossOrigin":true`)), failed("crossOrigin"));
    refused(
      check(cd(`${good},"crossOrigin":true,"topOrigin":"https://evil.example.com"`)),
      failed("topOrigin"),
    );
  });

  it("blind: unreadable client data, or members of the wrong type, are check=clientData", () => {
    const docs: Uint8Array[] = [
      cd(`${good},"crossOrigin":"false"`),
      cd(`${good},"crossOrigin":0`),
      cd(`"type":"webauthn.get","challenge":"${b64url(CH)}"`),
      cd(`"type":1,"challenge":"${b64url(CH)}","origin":"${ORIGIN}"`),
      cd(`${good},"type":"webauthn.get"`),
      cd(`${good},"Type":"webauthn.get"`),
      cd(`${good},"extra":1.5`),
      enc(`[${good}]`),
      new Uint8Array(0),
      new Uint8Array([0x7b, 0x22, 0x74, 0x22, 0x3a, 0x22, 0xc0, 0xaf, 0x22, 0x7d]),
      enc(`{${good}`),
    ];
    for (const doc of docs)
      refused(check(doc), failed("clientData"), new TextDecoder().decode(doc));
  });

  it("blind: client data is read up to 4096 bytes and no further", () => {
    // ambiguity: the README gives MAX_CLIENT_DATA_BYTES as "the largest client data read" but not the
    // fault for a larger one; the stricter reading is check=clientData.
    const base = `{${good},"pad":""}`;
    const fill = (total: number): Uint8Array =>
      enc(`{${good},"pad":"${"x".repeat(total - base.length)}"}`);
    expect(fill(4096).length).toBe(4096);
    expect(check(fill(4096)).ok).toBe(true);
    refused(check(fill(4097)), failed("clientData"));
  });

  it("blind: the checks run in the documented order: clientData, type, challenge, origin, topOrigin, crossOrigin", () => {
    const wrongChallenge = b64url(new Uint8Array(32));
    refused(
      check(
        cd(
          `"type":"webauthn.create","challenge":"${wrongChallenge}","origin":"https://evil.example.com","topOrigin":"x"`,
        ),
      ),
      failed("type"),
    );
    refused(
      check(
        cd(
          `"type":"webauthn.get","challenge":"${wrongChallenge}","origin":"https://evil.example.com","topOrigin":"x"`,
        ),
      ),
      failed("challenge"),
    );
    refused(
      check(
        cd(
          `"type":"webauthn.get","challenge":"${b64url(CH)}","origin":"https://evil.example.com","topOrigin":"x"`,
        ),
      ),
      failed("origin"),
    );
    refused(
      check(
        cd(
          `"type":"webauthn.create","challenge":"${b64url(CH)}","origin":"${ORIGIN}","crossOrigin":"yes"`,
        ),
      ),
      failed("clientData"),
    );
  });
});
