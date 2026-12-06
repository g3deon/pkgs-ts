// Blind tests of the statement, its bytes and challenge, the two hashes and base64url, from the README
// ("Statement and challenge", "Encodings", "Errors") and spec/approvals-doc.go ("The statement", "Domain
// tags", "Limits", "Faults"). SHA-256 values are checked against Web Crypto as an independent oracle.

import {
  type ApprovalsErrorKind,
  argsHash,
  decodeBase64Url,
  encodeBase64Url,
  evidenceHash,
  isValidText,
  LIMITS,
  MAX_STATEMENT_BYTES,
  parseStatement,
  type Result,
  STATEMENT_TYPE,
  type Statement,
  SUITE_WEBAUTHN_ES256,
  statementBytes,
  statementChallenge,
  statementJson,
  TAGS,
} from "@g3deon/approvals";
import { canonicalize } from "@g3deon/approvals/jcs";
import { describe, expect, it } from "vitest";

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const T = 1764699880;
const MAX_UNIX = 9007199254740991;

// --- independent helpers -------------------------------------------------------------------------

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** Base64url without padding, written here so the package's own encoder is not its own oracle. */
function b64url(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i] ?? 0;
    const b = bytes[i + 1] ?? 0;
    const c = bytes[i + 2] ?? 0;
    const n = (a << 16) | (b << 8) | c;
    const left = bytes.length - i;
    out += ALPHABET.charAt((n >> 18) & 63) + ALPHABET.charAt((n >> 12) & 63);
    if (left > 1) out += ALPHABET.charAt((n >> 6) & 63);
    if (left > 2) out += ALPHABET.charAt(n & 63);
  }
  return out;
}

interface DigestOnly {
  digest(algorithm: string, data: Uint8Array): Promise<ArrayBuffer>;
}
const subtle = (globalThis as unknown as { crypto: { subtle: DigestOnly } }).crypto.subtle;

/** SHA-256(tag || body) through Web Crypto. */
async function taggedSha256(tag: string, body: Uint8Array): Promise<number[]> {
  const t = enc(tag);
  const all = new Uint8Array(t.length + body.length);
  all.set(t, 0);
  all.set(body, t.length);
  return Array.from(new Uint8Array(await subtle.digest("SHA-256", all)));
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
  argument?: string;
  message?: string;
}
function refused<T>(r: Result<T>, want: Want, label = ""): void {
  expect(r.ok, `${label} expected ${JSON.stringify(want)}`).toBe(false);
  if (r.ok) return;
  expect(r.error.code, label).toBe(want.code);
  expect(r.error.kind, label).toBe(want.kind);
  if (want.part !== undefined) expect(r.error.part, label).toBe(want.part);
  if (want.reason !== undefined) expect(r.error.reason, label).toBe(want.reason);
  if (want.argument !== undefined) expect(r.error.argument, label).toBe(want.argument);
  if (want.message !== undefined) expect(r.error.message, label).toBe(want.message);
}

/** Replaces one occurrence, failing loudly when the text is not there (so no test passes vacuously). */
function swap(text: string, from: string, to: string): string {
  expect(text.includes(from), `"${from}" not found`).toBe(true);
  return text.replace(from, to);
}

const ARGS = `{"patch":{"name":"Ana"},"contactId":"c_42"}`;
const EVIDENCE = enc("the customer's request, as received");

function statementWith(over: Partial<Statement> = {}): Statement {
  return {
    suite: SUITE_WEBAUTHN_ES256,
    deployment: "mejia-prod",
    host: "host_01",
    proposal: "p_123",
    capability: "crm.contacts.update",
    argsHash: new Uint8Array(32).map((_, i) => i + 1),
    evidenceHash: new Uint8Array(32).map((_, i) => 255 - i),
    jobVersion: "7",
    nonce: new Uint8Array(20).map((_, i) => (i * 13) & 0xff),
    issuedAt: T,
    expiresAt: T + 120,
    ...over,
  };
}

function expectedJson(s: Statement): string {
  return (
    `{"argsHash":"${b64url(s.argsHash)}","capability":"${s.capability}","deployment":"${s.deployment}",` +
    `"evidenceHash":"${b64url(s.evidenceHash)}","expiresAt":${s.expiresAt},"host":"${s.host}",` +
    `"issuedAt":${s.issuedAt},"jobVersion":"${s.jobVersion}","nonce":"${b64url(s.nonce)}",` +
    `"proposal":"${s.proposal}","suite":"webauthn-es256","type":"g3deon.approvals.approval"}`
  );
}

// --- tests ---------------------------------------------------------------------------------------

describe("blind: protocol constants", () => {
  it("blind: TAGS, suite, type and limits are the documented values; no tag is a prefix of another", () => {
    expect(TAGS.args).toBe("g3deon.approvals.v1.args\0");
    expect(TAGS.evidence).toBe("g3deon.approvals.v1.evidence\0");
    expect(TAGS.approval).toBe("g3deon.approvals.v1.approval\0");
    const tags = [TAGS.args, TAGS.evidence, TAGS.approval];
    for (const a of tags) {
      expect(a.endsWith("\0")).toBe(true);
      for (const b of tags) if (a !== b) expect(b.startsWith(a)).toBe(false);
    }
    expect(SUITE_WEBAUTHN_ES256).toBe("webauthn-es256");
    expect(STATEMENT_TYPE).toBe("g3deon.approvals.approval");
    expect(LIMITS.maxArgsBytes).toBe(262144);
    expect(LIMITS.maxTextBytes).toBe(128);
    expect(LIMITS.minNonceBytes).toBe(16);
    expect(LIMITS.maxNonceBytes).toBe(64);
    expect(LIMITS.hashBytes).toBe(32);
    expect(LIMITS.maxUnix).toBe(MAX_UNIX);
    expect(MAX_STATEMENT_BYTES).toBe(4096);
  });
});

describe("blind: the text rule (README: isValidText)", () => {
  it("blind: isValidText accepts exactly 1\u2013128 bytes of 0x21\u20130x7E except quote and backslash", () => {
    for (let c = 0; c <= 0x3ff; c++) {
      const want = c >= 0x21 && c <= 0x7e && c !== 0x22 && c !== 0x5c;
      expect(isValidText(String.fromCharCode(c)), `U+${c.toString(16)}`).toBe(want);
    }
    expect(isValidText("x".repeat(128))).toBe(true);
    expect(isValidText("x".repeat(129))).toBe(false);
    expect(isValidText("")).toBe(false);
    expect(isValidText("a b")).toBe(false);
    expect(isValidText("\u{1F600}")).toBe(false);
    expect(isValidText("\ud800")).toBe(false);
    expect(isValidText("crm.contacts.update")).toBe(true);
    expect(isValidText("a/b<c>&~!")).toBe(true);
  });
});

describe("blind: statement bytes (README 'Statement and challenge'; approvals-doc.go 'The statement')", () => {
  it("blind: statementJson writes the documented twelve members in RFC 8785 order, no whitespace", () => {
    const s = statementWith();
    const json = must(statementJson(s));
    expect(json).toBe(expectedJson(s));
    expect(must(canonicalize(json, 1 << 16))).toBe(json);
    expect(Array.from(must(statementBytes(s)))).toEqual(Array.from(enc(json)));
    expect(/^[\x21-\x7e]*$/.test(json)).toBe(true);
  });

  it("blind: text fields keep / < > & ~ ! raw, never escaped", () => {
    const s = statementWith({ host: "a/b<c>&~!", jobVersion: "v1/2" });
    const json = must(statementJson(s));
    expect(json).toContain(`"host":"a/b<c>&~!"`);
    expect(json).toContain(`"jobVersion":"v1/2"`);
    expect(json).toBe(expectedJson(s));
  });

  it("blind: byte fields are the canonical unpadded base64url of the bytes", () => {
    const s = statementWith({
      nonce: new Uint8Array(17).fill(0xfb),
      argsHash: new Uint8Array(32).fill(0xff),
    });
    const json = must(statementJson(s));
    expect(json).toContain(`"nonce":"${b64url(s.nonce)}"`);
    expect(json).toContain(`"argsHash":"${b64url(s.argsHash)}"`);
    expect(json).not.toContain("=");
    expect(json).not.toContain("+");
  });

  it("blind: another suite is unsupported_suite (91902) from statementJson, statementBytes and statementChallenge", () => {
    for (const suite of ["webauthn-es384", "webauthn-es256+totp", "WEBAUTHN-ES256"]) {
      const s = statementWith({ suite });
      const want: Want = {
        code: 91902,
        kind: "unsupported_suite",
        message: "91902 The approval suite is not supported",
      };
      refused(statementJson(s), want, suite);
      refused(statementBytes(s), want, suite);
      refused(statementChallenge(s), want, suite);
    }
  });

  it("blind: a broken identifier is invalid_call (91916) naming the argument as Go does", () => {
    type TextField = "deployment" | "host" | "proposal" | "capability" | "jobVersion";
    const withText = (field: TextField, value: string): Statement => {
      const s: Record<string, unknown> = { ...statementWith() };
      s[field] = value;
      return s as unknown as Statement;
    };
    const fields: [TextField, string][] = [
      ["deployment", "Statement.Deployment"],
      ["host", "Statement.Host"],
      ["proposal", "Statement.Proposal"],
      ["capability", "Statement.Capability"],
      ["jobVersion", "Statement.JobVersion"],
    ];
    const bad = [
      "",
      " ",
      "a b",
      'a"b',
      "a\\b",
      "\u00e9",
      "a\u0000",
      "x".repeat(129),
      "\u007f",
      "\t",
      "a\u200bb",
    ];
    for (const [field, argument] of fields) {
      for (const value of bad) {
        const s = withText(field, value);
        const want: Want = {
          code: 91916,
          kind: "invalid_call",
          argument,
          message: `91916 Invalid call to approvals argument=${argument}`,
        };
        refused(statementJson(s), want, `${field}=${JSON.stringify(value)}`);
        refused(statementChallenge(s), want, `${field}=${JSON.stringify(value)}`);
      }
      expect(statementJson(withText(field, "x".repeat(128))).ok, field).toBe(true);
      expect(statementJson(withText(field, "!")).ok, field).toBe(true);
    }
  });

  it("blind: hashes must be 32 bytes and never all zero; the nonce 16 to 64 bytes", () => {
    const call = (argument: string): Want => ({ code: 91916, kind: "invalid_call", argument });
    for (const n of [0, 31, 33]) {
      refused(
        statementJson(statementWith({ argsHash: new Uint8Array(n).fill(1) })),
        call("Statement.ArgsHash"),
        `argsHash ${n}`,
      );
      refused(
        statementJson(statementWith({ evidenceHash: new Uint8Array(n).fill(1) })),
        call("Statement.EvidenceHash"),
        `evidenceHash ${n}`,
      );
    }
    refused(
      statementJson(statementWith({ argsHash: new Uint8Array(32) })),
      call("Statement.ArgsHash"),
      "zero argsHash",
    );
    refused(
      statementJson(statementWith({ evidenceHash: new Uint8Array(32) })),
      call("Statement.EvidenceHash"),
      "zero evidenceHash",
    );
    const oneBit = new Uint8Array(32);
    oneBit[31] = 1;
    expect(statementJson(statementWith({ argsHash: oneBit })).ok).toBe(true);
    for (const n of [0, 15, 65, 128]) {
      refused(
        statementJson(statementWith({ nonce: new Uint8Array(n).fill(9) })),
        call("Statement.Nonce"),
        `nonce ${n}`,
      );
    }
    for (const n of [16, 64])
      expect(
        statementJson(statementWith({ nonce: new Uint8Array(n).fill(9) })).ok,
        `nonce ${n}`,
      ).toBe(true);
  });

  it("blind: times are whole seconds from 0 to 2^53\u22121 and expiresAt is after issuedAt", () => {
    const call = (argument: string): Want => ({ code: 91916, kind: "invalid_call", argument });
    for (const issuedAt of [-1, 1.5, Number.NaN]) {
      refused(
        statementJson(statementWith({ issuedAt })),
        call("Statement.IssuedAt"),
        `issuedAt ${issuedAt}`,
      );
    }
    for (const expiresAt of [
      T,
      T - 1,
      T + 0.5,
      MAX_UNIX + 1,
      Number.POSITIVE_INFINITY,
      Number.NaN,
    ]) {
      refused(
        statementJson(statementWith({ expiresAt })),
        call("Statement.ExpiresAt"),
        `expiresAt ${expiresAt}`,
      );
    }
    // statementJson holds the statement to the verifier's rules, not to a lifetime policy.
    expect(statementJson(statementWith({ issuedAt: 0, expiresAt: 1 })).ok).toBe(true);
    expect(statementJson(statementWith({ issuedAt: 0, expiresAt: MAX_UNIX })).ok).toBe(true);
    expect(statementJson(statementWith({ issuedAt: MAX_UNIX - 1, expiresAt: MAX_UNIX })).ok).toBe(
      true,
    );
    expect(must(statementJson(statementWith({ issuedAt: 0, expiresAt: MAX_UNIX })))).toContain(
      `"expiresAt":9007199254740991,`,
    );
  });
});

describe("blind: digests (README table; approvals-doc.go 'Domain tags') \u2014 Web Crypto oracle", () => {
  it("blind: statementChallenge is SHA-256(approval tag || statement bytes)", async () => {
    for (const s of [
      statementWith(),
      statementWith({ nonce: new Uint8Array(64).fill(3), host: "h~/" }),
    ]) {
      const want = await taggedSha256("g3deon.approvals.v1.approval\0", enc(expectedJson(s)));
      expect(Array.from(must(statementChallenge(s)))).toEqual(want);
      expect(must(statementChallenge(s)).length).toBe(32);
    }
  });

  it("blind: argsHash is SHA-256(args tag || UTF-8 of the canonical arguments)", async () => {
    const doc = ` {"b":2, "a":"\u00e9\\u2028", "c":[{"y":1,"x":"\u{1F600}"}]} `;
    const canon = `{"a":"\u00e9\u2028","b":2,"c":[{"x":"\u{1F600}","y":1}]}`;
    expect(must(canonicalize(doc, 1 << 16))).toBe(canon);
    const want = await taggedSha256("g3deon.approvals.v1.args\0", enc(canon));
    expect(Array.from(must(argsHash(doc)))).toEqual(want);
    expect(Array.from(must(argsHash(enc(doc))))).toEqual(want);
    expect(Array.from(must(argsHash(ARGS)))).toEqual(
      await taggedSha256(
        "g3deon.approvals.v1.args\0",
        enc(`{"contactId":"c_42","patch":{"name":"Ana"}}`),
      ),
    );
  });

  it("blind: evidenceHash is SHA-256(evidence tag || raw bytes), for empty, text and non-UTF-8 bytes", async () => {
    const samples = [
      new Uint8Array(0),
      EVIDENCE,
      new Uint8Array([0xff, 0xfe, 0x00, 0xc0, 0x80]),
      new Uint8Array(1000).fill(0x61),
    ];
    for (const ev of samples) {
      const want = await taggedSha256("g3deon.approvals.v1.evidence\0", ev);
      expect(Array.from(evidenceHash(ev))).toEqual(want);
    }
  });

  it("blind: domain separation \u2014 a digest made for one purpose is never another's", async () => {
    const canon = `{"contactId":"c_42","patch":{"name":"Ana"}}`;
    const a = Array.from(must(argsHash(ARGS)));
    expect(a).not.toEqual(Array.from(evidenceHash(enc(canon))));
    expect(a).not.toEqual(await taggedSha256("", enc(canon)));
    const s = statementWith();
    const json = must(statementJson(s));
    const challenge = Array.from(must(statementChallenge(s)));
    expect(challenge).not.toEqual(Array.from(evidenceHash(enc(json))));
    expect(challenge).not.toEqual(Array.from(must(argsHash(json))));
    expect(challenge).not.toEqual(await taggedSha256("", enc(json)));
  });

  it("blind: argsHash is one per value: every spelling the same, every change different", () => {
    const h = (doc: string): string => Array.from(must(argsHash(doc))).join(",");
    const base = h(ARGS);
    expect(h(`{ "contactId" : "c_\\u0034\\u0032", "patch" : { "name" : "Ana" } }`)).toBe(base);
    expect(h(`{"contactId":"c_43","patch":{"name":"Ana"}}`)).not.toBe(base);
    expect(h(`{"contactId":"c_42","patch":{"name":"Ana "}}`)).not.toBe(base);
    expect(h(`{"n":1}`)).not.toBe(h(`{"n":"1"}`));
  });

  it("blind: argsHash refuses as invalid_args: null, non-integers, collisions, more than 256 KiB", () => {
    const args = (reason: string): Want => ({ code: 91917, kind: "invalid_args", reason });
    refused(argsHash(`{"a":[1,null]}`), args("Null"));
    refused(argsHash(`{"amount":1.0}`), args("Not an integer"));
    refused(argsHash(`{"amount":1,"Amount":2}`), args("Case-colliding name"));
    refused(argsHash(`{"a":"\ud800"}`), args("Invalid UTF-8"));
    refused(argsHash(""), args("Syntax"));
    const filler = (total: number): string => `{"a":"${"x".repeat(total - 8)}"}`;
    expect(filler(262144).length).toBe(262144);
    expect(argsHash(filler(LIMITS.maxArgsBytes)).ok).toBe(true);
    refused(argsHash(filler(LIMITS.maxArgsBytes + 1)), args("Too long"));
  });

  it("blind: every field of the statement changes the challenge", () => {
    const flip = (b: Uint8Array): Uint8Array => {
      const c = new Uint8Array(b);
      c[0] = (c[0] ?? 0) ^ 1;
      return c;
    };
    const base = statementWith();
    const variants: Statement[] = [
      base,
      statementWith({ deployment: "mejia-prod2" }),
      statementWith({ host: "host_02" }),
      statementWith({ proposal: "p_124" }),
      statementWith({ capability: "crm.contacts.delete" }),
      statementWith({ argsHash: flip(base.argsHash) }),
      statementWith({ evidenceHash: flip(base.evidenceHash) }),
      statementWith({ jobVersion: "8" }),
      statementWith({ nonce: flip(base.nonce) }),
      statementWith({ nonce: new Uint8Array([...base.nonce, 0]) }),
      statementWith({ issuedAt: T + 1 }),
      statementWith({ expiresAt: T + 121 }),
    ];
    const seen = new Set(variants.map((s) => Array.from(must(statementChallenge(s))).join(",")));
    expect(seen.size).toBe(variants.length);
  });
});

describe("blind: base64url (README 'Encodings')", () => {
  it("blind: decodeBase64Url accepts only the one canonical spelling of some bytes", () => {
    const dec = (t: string): number[] | undefined => {
      const r = decodeBase64Url(t);
      return r === undefined ? undefined : Array.from(r);
    };
    expect(dec("AA")).toEqual([0]);
    expect(dec("AAA")).toEqual([0, 0]);
    expect(dec("AAAA")).toEqual([0, 0, 0]);
    expect(dec("AQ")).toEqual([1]);
    expect(dec("AAE")).toEqual([0, 1]);
    expect(dec("-_8")).toEqual([0xfb, 0xff]);
    // ambiguity: the README does not say whether "" is the canonical text of zero bytes; it is the only
    // text encodeBase64Url can give for them, so the stricter round-trip reading is that it decodes to [].
    expect(dec("")).toEqual([]);
    for (const bad of [
      "A",
      "AAAAA",
      "AA==",
      "AA=",
      "AQ==",
      "+/8",
      "AB",
      "AAB",
      "AR",
      "AA\n",
      "AA\r\n",
      "A A",
      " AA",
      "AA ",
      "AA.",
      "%AA",
      "\u00c0A",
      "AAAA\nAAAA",
    ]) {
      expect(dec(bad), JSON.stringify(bad)).toBeUndefined();
    }
  });

  it("blind: encodeBase64Url and decodeBase64Url round-trip at every length, matching an independent encoder", () => {
    let seed = 12345;
    for (let n = 0; n <= 70; n++) {
      const bytes = new Uint8Array(n);
      for (let i = 0; i < n; i++) {
        seed = (seed * 1103515245 + 12345) >>> 0;
        bytes[i] = seed >>> 24;
      }
      const text = encodeBase64Url(bytes);
      expect(text, `length ${n}`).toBe(b64url(bytes));
      expect(Array.from(decodeBase64Url(text) ?? [-1]), `length ${n}`).toEqual(Array.from(bytes));
    }
  });
});

describe("blind: parseStatement (README table; approvals-doc.go 'Faults' reasons)", () => {
  it("blind: parseStatement reads back what statementJson writes, and any other spelling of it", () => {
    const s = statementWith();
    const json = must(statementJson(s));
    const back = must(parseStatement(json));
    expect(must(statementJson(back))).toBe(json);
    expect(back.host).toBe("host_01");
    expect(back.issuedAt).toBe(T);
    expect(Array.from(back.nonce)).toEqual(Array.from(s.nonce));
    expect(Array.from(back.argsHash)).toEqual(Array.from(s.argsHash));
    const respelled =
      `{ "type" : "g3deon.approvals.approval", "suite":"webauthn-es256", "proposal":"p_123",` +
      ` "nonce":"${b64url(s.nonce)}", "jobVersion":"7", "issuedAt":${T}, "\\u0068ost":"host\\u005f01",` +
      ` "expiresAt":${T + 120}, "evidenceHash":"${b64url(s.evidenceHash)}", "deployment":"mejia-prod",` +
      ` "capability":"crm.contacts.update", "argsHash":"${b64url(s.argsHash)}" }\n`;
    expect(must(statementJson(must(parseStatement(respelled))))).toBe(json);
    expect(must(statementJson(must(parseStatement(enc(json)))))).toBe(json);
  });

  it("blind: parseStatement refuses as malformed, part statement, with the Go reasons", () => {
    const s = statementWith();
    const json = must(statementJson(s));
    const st = (reason: string): Want => ({
      code: 91901,
      kind: "malformed",
      part: "statement",
      reason,
    });
    refused(parseStatement(`${json.slice(0, -1)},"extra":1}`), st("Unknown member"), "extra");
    refused(
      parseStatement(`${json.slice(0, -1)},"__proto__":{}}`),
      st("Unknown member"),
      "__proto__",
    );
    refused(parseStatement(swap(json, `"jobVersion":"7",`, "")), st("Missing member"), "missing");
    refused(
      parseStatement(
        swap(json, `"type":"g3deon.approvals.approval"`, `"type":"g3deon.approvals.manifest"`),
      ),
      st("Wrong type"),
      "type",
    );
    refused(
      parseStatement(swap(json, `"nonce":"${b64url(s.nonce)}"`, `"nonce":"${b64url(s.nonce)}="`)),
      st("Invalid base64url"),
      "padding",
    );
    refused(
      parseStatement(
        swap(
          json,
          `"argsHash":"${b64url(s.argsHash)}"`,
          `"argsHash":"${b64url(new Uint8Array(31).fill(1))}"`,
        ),
      ),
      st("Wrong length"),
      "31-byte hash",
    );
    refused(
      parseStatement(
        swap(
          json,
          `"nonce":"${b64url(s.nonce)}"`,
          `"nonce":"${b64url(new Uint8Array(15).fill(1))}"`,
        ),
      ),
      st("Wrong length"),
      "15-byte nonce",
    );
    refused(
      parseStatement(
        swap(
          json,
          `"evidenceHash":"${b64url(s.evidenceHash)}"`,
          `"evidenceHash":"${"A".repeat(43)}"`,
        ),
      ),
      st("Zero hash"),
      "zero hash",
    );
    refused(
      parseStatement(swap(json, `"host":"host_01"`, `"host":"host 01"`)),
      st("Invalid text"),
      "text",
    );
    refused(
      parseStatement(swap(json, `"host":"host_01"`, `"host":1`)),
      st("Not a string"),
      "not a string",
    );
    refused(
      parseStatement(swap(json, `"issuedAt":${T}`, `"issuedAt":"${T}"`)),
      st("Not an integer"),
      "string time",
    );
    refused(
      parseStatement(swap(json, `"issuedAt":${T}`, `"issuedAt":-1`)),
      st("Time out of range"),
      "negative time",
    );
    refused(parseStatement("[]"), st("Not an object"), "array");
    const std = statementWith({ nonce: new Uint8Array(18).fill(0xfb) });
    const stdJson = must(statementJson(std));
    const urlNonce = b64url(std.nonce);
    expect(urlNonce).toContain("-");
    refused(
      parseStatement(swap(stdJson, urlNonce, urlNonce.replaceAll("-", "+").replaceAll("_", "/"))),
      st("Invalid base64url"),
      "standard alphabet",
    );
  });

  it("blind: parseStatement gives the reader's own refusals as part json, and is bounded by 4096 bytes", () => {
    const json = must(statementJson(statementWith()));
    const js = (reason: string): Want => ({ code: 91901, kind: "malformed", part: "json", reason });
    refused(
      parseStatement(swap(json, `"issuedAt":${T}`, `"issuedAt":${T}.0`)),
      js("Not an integer"),
    );
    refused(
      parseStatement(swap(json, `"issuedAt":${T}`, `"issuedAt":9007199254740992`)),
      js("Number out of range"),
    );
    refused(
      parseStatement(swap(json, `"host":"host_01",`, `"host":"host_01","host":"host_01",`)),
      js("Duplicate name"),
    );
    refused(
      parseStatement(swap(json, `"host":"host_01",`, `"host":"host_01","Host":"host_01",`)),
      js("Case-colliding name"),
    );
    refused(parseStatement(`\ufeff${json}`), js("Byte order mark"));
    expect(parseStatement(json + " ".repeat(MAX_STATEMENT_BYTES - json.length)).ok).toBe(true);
    refused(
      parseStatement(json + " ".repeat(MAX_STATEMENT_BYTES + 1 - json.length)),
      js("Too long"),
    );
    // An unknown suite is read (it is the verifier's unsupported_suite, not a malformed statement).
    expect(
      parseStatement(swap(json, `"suite":"webauthn-es256"`, `"suite":"webauthn-es384"`)).ok,
    ).toBe(true);
  });
});
