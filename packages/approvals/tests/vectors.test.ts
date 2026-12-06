import { describe, expect, it } from "vitest";
import {
  argsHash,
  decodeBase64Url,
  evidenceHash,
  parseStatement,
  type Statement,
  statementBytes,
  statementChallenge,
} from "../src/index.js";
import { canonicalize, canonicalizeArgs, parse } from "../src/jcs/index.js";
import { fixture, fromHex, text, toHex } from "./helpers.js";

/** The vectors of the Go approvals package (fixtures/approvals/vectors.json), every line of them. */
interface Vectors {
  args: { args: string; canonical: string; argsHashHex: string }[];
  evidence: { evidenceHex: string; evidenceHashHex: string }[];
  statements: {
    suite: string;
    deployment: string;
    host: string;
    proposal: string;
    capability: string;
    argsHash: string;
    evidenceHash: string;
    jobVersion: string;
    /** Present only for a statement that requires second factors (suite webauthn-es256+factors). */
    factors?: string[];
    nonce: string;
    issuedAt: number;
    expiresAt: number;
    bytes: string;
    challengeHex: string;
  }[];
  refused: { name: string; doc?: string; docHex?: string; maxBytes: number; reason: string }[];
}

const vectors = fixture<Vectors>("approvals/vectors.json");

// The closed list of the strict reader, plus "Null", which only arguments refuse.
const READER_REASONS = [
  "Too long",
  "Byte order mark",
  "Syntax",
  "Invalid UTF-8",
  "Lone surrogate",
  "Control character",
  "Noncharacter",
  "Duplicate name",
  "Case-colliding name",
  "Not an integer",
  "Number out of range",
  "Too deep",
  "Trailing text",
  "Null",
];

describe("Go vectors: arguments", () => {
  for (const v of vectors.args) {
    it(`canonical form and hash of ${v.args.slice(0, 40)}`, () => {
      const canonical = canonicalize(v.args, 1 << 16);
      expect(canonical.ok && canonical.value).toBe(v.canonical);
      const hash = argsHash(v.args);
      expect(hash.ok && toHex(hash.value)).toBe(v.argsHashHex);
      // The same document as bytes hashes the same.
      const fromBytes = argsHash(text(v.args));
      expect(fromBytes.ok && toHex(fromBytes.value)).toBe(v.argsHashHex);
    });
  }
});

describe("Go vectors: evidence", () => {
  for (const v of vectors.evidence) {
    it(`hash of ${v.evidenceHex || "(empty)"}`, () => {
      expect(toHex(evidenceHash(fromHex(v.evidenceHex)))).toBe(v.evidenceHashHex);
    });
  }
});

describe("Go vectors: statements", () => {
  vectors.statements.forEach((v, i) => {
    const statement: Statement = {
      suite: v.suite,
      deployment: v.deployment,
      host: v.host,
      proposal: v.proposal,
      capability: v.capability,
      argsHash: decodeBase64Url(v.argsHash) as Uint8Array,
      evidenceHash: decodeBase64Url(v.evidenceHash) as Uint8Array,
      jobVersion: v.jobVersion,
      nonce: decodeBase64Url(v.nonce) as Uint8Array,
      issuedAt: v.issuedAt,
      expiresAt: v.expiresAt,
      ...(v.factors === undefined ? {} : { factors: v.factors }),
    };
    it(`statement ${i}: bytes and challenge`, () => {
      const bytes = statementBytes(statement);
      expect(bytes.ok && new TextDecoder().decode(bytes.value)).toBe(v.bytes);
      const challenge = statementChallenge(statement);
      expect(challenge.ok && toHex(challenge.value)).toBe(v.challengeHex);
    });
    it(`statement ${i}: its bytes are their own canonical form`, () => {
      const canonical = canonicalize(v.bytes, 1 << 16);
      expect(canonical.ok && canonical.value).toBe(v.bytes);
    });
    it(`statement ${i}: its bytes parse back to its fields`, () => {
      const parsed = parseStatement(v.bytes);
      expect(parsed.ok && parsed.value).toEqual(statement);
    });
  });

  it("holds the three v1 statements and one that requires the one-time code", () => {
    expect(vectors.statements.map((v) => [v.suite, v.factors])).toEqual([
      ["webauthn-es256", undefined],
      ["webauthn-es256", undefined],
      ["webauthn-es256", undefined],
      ["webauthn-es256+factors", ["otp"]],
    ]);
  });
});

describe("Go vectors: refused documents", () => {
  for (const r of vectors.refused) {
    it(`${r.name} is refused as "${r.reason}"`, () => {
      const doc = r.docHex === undefined ? text(r.doc as string) : fromHex(r.docHex);
      const parsed = parse(doc, r.maxBytes);
      if (r.reason === "Null") {
        // The reader accepts null; only arguments refuse it.
        expect(parsed.ok).toBe(true);
      } else {
        expect(parsed.ok).toBe(false);
        if (!parsed.ok) {
          expect(parsed.error.kind).toBe("malformed");
          expect(parsed.error.part).toBe("json");
          expect(parsed.error.reason).toBe(r.reason);
        }
      }
      const args = canonicalizeArgs(doc, r.maxBytes);
      expect(args.ok).toBe(false);
      if (!args.ok) {
        expect(args.error.kind).toBe("invalid_args");
        expect(args.error.reason).toBe(r.reason);
      }
      // The same document given as text, when it is text, is read the same way.
      if (r.docHex === undefined) {
        const asText = parse(r.doc as string, r.maxBytes);
        expect(asText.ok).toBe(parsed.ok);
      }
    });
  }

  it("covers every reason of the reader's list", () => {
    const seen = new Set(vectors.refused.map((r) => r.reason));
    for (const reason of READER_REASONS) expect(seen.has(reason), reason).toBe(true);
    for (const reason of seen) expect(READER_REASONS).toContain(reason);
  });
});
