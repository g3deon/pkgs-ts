import { readFileSync } from "node:fs";
import type { Statement } from "../src/index.js";
import { encodeBase64Url } from "../src/index.js";

export function fixture<T>(path: string): T {
  const url = new URL(`../../../fixtures/${path}`, import.meta.url);
  return JSON.parse(readFileSync(url, "utf8")) as T;
}

export function fromHex(hex: string): Uint8Array {
  return Uint8Array.from(Buffer.from(hex, "hex"));
}

export function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

export const text = (s: string): Uint8Array => new TextEncoder().encode(s);

export function ascii(length: number, fill = 0x61): Uint8Array {
  return new Uint8Array(length).fill(fill);
}

/** A statement for tests, every field valid; override what a test needs to break. */
export function statement(overrides: Partial<Statement> = {}): Statement {
  return {
    suite: "webauthn-es256",
    deployment: "mejia-prod",
    host: "host_01",
    proposal: "p_123",
    capability: "crm.contacts.update",
    argsHash: new Uint8Array(32).fill(1),
    evidenceHash: new Uint8Array(32).fill(2),
    jobVersion: "7",
    nonce: new Uint8Array(16).fill(3),
    issuedAt: 1764699880,
    expiresAt: 1764700000,
    ...overrides,
  };
}

export function b64(bytes: Uint8Array): string {
  return encodeBase64Url(bytes);
}

/** The reason or pairs of a failed result, for comparing with Go's fault text. */
export function describe(result: { ok: boolean; error?: { message: string } }): string {
  return result.ok ? "ok" : (result.error?.message ?? "");
}
