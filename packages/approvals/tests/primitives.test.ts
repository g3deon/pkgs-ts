import { createHash, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { decodeBase64Url, encodeBase64Url } from "../src/index.js";
import { sha256 } from "../src/sha256.js";
import { toHex } from "./helpers.js";

const reference = (...parts: Uint8Array[]): string => {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest("hex");
};

describe("sha256", () => {
  const text = (s: string) => new TextEncoder().encode(s);

  it("matches the FIPS 180-4 examples", () => {
    expect(toHex(sha256(text("")))).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
    expect(toHex(sha256(text("abc")))).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
    expect(toHex(sha256(text("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")))).toBe(
      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    );
    expect(toHex(sha256(new Uint8Array(1_000_000).fill(0x61)))).toBe(
      "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
    );
  });

  it("agrees with node:crypto at every length around the block boundaries", () => {
    for (let length = 0; length <= 300; length++) {
      const data = new Uint8Array(randomBytes(length));
      expect(toHex(sha256(data)), `length ${length}`).toBe(reference(data));
    }
  });

  it("hashes parts as their concatenation, wherever the parts are cut", () => {
    for (let run = 0; run < 300; run++) {
      const data = new Uint8Array(randomBytes(Math.floor(Math.random() * 400)));
      const parts: Uint8Array[] = [];
      for (let at = 0; at < data.length; ) {
        const take = Math.floor(Math.random() * 90);
        parts.push(data.subarray(at, at + take));
        at += take;
        if (take === 0 && parts.length > 600) break;
      }
      if (parts.reduce((n, p) => n + p.length, 0) !== data.length)
        parts.push(data.subarray(parts.reduce((n, p) => n + p.length, 0)));
      expect(toHex(sha256(...parts))).toBe(reference(data));
    }
  });

  it("does not depend on what an earlier call left behind", () => {
    const a = sha256(text("first"), new Uint8Array(1000).fill(7));
    sha256(new Uint8Array(5000).fill(9));
    expect(toHex(sha256(text("first"), new Uint8Array(1000).fill(7)))).toBe(toHex(a));
  });
});

describe("base64url", () => {
  it("encodes as Node does, without padding, at every length", () => {
    for (let length = 0; length <= 70; length++) {
      const data = new Uint8Array(randomBytes(length));
      expect(encodeBase64Url(data)).toBe(Buffer.from(data).toString("base64url"));
    }
  });

  it("decodes what it encodes", () => {
    for (let length = 0; length <= 70; length++) {
      const data = new Uint8Array(randomBytes(length));
      expect(decodeBase64Url(encodeBase64Url(data))).toEqual(data);
    }
  });

  it("refuses every spelling that is not the one canonical text of some bytes", () => {
    const refused: [string, string][] = [
      ["padding", "AAA="],
      ["double padding", "AA=="],
      ["standard alphabet plus", "ab+/"],
      ["standard alphabet slash", "ab/c"],
      ["a line feed", "AAAA\nAAAA"],
      ["a carriage return", "AAAA\rAAAA"],
      ["a space", "AAAA AAAA"],
      ["a length of 1 mod 4", "AAAAA"],
      ["a single character", "A"],
      ["trailing bits set, two characters", "AB"],
      ["trailing bits set, three characters", "AAB"],
      ["a non-ASCII character", "AAA\u00e9"],
      ["a character above the alphabet", "AAA~"],
      ["a NUL", "AAA\u0000"],
    ];
    for (const [name, text] of refused) {
      expect(decodeBase64Url(text), name).toBeUndefined();
    }
  });

  it("accepts the empty text as the empty bytes", () => {
    expect(decodeBase64Url("")).toEqual(new Uint8Array(0));
  });

  it("gives one text per byte string: whatever decodes encodes back to the same text", () => {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=+/ \n";
    for (let run = 0; run < 20000; run++) {
      let candidate = "";
      for (let i = Math.floor(Math.random() * 9); i > 0; i--) {
        candidate += alphabet[Math.floor(Math.random() * alphabet.length)];
      }
      const bytes = decodeBase64Url(candidate);
      if (bytes !== undefined) expect(encodeBase64Url(bytes)).toBe(candidate);
    }
  });
});
