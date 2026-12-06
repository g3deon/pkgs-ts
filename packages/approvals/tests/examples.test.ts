import { createHash, webcrypto } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { main as review } from "../examples/review-approval.js";
import { main as strictReader } from "../examples/strict-reader.js";
import { evidenceHash, jcs, TAGS } from "../src/index.js";
import { fixture, text, toHex } from "./helpers.js";

const here = (path: string) => new URL(`../${path}`, import.meta.url);

describe("the examples", () => {
  it("review-approval: accepts the honest approval and refuses the swapped arguments", () => {
    expect(review()).toEqual([
      `show: {"contactId":"c_42","patch":{"name":"Ana"}}`,
      "seconds left: 110",
      "receipt reads back: k_p1",
      "swapped: 91903 The approval is for another action field=argsHash",
    ]);
  });

  it("strict-reader: canonical form, and each refusal with its reason", () => {
    expect(strictReader()).toEqual([
      `{"a":{"x":[true,null],"y":1},"b":2}`,
      `{"amount":1,"amount":2} -> Duplicate name`,
      `{"amount":1,"Amount":2} -> Case-colliding name`,
      `{"amount":1.0} -> Not an integer`,
      `{"amount":9007199254740992} -> Number out of range`,
      `{"text":"\\ud800"} -> Lone surrogate`,
      "<BOM>{} -> Byte order mark",
      "91917 The action's arguments are not acceptable JSON reason=Null",
    ]);
  });

  it("are shown in the README exactly as they are compiled and run", () => {
    const readme = readFileSync(here("README.md"), "utf8");
    const examples = readdirSync(here("examples")).filter((file) => file.endsWith(".ts"));
    expect(examples.length).toBeGreaterThan(0);
    for (const file of examples) {
      const source = readFileSync(here(`examples/${file}`), "utf8").replace(/\n$/, "");
      expect(readme, file).toContain(`\`\`\`ts\n${source}\n\`\`\``);
    }
  });
});

describe("the package root", () => {
  it("has the strict reader as jcs, the same one as the subpath", () => {
    expect(jcs.parse("[1]", 16).ok).toBe(true);
  });
});

describe("hashing large evidence with Web Crypto", () => {
  it("gives the same bytes as evidenceHash: SHA-256(tag then evidence)", async () => {
    const evidence = new Uint8Array(300_000).map((_, i) => (i * 31) & 255);
    const tagged = new Uint8Array([...text(TAGS.evidence), ...evidence]);
    const viaWebCrypto = new Uint8Array(await webcrypto.subtle.digest("SHA-256", tagged));
    expect(toHex(evidenceHash(evidence))).toBe(toHex(viaWebCrypto));
    expect(toHex(viaWebCrypto)).toBe(createHash("sha256").update(tagged).digest("hex"));
  });
});

describe("the shared fixtures", () => {
  interface Sources {
    files: Record<string, { sha256: string }>;
  }

  it("are the files sources.json describes, byte for byte", () => {
    const sources = fixture<Sources>("sources.json");
    const names = Object.keys(sources.files);
    expect(names.length).toBeGreaterThan(0);
    for (const name of names) {
      const bytes = readFileSync(new URL(`../../../fixtures/${name}`, import.meta.url));
      const digest = createHash("sha256").update(bytes).digest("hex");
      expect(digest, `${name} was edited here: refresh it from the Go repository instead`).toBe(
        (sources.files[name] as { sha256: string }).sha256,
      );
    }
  });
});
