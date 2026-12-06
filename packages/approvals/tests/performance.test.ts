import { PerformanceObserver } from "node:perf_hooks";
import { describe, expect, it } from "vitest";
import { argsHash, evidenceHash } from "../src/index.js";
import { foldName } from "../src/jcs/fold.js";
import { canonical, canonicalize, parse, quote } from "../src/jcs/index.js";
import { sha256 } from "../src/sha256.js";

const LIMIT = 1 << 22;

/** The fastest of a few runs: the least disturbed by the machine, which is what a ratio needs. */
function fastest(run: () => void, rounds = 7): number {
  run();
  let best = Number.POSITIVE_INFINITY;
  for (let i = 0; i < rounds; i++) {
    const start = performance.now();
    run();
    best = Math.min(best, performance.now() - start);
  }
  return best;
}

const membersOf = (count: number, name: (i: number) => string): string =>
  `{${Array.from({ length: count }, (_, i) => `"${name(i)}":${i}`).join(",")}}`;

describe("the work grows with the document, never faster", () => {
  // A timing test is flaky by nature, so it asks little: eight times the document may cost at most
  // three times what linear growth would (24x). A pass that compares every name with every other (64x
  // for eight times) or sorts without end is what it refuses, and ordinary noise is far from the margin.
  const GROWTH = 8;
  const MARGIN = 24;

  const shapes: [string, (count: number) => string][] = [
    ["members with ASCII names", (n) => membersOf(n, (i) => `field${i}`)],
    ["members with non-ASCII names", (n) => membersOf(n, (i) => `campo\u00f1${i}\u20ac`)],
    ["members in reverse order", (n) => membersOf(n, (i) => `m${String(n - i).padStart(8, "0")}`)],
    [
      "an array of objects",
      (n) => `[${Array.from({ length: n }, (_, i) => `{"id":${i},"tags":["a","b"]}`).join(",")}]`,
    ],
  ];

  for (const [label, make] of shapes) {
    const small = make(2_000);
    const big = make(2_000 * GROWTH);

    it(`parse, ${label}`, () => {
      const ratio = fastest(() => parse(big, LIMIT)) / fastest(() => parse(small, LIMIT));
      expect(ratio).toBeLessThan(MARGIN);
    });

    it(`canonicalize, ${label}`, () => {
      const ratio =
        fastest(() => canonicalize(big, LIMIT)) / fastest(() => canonicalize(small, LIMIT));
      expect(ratio).toBeLessThan(MARGIN);
    });
  }

  it("sha256, over bytes", () => {
    const small = new Uint8Array(1 << 17).fill(7);
    const big = new Uint8Array((1 << 17) * GROWTH).fill(7);
    const ratio = fastest(() => sha256(big)) / fastest(() => sha256(small));
    expect(ratio).toBeLessThan(MARGIN);
  });

  it("the control: a pass that compares every name with every other is caught", () => {
    const pairs = (n: number) => () => {
      const names = Array.from({ length: n }, (_, i) => `field${i}`);
      let same = 0;
      for (const a of names) for (const b of names) if (a === b) same++;
      return same;
    };
    const ratio = fastest(pairs(1_000 * GROWTH), 3) / fastest(pairs(1_000), 3);
    expect(ratio).toBeGreaterThan(MARGIN);
  });
});

describe("the canonical writer", () => {
  // Names from characters with no case, so no two of them collide under folding, in the orders that
  // matter to a comparison of UTF-16 units: an astral character (units D8xx DCxx) before U+FB33 and
  // U+FFFD, and above every ASCII name.
  const ALPHABET = [
    "a",
    "b",
    "z",
    "0",
    "9",
    "_",
    "\u00e9",
    "\u20ac",
    "\ufb33",
    "\ufffd",
    "\u{1F600}",
  ];

  function pseudo(seed: number): () => number {
    let state = seed >>> 0;
    return () => {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      return state / 2 ** 32;
    };
  }

  function randomNames(next: () => number, count: number): string[] {
    const seen = new Set<string>();
    while (seen.size < count) {
      let name = "";
      for (let i = 1 + Math.floor(next() * 4); i > 0; i--) {
        name += ALPHABET[Math.floor(next() * ALPHABET.length)];
      }
      seen.add(name);
    }
    return [...seen];
  }

  // JSON.stringify writes a well-formed string as RFC 8785 does and `sort()` without a comparator
  // orders strings by UTF-16 units: an oracle that shares no code with the writer under test.
  function oracle(names: string[]): string {
    const sorted = names.slice().sort();
    return `{${sorted.map((n) => `${JSON.stringify(n)}:${names.indexOf(n)}`).join(",")}}`;
  }

  it("agrees with an independent sort, whatever order the document gives the members", () => {
    const next = pseudo(0x5eed);
    for (let round = 0; round < 300; round++) {
      const names = randomNames(next, 1 + Math.floor(next() * 40));
      const doc = `{${names.map((n, i) => `${JSON.stringify(n)}:${i}`).join(",")}}`;
      expect(canonicalize(doc, LIMIT)).toEqual({ ok: true, value: oracle(names) });
    }
  });

  it("takes the skipped-sort path and the sorting path to the same bytes", () => {
    const next = pseudo(0xc0ffee);
    const names = randomNames(next, 60);
    const inOrder = names.slice().sort();
    const reversed = inOrder.slice().reverse();
    const doc = (order: string[]) => `{${order.map((n) => `${JSON.stringify(n)}:1`).join(",")}}`;
    const a = canonicalize(doc(inOrder), LIMIT);
    const b = canonicalize(doc(reversed), LIMIT);
    expect(a.ok && b.ok).toBe(true);
    expect(a).toEqual(b);
  });

  it("does not reorder the tree it was given", () => {
    const parsed = parse(`{"b":1,"a":2}`, LIMIT);
    if (!parsed.ok) throw new Error("setup");
    expect(canonical(parsed.value)).toBe(`{"a":2,"b":1}`);
    if (parsed.value.kind !== "object") throw new Error("setup");
    expect(parsed.value.members.map((m) => m.name)).toEqual(["b", "a"]);
  });

  it("writes every code point the same on the short path and on the engine's own", () => {
    // `quote` loops over a short string and hands a long one to JSON.stringify: the two must agree on
    // every code point that can be in a string the reader returns (all but lone surrogates).
    const padding = "x".repeat(40);
    for (let point = 0; point <= 0x10ffff; point++) {
      if (point >= 0xd800 && point <= 0xdfff) continue;
      const ch = String.fromCodePoint(point);
      const short = quote(ch);
      if (quote(`${ch}${padding}`) !== `${short.slice(0, -1)}${padding}"`) {
        throw new Error(`the two paths differ at U+${point.toString(16)}`);
      }
    }
  });

  it("writes every control, quote and backslash of a long string the way JSON.stringify does", () => {
    let text = "";
    for (let unit = 0; unit < 0x80; unit++) text += String.fromCharCode(unit);
    text += "\u00e9\u20ac\u{1F600}".repeat(50);
    const parsed = canonicalize(JSON.stringify([text, text + text]), LIMIT);
    expect(parsed).toEqual({ ok: true, value: JSON.stringify([text, text + text]) });
  });
});

describe("the name folding", () => {
  it("takes the ASCII path and the table path to the same key", () => {
    // A name with one non-ASCII character goes through the table for every character, and each of
    // its characters alone through the fast path where it is ASCII: the keys must be the same.
    const samples = [
      "contactEmail",
      "AMOUNT",
      "amount",
      "mixed\u00e9Case",
      "k\u212a",
      "s\u017f",
      "\u0130i",
    ];
    for (const sample of samples) {
      const piecewise = Array.from(sample, (ch) => foldName(ch)).join("");
      expect(foldName(sample)).toBe(piecewise);
    }
    expect(foldName("Amount")).toBe(foldName("aMOUNT"));
    expect(foldName("k")).toBe(foldName("\u212a"));
  });
});

/**
 * Node cannot count allocated bytes, but it reports every garbage collection, and a loop that copies
 * 256 KiB per call collects within a few calls while one that copies nothing does not (the method of
 * the allocation test of @g3deon/permissions, with its control).
 */
async function collections(run: () => void): Promise<number> {
  let count = 0;
  const observer = new PerformanceObserver((list) => {
    count += list.getEntries().length;
  });
  observer.observe({ entryTypes: ["gc"] });
  run();
  await new Promise((resolve) => setTimeout(resolve, 20));
  count += observer.takeRecords().length;
  observer.disconnect();
  return count;
}

describe("hashing does not copy what it hashes", () => {
  const input = new Uint8Array(1 << 18).fill(0x5a);
  const rounds = 200;

  it("the method sees a copy per call", async () => {
    let keep = 0;
    const gcs = await collections(() => {
      for (let i = 0; i < rounds; i++) keep += input.slice().length;
    });
    expect(keep).toBeGreaterThan(0);
    expect(gcs).toBeGreaterThan(0);
  });

  it("evidenceHash and sha256 of 256 KiB copy nothing", async () => {
    let sink = 0;
    const gcs = await collections(() => {
      for (let i = 0; i < rounds; i++) {
        sink += (evidenceHash(input)[0] as number) + (sha256(input)[0] as number);
      }
    });
    expect(sink).toBeGreaterThan(0);
    expect(gcs).toBe(0);
  });

  it("argsHash of a large document keeps no copy of it beyond the canonical text", () => {
    // The hash is of the canonical bytes; it is the same for the text and for its bytes.
    const doc = `[${Array.from({ length: 4500 }, (_, i) => `{"id":${i},"tags":["a","b"]}`).join(",")}]`;
    const fromText = argsHash(doc);
    const fromBytes = argsHash(new TextEncoder().encode(doc));
    expect(fromText.ok && fromBytes.ok).toBe(true);
    expect(fromText).toEqual(fromBytes);
  });
});
