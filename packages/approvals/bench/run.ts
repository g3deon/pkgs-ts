import { createHash, webcrypto } from "node:crypto";
import { bench, group, run } from "mitata";
import {
  argsHash,
  evidenceHash,
  parseReceipt,
  reviewApproval,
  type Statement,
  statementChallenge,
  statementJson,
} from "../dist/index.js";
import { foldName } from "../dist/jcs/fold.js";
import { canonical, canonicalize, parse, quote, type Value } from "../dist/jcs/index.js";
import { sha256 } from "../dist/sha256.js";

const enc = new TextEncoder();

// A typical approval's arguments: a handful of members, a nested patch.
const small = `{"contactId":"c_42","patch":{"name":"Ana","email":"ana@example.org"},"notify":true,"amountMinor":12345}`;
const smallBytes = enc.encode(small);

// A 4 KiB document of short members, the shape of a receipt or a bigger patch.
const medium = `{${Array.from({ length: 120 }, (_, i) => `"member${i}":${i * 7919}`).join(",")}}`;

// 256 KiB, the limit on arguments: an array of small objects.
const large = `[${Array.from({ length: 4500 }, (_, i) => `{"id":${i},"name":"item ${i}","tags":["a","b"]}`).join(",")}]`;

// Strings with escapes and non-ASCII text: the reader's slow path.
const unicode = `{"text":"${"caf\u00e9 \\n \\u00e9 \u{1F600} ".repeat(40)}","\u20ac":"\\ud83d\\ude00"}`;

const evidence1M = new Uint8Array(1 << 20).fill(0x5a);
const evidence64 = new Uint8Array(64).fill(0x5a);

const statement: Statement = {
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
};

function must<T>(r: { ok: true; value: T } | { ok: false }): T {
  if (!r.ok) throw new Error("setup");
  return r.value;
}

const reviewRequest = (() => {
  const args = small;
  const s: Statement = {
    ...statement,
    argsHash: must(argsHash(args)),
    evidenceHash: evidenceHash(evidence64),
  };
  return {
    statement: must(statementJson(s)),
    args,
    evidence: evidence64,
    challenge: must(statementChallenge(s)),
  };
})();

group(
  "strict reader against JSON.parse (which is not an alternative: it accepts what this refuses)",
  () => {
    bench("parse, 100 B arguments", () => {
      parse(smallBytes, 1 << 16);
    });
    bench("JSON.parse, 100 B arguments", () => {
      JSON.parse(small);
    });
    bench("parse, 1.5 KB of members", () => {
      parse(medium, 1 << 16);
    });
    bench("JSON.parse, 1.5 KB of members", () => {
      JSON.parse(medium);
    });
    bench("parse, 256 KiB array of objects", () => {
      parse(large, 1 << 20);
    });
    bench("JSON.parse, 256 KiB array of objects", () => {
      JSON.parse(large);
    });
    bench("parse, escapes and non-ASCII strings", () => {
      parse(unicode, 1 << 16);
    });
    bench("JSON.parse, escapes and non-ASCII strings", () => {
      JSON.parse(unicode);
    });
  },
);

group("canonical form and hashes", () => {
  bench("canonicalize, 100 B arguments", () => {
    canonicalize(small, 1 << 16);
  });
  bench("canonicalize, 256 KiB array of objects", () => {
    canonicalize(large, 1 << 20);
  });
  bench("argsHash, 100 B arguments", () => {
    argsHash(small);
  });
  bench("argsHash, 256 KiB array of objects", () => {
    argsHash(large);
  });
  bench("evidenceHash, 1 MiB", () => {
    evidenceHash(evidence1M);
  });
});

// The names of an object are checked for duplicates and for case collisions as they are read: a scan
// up to 8 names, a set above. These documents show what that check costs as the object grows.
const membersOf = (count: number, name: (i: number) => string): string =>
  `{${Array.from({ length: count }, (_, i) => `"${name(i)}":${i}`).join(",")}}`;
const names = {
  "8 ASCII names": membersOf(8, (i) => `field${i}`),
  "9 ASCII names": membersOf(9, (i) => `field${i}`),
  "120 ASCII names": membersOf(120, (i) => `field${i}`),
  "2000 ASCII names": membersOf(2000, (i) => `field${i}`),
  "120 non-ASCII names": membersOf(120, (i) => `campo\u00f1${i}\u20ac`),
  "2000 non-ASCII names": membersOf(2000, (i) => `campo\u00f1${i}\u20ac`),
};

group("the member-name check, as an object grows", () => {
  for (const [label, doc] of Object.entries(names)) {
    bench(`parse, ${label}`, () => {
      parse(doc, 1 << 20);
    });
  }
  bench("foldName, 12 ASCII characters", () => {
    foldName("contactEmail");
  });
  bench("foldName, 12 characters with non-ASCII", () => {
    foldName("contact\u00c9mail\u20ac");
  });
});

// A plain version of the canonical writer, what one writes first: an array of parts joined at the end
// and a sort of every object. The package's writer is measured against it on the same parsed tree, to
// see whether its single accumulating string and its skipped sort earn their code.
function plainCanonical(value: Value): string {
  switch (value.kind) {
    case "null":
      return "null";
    case "bool":
      return value.value ? "true" : "false";
    case "integer":
      return String(value.value);
    case "string":
      return JSON.stringify(value.value);
    case "array":
      return `[${value.items.map(plainCanonical).join(",")}]`;
    case "object":
      return `{${value.members
        .slice()
        .sort((a, b) => (a.name < b.name ? -1 : 1))
        .map((m) => `${JSON.stringify(m.name)}:${plainCanonical(m.value)}`)
        .join(",")}}`;
  }
}

function tree(doc: string): Value {
  const parsed = parse(doc, 1 << 20);
  if (!parsed.ok) throw new Error("setup");
  return parsed.value;
}

const ordered = tree(membersOf(120, (i) => `member${String(i).padStart(3, "0")}`));
const reversed = tree(membersOf(120, (i) => `member${String(119 - i).padStart(3, "0")}`));
const largeTree = tree(large);
const escaped = tree(`{"text":"${'line\\n\\"quoted\\" \\u0001 '.repeat(60)}"}`);
for (const [a, b] of [
  [ordered, reversed],
  [largeTree, largeTree],
  [escaped, escaped],
] as const) {
  if (canonical(a) !== plainCanonical(a) || canonical(b) !== plainCanonical(b)) {
    throw new Error("the two writers disagree: a benchmark of unequal work proves nothing");
  }
}

group("the canonical writer against a plain one, on the same tree", () => {
  bench("canonical, 120 members already in order", () => {
    canonical(ordered);
  });
  bench("plain, 120 members already in order", () => {
    plainCanonical(ordered);
  });
  bench("canonical, 120 members in reverse order", () => {
    canonical(reversed);
  });
  bench("plain, 120 members in reverse order", () => {
    plainCanonical(reversed);
  });
  bench("canonical, 256 KiB array of objects", () => {
    canonical(largeTree);
  });
  bench("plain, 256 KiB array of objects", () => {
    plainCanonical(largeTree);
  });
  bench("canonical, a string full of escapes", () => {
    canonical(escaped);
  });
  bench("plain, a string full of escapes", () => {
    plainCanonical(escaped);
  });
});

// `quote` loops over a short string and gives a long one to JSON.stringify; this is where that choice
// was measured, and where to look again if the engine changes.
const strings = {
  "clean, 8 characters": "contactId",
  "clean, 24 characters": "x".repeat(24),
  "clean, 25 characters": "x".repeat(25),
  "clean, 64 characters": "x".repeat(64),
  "clean, 4,096 characters": "abc def ".repeat(512),
  "a few escapes, 64 characters": `line\n${"x".repeat(58)}`,
  "escape-heavy, 1.5 KB": 'line\n"quoted" \u0001 '.repeat(75),
  "non-ASCII, 1 KB": "caf\u00e9 \u20ac \u{1F600} ".repeat(100),
};

for (const [label, text] of Object.entries(strings)) {
  if (quote(text) !== JSON.stringify(text))
    throw new Error(`quote and JSON.stringify differ: ${label}`);
}

group("quote against JSON.stringify, by kind of string", () => {
  for (const [label, text] of Object.entries(strings)) {
    bench(`quote, ${label}`, () => {
      quote(text);
    });
    bench(`JSON.stringify, ${label}`, () => {
      JSON.stringify(text);
    });
  }
});

group("sha256 of 64 bytes and of 1 MiB: this implementation, node:crypto, Web Crypto", () => {
  bench("sha256 64 B (this)", () => {
    sha256(evidence64);
  });
  bench("sha256 64 B (node:crypto)", () => {
    createHash("sha256").update(evidence64).digest();
  });
  bench("sha256 64 B (Web Crypto)", async () => {
    await webcrypto.subtle.digest("SHA-256", evidence64);
  });
  bench("sha256 1 MiB (this)", () => {
    sha256(evidence1M);
  });
  bench("sha256 1 MiB (node:crypto)", () => {
    createHash("sha256").update(evidence1M).digest();
  });
  bench("sha256 1 MiB (Web Crypto)", async () => {
    await webcrypto.subtle.digest("SHA-256", evidence1M);
  });
});

group("statements, receipts and the review", () => {
  bench("statementJson", () => {
    statementJson(statement);
  });
  bench("statementChallenge", () => {
    statementChallenge(statement);
  });
  bench("reviewApproval (statement, arguments, evidence, challenge, lifetime)", () => {
    reviewApproval(reviewRequest, { now: 1764699890 });
  });
  const receipt = `{"keyId":"k_p1","statement":${must(statementJson(statement))},"webauthn":{"authenticatorData":"${"A".repeat(50)}","clientDataJSON":"${"A".repeat(200)}","signature":"${"A".repeat(96)}"}}`;
  bench("parseReceipt", () => {
    parseReceipt(receipt);
  });
});

await run();
