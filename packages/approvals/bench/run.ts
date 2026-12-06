import { createHash, webcrypto } from "node:crypto";
import { bench, do_not_optimize, group } from "mitata";
import {
  argsHash,
  escapeInvisible,
  evidenceHash,
  LIMITS,
  parseReceipt,
  parseStatement,
  reviewApproval,
  type Statement,
  statementBytes,
  statementChallenge,
  statementJson,
  TAGS,
} from "../dist/index.js";
import { foldName } from "../dist/jcs/fold.js";
import {
  canonical,
  canonicalize,
  canonicalizeArgs,
  parse,
  quote,
  type Value,
} from "../dist/jcs/index.js";
import { sha256 } from "../dist/sha256.js";
import { runAndReport } from "./report.ts";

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

const expected = {
  deployment: statement.deployment,
  host: statement.host,
  proposal: statement.proposal,
  capability: statement.capability,
  jobVersion: statement.jobVersion,
};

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
    reviewApproval(reviewRequest, { now: 1764699890, expect: expected });
  });
  const receipt = `{"keyId":"k_p1","statement":${must(statementJson(statement))},"webauthn":{"authenticatorData":"${"A".repeat(50)}","clientDataJSON":"${"A".repeat(200)}","signature":"${"A".repeat(96)}"}}`;
  bench("parseReceipt", () => {
    parseReceipt(receipt);
  });
});

// ---------------------------------------------------------------------------------------------------
// By size of the arguments: a statement-sized document, 4 KiB, 64 KiB and 256 KiB (the cap). The
// shape is an import of contact records, members written out of canonical order so the writer sorts.

const ARGS_CAP = LIMITS.maxArgsBytes;

function argsOfSize(bytes: number): string {
  const head = `{"source":"crm-import","dryRun":false,"records":[`;
  const tail = "]}";
  const items: string[] = [];
  let size = head.length + tail.length;
  for (let i = 0; ; i++) {
    const item = `{"id":"c_${i}","name":"Contact ${i}","email":"contact${i}@example.org","tags":["lead","q${i % 4}"],"score":${(i * 7919) % 100000}}`;
    const extra = item.length + (items.length === 0 ? 0 : 1);
    if (size + extra > bytes) break;
    items.push(item);
    size += extra;
  }
  return `${head}${items.join(",")}${tail}`;
}

// Each document is filled to within one record of its target size; the statement-sized one says its
// exact size.
const sized = [
  { label: "statement-size", doc: argsOfSize(400) },
  { label: "4 KiB", doc: argsOfSize(4 << 10) },
  { label: "64 KiB", doc: argsOfSize(64 << 10) },
  { label: "256 KiB (cap)", doc: argsOfSize(ARGS_CAP) },
].map(({ label, doc }) => {
  const bytes = enc.encode(doc);
  if (bytes.length > ARGS_CAP) throw new Error("setup: arguments over the cap");
  const canonicalText = must(canonicalizeArgs(doc, ARGS_CAP));
  return {
    label: label === "statement-size" ? `${label}, ${bytes.length} B` : label,
    doc,
    bytes,
    canonicalText,
    canonicalBytes: enc.encode(canonicalText),
  };
});

group("arguments by size: strict parse, canonical form, JSON.parse", () => {
  for (const s of sized) {
    bench(`args parse (string), ${s.label}`, () => do_not_optimize(parse(s.doc, ARGS_CAP)));
    bench(`args parse (bytes), ${s.label}`, () => do_not_optimize(parse(s.bytes, ARGS_CAP)));
    bench(`args canonicalizeArgs, ${s.label}`, () =>
      do_not_optimize(canonicalizeArgs(s.doc, ARGS_CAP)),
    );
    bench(`args JSON.parse (baseline), ${s.label}`, () => do_not_optimize(JSON.parse(s.doc)));
  }
});

// argsHash is canonical form plus SHA-256 over the tag and the canonical bytes. Swapping the in-repo
// SHA-256 for Web Crypto or node:crypto is measured here and nowhere else: the package must stay free
// of node: imports and synchronous, which Web Crypto is not.
const tagArgs = enc.encode(TAGS.args);
const concat = (a: Uint8Array, b: Uint8Array): Uint8Array<ArrayBuffer> => {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
};
const subtle = globalThis.crypto.subtle;
const hex = (b: Uint8Array | ArrayBuffer): string => Buffer.from(b as Uint8Array).toString("hex");

for (const s of sized) {
  const ours = hex(must(argsHash(s.doc)));
  const node = createHash("sha256").update(tagArgs).update(s.canonicalBytes).digest("hex");
  const web = hex(await subtle.digest("SHA-256", concat(tagArgs, s.canonicalBytes)));
  if (ours !== node || ours !== web) {
    throw new Error(`argsHash disagrees with node:crypto or Web Crypto: ${s.label}`);
  }
}

group("argsHash end to end, by SHA-256 implementation (canonical form included)", () => {
  for (const s of sized) {
    bench(`argsHash (in-repo sha256), ${s.label}`, () => do_not_optimize(argsHash(s.doc)));
    bench(`argsHash via node:crypto, ${s.label}`, () => {
      const c = must(canonicalizeArgs(s.doc, ARGS_CAP));
      return do_not_optimize(createHash("sha256").update(tagArgs).update(c).digest());
    });
    bench(`argsHash via Web Crypto, ${s.label}`, async () => {
      const c = must(canonicalizeArgs(s.doc, ARGS_CAP));
      do_not_optimize(await subtle.digest("SHA-256", concat(tagArgs, enc.encode(c))));
    });
  }
});

group("SHA-256 of the tagged canonical bytes alone, by implementation", () => {
  for (const s of sized) {
    bench(`digest in-repo sha256, ${s.label}`, () =>
      do_not_optimize(sha256(tagArgs, s.canonicalBytes)),
    );
    bench(`digest node:crypto, ${s.label}`, () =>
      do_not_optimize(createHash("sha256").update(tagArgs).update(s.canonicalBytes).digest()),
    );
    bench(`digest Web Crypto, ${s.label}`, async () => {
      do_not_optimize(await subtle.digest("SHA-256", concat(tagArgs, s.canonicalBytes)));
    });
  }
});

const statementText = must(statementJson(statement));
group("the statement: its bytes, its challenge, reading it back", () => {
  bench(`statementBytes (${enc.encode(statementText).length} B)`, () =>
    do_not_optimize(statementBytes(statement)),
  );
  bench("statementChallenge (bytes + tagged SHA-256)", () =>
    do_not_optimize(statementChallenge(statement)),
  );
  bench("parseStatement", () => do_not_optimize(parseStatement(statementText)));
});

// What the person is shown. An ASCII document is the common case and the regex's fast path; a
// document full of zero-width, bidirectional and no-break characters is the worst one (every
// character escaped as six).
function invisibleHeavy(bytes: number): string {
  const unit = "a\u200bb\u202ec\u00a0d\ufeffe\u2066f\u00ad";
  let text = "";
  while (enc.encode(text).length + enc.encode(unit).length + 12 <= bytes) text += unit;
  return `{"note":"${text}"}`;
}
function nonAsciiVisible(bytes: number): string {
  const unit = "caf\u00e9 \u00f1and\u00fa \u20ac \u4e2d\u6587 \u{1F600} ";
  let text = "";
  while (enc.encode(text).length + enc.encode(unit).length + 12 <= bytes) text += unit;
  return `{"note":"${text}"}`;
}
const displayDocs = [
  { label: "ASCII-heavy, 4 KiB", text: must(canonicalize(argsOfSize(4 << 10), ARGS_CAP)) },
  { label: "ASCII-heavy, 64 KiB", text: must(canonicalize(argsOfSize(64 << 10), ARGS_CAP)) },
  { label: "ASCII-heavy, 256 KiB", text: must(canonicalize(argsOfSize(ARGS_CAP), ARGS_CAP)) },
  {
    label: "visible non-ASCII, 64 KiB",
    text: must(canonicalize(nonAsciiVisible(64 << 10), ARGS_CAP)),
  },
  { label: "invisible-heavy, 4 KiB", text: must(canonicalize(invisibleHeavy(4 << 10), ARGS_CAP)) },
  {
    label: "invisible-heavy, 64 KiB",
    text: must(canonicalize(invisibleHeavy(64 << 10), ARGS_CAP)),
  },
];
for (const d of displayDocs) {
  // The display must read back as the very same value, or the benchmark measures a broken escape.
  if (must(canonicalize(escapeInvisible(d.text), ARGS_CAP)) !== d.text) {
    throw new Error(`escapeInvisible changed the value: ${d.label}`);
  }
}

group("display: escapeInvisible over canonical documents", () => {
  for (const d of displayDocs) {
    bench(`escapeInvisible, ${d.label}`, () => do_not_optimize(escapeInvisible(d.text)));
  }
});

const evidence1K = new Uint8Array(1024).fill(0x5a);
const reviews = sized.map((s) => {
  const st: Statement = {
    ...statement,
    argsHash: must(argsHash(s.doc)),
    evidenceHash: evidenceHash(evidence1K),
  };
  const request = {
    statement: must(statementJson(st)),
    args: s.doc,
    evidence: evidence1K,
    challenge: must(statementChallenge(st)),
  };
  must(reviewApproval(request, { now: 1764699890, expect: expected }));
  return { label: s.label, request };
});

// The display before the review's findings A1 and A2: the same escapes without the right-to-left
// blocks, the unassigned code points, U+FFFC and the second pass for spaces. It stays here to say what
// those two escapes cost; the text is built from code points so this file holds no invisible character.
const BS = String.fromCharCode(92);
const BEFORE = new RegExp(
  `[${["Cc", "Cf", "Zl", "Zp", "Zs", "Co"].map((c) => `${BS}p{${c}}`).join("")}${BS}p{Default_Ignorable_Code_Point}${BS}u{2800}]`,
  "gu",
);
function escapeBefore(text: string): string {
  return text.replace(BEFORE, (match) =>
    match === " "
      ? match
      : Array.from(
          { length: match.length },
          (_, i) => `${BS}u${match.charCodeAt(i).toString(16).padStart(4, "0")}`,
        ).join(""),
  );
}

const displayInputs = {
  "ASCII, 60 KB": '{"id":12345,"name":"item number 42","tags":["a","b"]}'.repeat(1200),
  "visible non-ASCII, 80 KB":
    `caf${String.fromCharCode(233)} ${String.fromCharCode(0x4e2d, 0x6587)} ${String.fromCodePoint(0x1f600)} ${String.fromCharCode(0x416)} `.repeat(
      4000,
    ),
  "Hebrew and ASCII, 30 KB": `${String.fromCharCode(0x5d0, 0x5d1)} abc `.repeat(2000),
};

group("display: this escapeInvisible against the one before the bidi and space escapes", () => {
  for (const [label, text] of Object.entries(displayInputs)) {
    bench(`escapeInvisible before, ${label}`, () => do_not_optimize(escapeBefore(text)));
    bench(`escapeInvisible now, ${label}`, () => do_not_optimize(escapeInvisible(text)));
  }
});

group("reviewApproval end to end (1 KiB evidence), by size of the arguments", () => {
  for (const r of reviews) {
    bench(`reviewApproval, args ${r.label}`, () =>
      do_not_optimize(reviewApproval(r.request, { now: 1764699890, expect: expected })),
    );
  }
});

await runAndReport("approvals");
