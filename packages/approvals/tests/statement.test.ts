import { describe, expect, it } from "vitest";
import {
  argsHash,
  evidenceHash,
  isValidText,
  LIMITS,
  parseStatement,
  statementBytes,
  statementChallenge,
  statementJson,
  TAGS,
} from "../src/index.js";
import { canonicalize } from "../src/jcs/index.js";
import { sha256 } from "../src/sha256.js";
import { b64, statement, text, toHex } from "./helpers.js";

function failure(result: { ok: boolean; error?: { message: string } }): string {
  return result.ok ? "ok" : (result.error?.message ?? "");
}

describe("domain tags", () => {
  it("are the five of the Go twin's design, each ending in a NUL, the three used here among them", () => {
    expect(TAGS.args).toBe("g3deon.approvals.v1.args\x00");
    expect(TAGS.evidence).toBe("g3deon.approvals.v1.evidence\x00");
    expect(TAGS.approval).toBe("g3deon.approvals.v1.approval\x00");
  });

  it("keep one digest from standing for another: the same bytes hash differently under each", () => {
    const doc = `{"a":1}`;
    const asArgs = argsHash(doc);
    const asEvidence = evidenceHash(text(doc));
    expect(asArgs.ok && toHex(asArgs.value)).not.toBe(toHex(asEvidence));
    expect(toHex(sha256(text(TAGS.approval), text(doc)))).not.toBe(toHex(asEvidence));
  });
});

describe("argsHash", () => {
  it("hashes the canonical form, so a reordered member hashes the same and a changed value does not", () => {
    const a = argsHash(`{"b":2,"a":1}`);
    const b = argsHash(` { "a" : 1 , "b" : 2 } `);
    const c = argsHash(`{"a":1,"b":3}`);
    expect(a.ok && b.ok && c.ok).toBe(true);
    if (a.ok && b.ok && c.ok) {
      expect(toHex(a.value)).toBe(toHex(b.value));
      expect(toHex(a.value)).not.toBe(toHex(c.value));
    }
  });

  it("refuses arguments that are not acceptable JSON, as invalid_args", () => {
    for (const [doc, reason] of [
      ["", "Syntax"],
      [`{"a":1.5}`, "Not an integer"],
      [`{"a":null}`, "Null"],
      [`{"a":1,"A":2}`, "Case-colliding name"],
      [`{"a":9007199254740992}`, "Number out of range"],
    ] as const) {
      expect(failure(argsHash(doc))).toBe(
        `91917 The action's arguments are not acceptable JSON reason=${reason}`,
      );
    }
  });

  it("takes at most 256 KiB", () => {
    const fits = `"${"a".repeat(LIMITS.maxArgsBytes - 2)}"`;
    expect(argsHash(fits).ok).toBe(true);
    expect(failure(argsHash(`${fits} `))).toContain("reason=Too long");
  });
});

describe("evidenceHash", () => {
  it("hashes the raw bytes whatever they are, the empty evidence included", () => {
    expect(toHex(evidenceHash(new Uint8Array(0)))).toBe(
      "b78e0205f0b01f86d12aba96671c170cd02cf574da826148c9a856163aca9e9f",
    );
    expect(toHex(evidenceHash(new Uint8Array([0, 1, 2, 255])))).toBe(
      "9bfb3cbf5e5d724c9bd3a23db073bd1ca3566f65cf1c1d4de378de205c0e98ce",
    );
  });
});

describe("statementJson", () => {
  it("is its own canonical form: written directly in RFC 8785 order, nothing to sort or escape", () => {
    const json = statementJson(statement());
    expect(json.ok).toBe(true);
    if (json.ok) {
      const canonical = canonicalize(json.value, 4096);
      expect(canonical.ok && canonical.value).toBe(json.value);
    }
  });

  it("writes every character the text rule allows exactly as it is", () => {
    // Quote and backslash are the only printable ASCII it excludes; the rest need no escape in JSON.
    let printable = "";
    for (let c = 0x21; c <= 0x7e; c++) {
      if (c !== 0x22 && c !== 0x5c) printable += String.fromCharCode(c);
    }
    const json = statementJson(
      statement({
        deployment: printable,
        host: "</script>",
        proposal: "<>&",
        capability: "a/b",
        jobVersion: "~!",
      }),
    );
    expect(json.ok).toBe(true);
    if (json.ok) {
      expect(json.value).toContain(`"deployment":"${printable}"`);
      expect(json.value).toContain(`"host":"</script>"`);
      const canonical = canonicalize(json.value, 4096);
      expect(canonical.ok && canonical.value).toBe(json.value);
    }
  });

  it("round-trips through the strict statement reader", () => {
    const s = statement({
      issuedAt: 0,
      expiresAt: Number.MAX_SAFE_INTEGER,
      nonce: new Uint8Array(64).fill(255),
    });
    const json = statementJson(s);
    const back = json.ok ? parseStatement(json.value) : json;
    expect(back.ok && back.value).toEqual(s);
  });

  it("gives the same bytes however the statement was made, and a challenge of 32 bytes", () => {
    const a = statementBytes(statement());
    const b = statementBytes(statement({ nonce: new Uint8Array(16).fill(3) }));
    expect(a.ok && b.ok && toHex(a.value)).toBe(b.ok ? toHex(b.value) : "");
    const challenge = statementChallenge(statement());
    expect(challenge.ok && challenge.value.length).toBe(32);
  });

  it("commits the challenge to every field: changing any one changes it", () => {
    const base = statementChallenge(statement());
    expect(base.ok).toBe(true);
    const variants = [
      statement({ deployment: "mejia-stage" }),
      statement({ host: "host_02" }),
      statement({ proposal: "p_124" }),
      statement({ capability: "crm.contacts.delete" }),
      statement({ jobVersion: "8" }),
      statement({ argsHash: new Uint8Array(32).fill(9) }),
      statement({ evidenceHash: new Uint8Array(32).fill(9) }),
      statement({ nonce: new Uint8Array(16).fill(9) }),
      statement({ issuedAt: 1764699881 }),
      statement({ expiresAt: 1764700001 }),
    ];
    const seen = new Set<string>([base.ok ? toHex(base.value) : ""]);
    for (const v of variants) {
      const c = statementChallenge(v);
      expect(c.ok).toBe(true);
      if (c.ok) seen.add(toHex(c.value));
    }
    expect(seen.size).toBe(variants.length + 1);
  });

  it("is not changed by editing the arrays it was made from afterwards", () => {
    const s = statement();
    const before = statementJson(s);
    (s.nonce as Uint8Array).fill(0);
    const after = statementJson(s);
    expect(before.ok && after.ok && before.value).not.toBe(after.ok ? after.value : "");
    const again = statementJson(statement());
    expect(before.ok && again.ok && before.value).toBe(again.ok ? again.value : "");
  });
});

describe("a statement the verifier would refuse is refused here, with Go's fault", () => {
  const cases: [string, Parameters<typeof statement>[0], string][] = [
    ["another suite", { suite: "webauthn-es512" }, "91902 The approval suite is not supported"],
    ["no suite", { suite: "" }, "91902 The approval suite is not supported"],
    [
      "an empty deployment",
      { deployment: "" },
      "91916 Invalid call to approvals argument=Statement.Deployment",
    ],
    [
      "a space in a host",
      { host: "a b" },
      "91916 Invalid call to approvals argument=Statement.Host",
    ],
    [
      "a quote in a proposal",
      { proposal: 'a"b' },
      "91916 Invalid call to approvals argument=Statement.Proposal",
    ],
    [
      "a backslash in a capability",
      { capability: "a\\b" },
      "91916 Invalid call to approvals argument=Statement.Capability",
    ],
    [
      "a non-ASCII job version",
      { jobVersion: "v\u00e9" },
      "91916 Invalid call to approvals argument=Statement.JobVersion",
    ],
    [
      "129 bytes of text",
      { host: "x".repeat(129) },
      "91916 Invalid call to approvals argument=Statement.Host",
    ],
    [
      "a zero arguments hash",
      { argsHash: new Uint8Array(32) },
      "91916 Invalid call to approvals argument=Statement.ArgsHash",
    ],
    [
      "a short arguments hash",
      { argsHash: new Uint8Array(31).fill(1) },
      "91916 Invalid call to approvals argument=Statement.ArgsHash",
    ],
    [
      "a zero evidence hash",
      { evidenceHash: new Uint8Array(32) },
      "91916 Invalid call to approvals argument=Statement.EvidenceHash",
    ],
    [
      "a nonce of 15 bytes",
      { nonce: new Uint8Array(15).fill(1) },
      "91916 Invalid call to approvals argument=Statement.Nonce",
    ],
    [
      "a nonce of 65 bytes",
      { nonce: new Uint8Array(65).fill(1) },
      "91916 Invalid call to approvals argument=Statement.Nonce",
    ],
    [
      "a negative issue time",
      { issuedAt: -1 },
      "91916 Invalid call to approvals argument=Statement.IssuedAt",
    ],
    [
      "an issue time of 2^53",
      { issuedAt: 2 ** 53 },
      "91916 Invalid call to approvals argument=Statement.IssuedAt",
    ],
    [
      "a fractional issue time",
      { issuedAt: 1.5 },
      "91916 Invalid call to approvals argument=Statement.IssuedAt",
    ],
    [
      "a NaN expiry",
      { expiresAt: Number.NaN },
      "91916 Invalid call to approvals argument=Statement.ExpiresAt",
    ],
    [
      "an expiry of 2^53",
      { expiresAt: 2 ** 53 },
      "91916 Invalid call to approvals argument=Statement.ExpiresAt",
    ],
    [
      "an expiry equal to the issue time",
      { expiresAt: 1764699880 },
      "91916 Invalid call to approvals argument=Statement.ExpiresAt",
    ],
    [
      "an expiry before the issue time",
      { expiresAt: 1764699000 },
      "91916 Invalid call to approvals argument=Statement.ExpiresAt",
    ],
  ];
  for (const [name, overrides, message] of cases) {
    it(name, () => {
      expect(failure(statementJson(statement(overrides)))).toBe(message);
      expect(failure(statementBytes(statement(overrides)))).toBe(message);
      expect(failure(statementChallenge(statement(overrides)))).toBe(message);
    });
  }

  it("reports the suite before any other field, as Go does", () => {
    expect(failure(statementJson(statement({ suite: "x", host: "" })))).toBe(
      "91902 The approval suite is not supported",
    );
  });

  it("accepts the edges: one byte of text, 128 bytes, a 16 and a 64 byte nonce, time zero, 2^53-1", () => {
    for (const overrides of [
      { deployment: "d", host: "h", proposal: "p", capability: "c", jobVersion: "1" },
      { deployment: "d".repeat(128), host: "h".repeat(128) },
      { nonce: new Uint8Array(16).fill(1) },
      { nonce: new Uint8Array(64).fill(1) },
      { issuedAt: 0, expiresAt: 1 },
      { issuedAt: Number.MAX_SAFE_INTEGER - 1, expiresAt: Number.MAX_SAFE_INTEGER },
    ]) {
      expect(statementJson(statement(overrides)).ok, JSON.stringify(Object.keys(overrides))).toBe(
        true,
      );
    }
  });
});

describe("isValidText", () => {
  it("is 1 to 128 bytes of ASCII 0x21 to 0x7E except quote and backslash", () => {
    expect(isValidText("a")).toBe(true);
    expect(isValidText("~!<>&/")).toBe(true);
    expect(isValidText("x".repeat(128))).toBe(true);
    for (const bad of [
      "",
      "x".repeat(129),
      " ",
      "a b",
      '"',
      "\\",
      "\x00",
      "\x7f",
      "\u00e9",
      "\u{1F600}",
      "\u2028",
      "a\n",
    ]) {
      expect(isValidText(bad), JSON.stringify(bad)).toBe(false);
    }
  });
});

describe("parseStatement", () => {
  const good = (): string => {
    const json = statementJson(statement());
    if (!json.ok) throw new Error("statement");
    return json.value;
  };
  const refusal = (doc: string): string => {
    const got = parseStatement(doc);
    return got.ok ? "ok" : `${got.error.part}/${got.error.reason}`;
  };

  it("reads a statement and nothing but a statement", () => {
    expect(refusal(good())).toBe("ok");
    expect(refusal("[]")).toBe("statement/Not an object");
    expect(refusal("{}")).toBe("statement/Missing member");
    expect(refusal(good().replace('"type":', '"extra":1,"type":'))).toBe(
      "statement/Unknown member",
    );
    expect(refusal(good().replace('"suite"', '"Suite"'))).toBe("statement/Unknown member");
    expect(refusal(good().replace('"host"', '"__proto__"'))).toBe("statement/Unknown member");
    expect(refusal(good().replace(/"type":"[^"]*"/, '"type":"g3deon.approvals.other"'))).toBe(
      "statement/Wrong type",
    );
    expect(refusal(good().replace(/"type":"[^"]*"/, '"type":1'))).toBe("statement/Wrong type");
  });

  it("applies the reader's rules to the document first, with part json", () => {
    expect(refusal(good().replace('"host":"host_01"', '"host":"a","host":"b"'))).toBe(
      "json/Duplicate name",
    );
    expect(refusal(good().replace("1764699880", "1764699880.0"))).toBe("json/Not an integer");
    expect(refusal(`\ufeff${good()}`)).toBe("json/Byte order mark");
  });

  it("holds every field to the statement's rules", () => {
    expect(refusal(good().replace('"host":"host_01"', '"host":"a b"'))).toBe(
      "statement/Invalid text",
    );
    expect(refusal(good().replace('"host":"host_01"', '"host":1'))).toBe("statement/Not a string");
    expect(refusal(good().replace(/"nonce":"[^"]*"/, '"nonce":"AAAA"'))).toBe(
      "statement/Wrong length",
    );
    expect(refusal(good().replace(/"nonce":"[^"]*"/, '"nonce":"AAA="'))).toBe(
      "statement/Invalid base64url",
    );
    expect(
      refusal(good().replace(/"argsHash":"[^"]*"/, `"argsHash":"${b64(new Uint8Array(32))}"`)),
    ).toBe("statement/Zero hash");
    expect(refusal(good().replace("1764699880", "-1"))).toBe("statement/Time out of range");
    expect(refusal(good().replace("1764699880", '"x"'))).toBe("statement/Not an integer");
  });

  it("leaves the suite and the lifetime to the review, as Go's reader does", () => {
    expect(refusal(good().replace("webauthn-es256", "webauthn-es512"))).toBe("ok");
    expect(refusal(good().replace('"expiresAt":1764700000', '"expiresAt":1'))).toBe("ok");
  });

  it("reads at most 4 KiB", () => {
    expect(refusal(`${good()}${" ".repeat(5000)}`)).toBe("json/Too long");
  });
});
