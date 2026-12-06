import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  type ApprovalRequest,
  argsHash,
  type Expectation,
  encodeBase64Url,
  escapeInvisible,
  evidenceHash,
  POLICY,
  resolveLifetimePolicy,
  reviewApproval,
  type Statement,
  statementChallenge,
  statementJson,
  TAGS,
} from "../src/index.js";
import { canonical, parse } from "../src/jcs/index.js";
import { statement, text, toHex } from "./helpers.js";

const NOW = 1764699890;
const ARGS = `{"contactId":"c_42","patch":{"name":"Ana"}}`;
const EVIDENCE = text("the customer's request, as received");
// What the app knows about the action the statement helper makes: the review requires all of it.
const EXPECT = {
  deployment: statement().deployment,
  host: statement().host,
  proposal: statement().proposal,
  capability: statement().capability,
  jobVersion: statement().jobVersion,
} as const;

function must<T>(result: { ok: true; value: T } | { ok: false; error: { message: string } }): T {
  if (!result.ok) throw new Error(result.error.message);
  return result.value;
}

/** What Atta would send for the arguments and evidence above: a statement bound to both. */
function request(
  overrides: Partial<Statement> = {},
  options: Partial<ApprovalRequest> = {},
): ApprovalRequest {
  const s = statement({
    argsHash: must(argsHash(ARGS)),
    evidenceHash: evidenceHash(EVIDENCE),
    ...overrides,
  });
  return {
    statement: must(statementJson(s)),
    args: ARGS,
    evidence: EVIDENCE,
    challenge: must(statementChallenge(s)),
    ...options,
  };
}

function refusal(
  req: ApprovalRequest,
  options: Parameters<typeof reviewApproval>[1] = { now: NOW, expect: EXPECT },
): string {
  const got = reviewApproval(req, options);
  return got.ok ? "ok" : got.error.message;
}

describe("reviewApproval", () => {
  it("accepts what Atta issued for exactly these arguments and this evidence", () => {
    const got = reviewApproval(request(), { now: NOW, expect: EXPECT });
    expect(got.ok).toBe(true);
    if (got.ok) {
      expect(got.value.statement.host).toBe("host_01");
      expect(got.value.lifetimeSeconds).toBe(120);
      expect(got.value.secondsLeft).toBe(110);
      expect(got.value.canonical.args).toBe(`{"contactId":"c_42","patch":{"name":"Ana"}}`);
      // The challenge is the recomputed one, the bytes to give the ceremony.
      expect(toHex(got.value.challenge)).toBe(toHex(must(statementChallenge(got.value.statement))));
    }
  });

  it("takes the challenge as bytes or as its base64url text", () => {
    const req = request();
    const asText = { ...req, challenge: encodeBase64Url(req.challenge as Uint8Array) };
    expect(refusal(asText)).toBe("ok");
    expect(refusal({ ...req, challenge: `${asText.challenge}=` })).toBe(
      "91903 The approval is for another action field=challenge",
    );
    expect(refusal({ ...req, challenge: "not base64url!" })).toBe(
      "91903 The approval is for another action field=challenge",
    );
  });

  it("catches the attack the review exists for: a challenge over other arguments than the ones shown", () => {
    // Atta shows "update a contact's name" and issues a statement over "delete all contacts".
    const evil = statement({
      argsHash: must(argsHash(`{"deleteAll":true}`)),
      evidenceHash: evidenceHash(EVIDENCE),
    });
    const req: ApprovalRequest = {
      statement: must(statementJson(evil)),
      args: ARGS, // what is displayed
      evidence: EVIDENCE,
      challenge: must(statementChallenge(evil)),
    };
    expect(refusal(req)).toBe("91903 The approval is for another action field=argsHash");
  });

  it("catches evidence that is not the evidence the statement commits to", () => {
    expect(refusal(request({}, { evidence: text("something else") }))).toBe(
      "91903 The approval is for another action field=evidenceHash",
    );
    expect(refusal(request({}, { evidence: new Uint8Array(0) }))).toBe(
      "91903 The approval is for another action field=evidenceHash",
    );
  });

  it("catches a challenge that is not the statement's, even when everything shown is right", () => {
    const req = request();
    const other = must(statementChallenge(statement()));
    expect(refusal({ ...req, challenge: other })).toBe(
      "91903 The approval is for another action field=challenge",
    );
    const flipped = new Uint8Array(req.challenge as Uint8Array);
    flipped[31] = (flipped[31] as number) ^ 1;
    expect(refusal({ ...req, challenge: flipped })).toBe(
      "91903 The approval is for another action field=challenge",
    );
  });

  it("shows the arguments' canonical form, the one that was hashed, however they were written", () => {
    const messy = ` { "patch" : {"name":"Ana"} , "contactId":"c_42" } `;
    const got = reviewApproval(request({}, { args: messy }), { now: NOW, expect: EXPECT });
    expect(got.ok && got.value.canonical.args).toBe(ARGS);
  });

  it("refuses arguments that are not acceptable JSON before it reads the statement", () => {
    expect(refusal(request({}, { args: `{"a":1.5}` }))).toBe(
      "91917 The action's arguments are not acceptable JSON reason=Not an integer",
    );
    expect(refusal(request({}, { args: `{"a":null}` }))).toBe(
      "91917 The action's arguments are not acceptable JSON reason=Null",
    );
    expect(refusal(request({}, { args: `{"a":1,"a":2}` }))).toBe(
      "91917 The action's arguments are not acceptable JSON reason=Duplicate name",
    );
  });

  it("refuses a statement that does not parse, and one for another suite", () => {
    expect(refusal(request({}, { statement: "{}" }))).toBe(
      "91901 The approval receipt is malformed part=statement reason=Missing member",
    );
    // statementJson refuses another suite, so the document is made by hand.
    const req = request();
    const doc = (req.statement as string).replace("webauthn-es256", "webauthn-es512");
    expect(refusal({ ...req, statement: doc })).toBe("91902 The approval suite is not supported");
  });

  describe("what the app knows about the action", () => {
    it("holds the statement to each field it is told, in Go's order", () => {
      for (const [field, wrong] of [
        ["deployment", "other-deployment"],
        ["host", "host_99"],
        ["proposal", "p_999"],
        ["capability", "crm.contacts.delete"],
        ["jobVersion", "99"],
      ] as const) {
        expect(refusal(request(), { now: NOW, expect: { ...EXPECT, [field]: wrong } })).toBe(
          `91903 The approval is for another action field=${field}`,
        );
        expect(
          refusal(request(), { now: NOW, expect: { ...EXPECT, [field]: statement()[field] } }),
        ).toBe("ok");
      }
      expect(
        refusal(request(), { now: NOW, expect: { ...EXPECT, host: "x", proposal: "y" } }),
      ).toContain("field=host");
    });

    it("binds the nonce and the times Atta issued, all three or none", () => {
      const s = statement();
      const bound = { nonce: s.nonce, issuedAt: s.issuedAt, expiresAt: s.expiresAt };
      expect(refusal(request(), { now: NOW, expect: { ...EXPECT, ...bound } })).toBe("ok");
      expect(
        refusal(request(), {
          now: NOW,
          expect: { ...EXPECT, ...bound, nonce: new Uint8Array(16).fill(4) },
        }),
      ).toContain("field=nonce");
      expect(
        refusal(request(), {
          now: NOW,
          expect: { ...EXPECT, ...bound, issuedAt: s.issuedAt + 1 },
        }),
      ).toContain("field=issuedAt");
      // A lifetime stretched by days while the nonce and the action stay right.
      expect(
        refusal(request({ expiresAt: s.expiresAt + 86400 }), {
          now: NOW,
          expect: { ...EXPECT, ...bound },
        }),
      ).toContain("field=expiresAt");
      // A binding of some of the three is a call the review refuses, as Go's Verify does.
      for (const [partial, argument] of [
        [{ nonce: s.nonce }, "want.IssuedAt"],
        [{ issuedAt: s.issuedAt }, "want.Nonce"],
        [{ expiresAt: s.expiresAt }, "want.Nonce"],
        [{ nonce: s.nonce, issuedAt: s.issuedAt }, "want.ExpiresAt"],
      ] as const) {
        expect(
          refusal(request(), { now: NOW, expect: { ...EXPECT, ...partial } as Expectation }),
        ).toBe(`91916 Invalid call to approvals argument=${argument}`);
      }
    });
  });

  describe("the lifetime", () => {
    it("refuses a statement whose expiry is not after its issue time, whatever the clock says", () => {
      const req = request();
      const doc = (req.statement as string).replace(
        '"expiresAt":1764700000',
        '"expiresAt":1764699880',
      );
      // The challenge is compared first, so it is the one over these very bytes: statementChallenge
      // refuses a lifetime that is not positive, and the review judges it with the time.
      const challenge = createHash("sha256").update(TAGS.approval).update(doc).digest();
      expect(refusal({ ...req, statement: doc, challenge: new Uint8Array(challenge) })).toBe(
        "91901 The approval receipt is malformed part=statement reason=Lifetime not positive",
      );
    });

    it("refuses an issue time ahead of the clock by more than the skew, and takes exactly the skew", () => {
      const s = statement();
      expect(refusal(request(), { now: s.issuedAt - 30, expect: EXPECT })).toBe("ok");
      expect(refusal(request(), { now: s.issuedAt - 31, expect: EXPECT })).toBe(
        "91905 The approval is not valid yet",
      );
      expect(
        refusal(request(), {
          now: s.issuedAt - 60,
          policy: { clockSkewSeconds: 60 },
          expect: EXPECT,
        }),
      ).toBe("ok");
      expect(refusal(request(), { now: 0, expect: EXPECT })).toBe(
        "91905 The approval is not valid yet",
      );
    });

    it("refuses an expired statement from the second it expires", () => {
      const s = statement();
      expect(refusal(request(), { now: s.expiresAt - 1, expect: EXPECT })).toBe("ok");
      expect(refusal(request(), { now: s.expiresAt, expect: EXPECT })).toBe(
        "91904 The approval has expired",
      );
      expect(refusal(request(), { now: s.expiresAt + 100000, expect: EXPECT })).toBe(
        "91904 The approval has expired",
      );
    });

    it("refuses a lifetime over the maximum, and takes exactly the maximum", () => {
      const s = statement();
      expect(refusal(request({ expiresAt: s.issuedAt + 300 }), { now: NOW, expect: EXPECT })).toBe(
        "ok",
      );
      expect(refusal(request({ expiresAt: s.issuedAt + 301 }), { now: NOW, expect: EXPECT })).toBe(
        "91906 The approval's lifetime is too long",
      );
      expect(
        refusal(request({ expiresAt: s.issuedAt + 900 }), {
          now: NOW,
          expect: EXPECT,
          policy: { maxTtlSeconds: 900 },
        }),
      ).toBe("ok");
      expect(
        refusal(request({ expiresAt: s.issuedAt + 120 }), {
          now: NOW,
          expect: EXPECT,
          policy: { maxTtlSeconds: 60 },
        }),
      ).toBe("91906 The approval's lifetime is too long");
    });

    it("refuses a clock that is not a whole number of seconds", () => {
      for (const now of [Number.NaN, -1, 1.5, Number.POSITIVE_INFINITY, 2 ** 53]) {
        expect(refusal(request(), { now, expect: EXPECT }), String(now)).toBe(
          "91916 Invalid call to approvals argument=now",
        );
      }
    });
  });

  // Decided by the founder on 2026-12-05: the review compares the challenge first, right after the
  // suite, in the spirit of Go 564, so a sender that does not hold the right challenge learns nothing
  // about a guessed action, its binding or its times.
  it("reports the first failure in order: arguments, statement, suite, challenge, fields, time", () => {
    const wrongEverything = request(
      { host: "other", issuedAt: 0, expiresAt: 5 },
      { args: `{"x":1.5}`, challenge: new Uint8Array(32) },
    );
    expect(refusal(wrongEverything)).toContain("91917");
    expect(refusal({ ...wrongEverything, args: ARGS })).toBe(
      "91903 The approval is for another action field=challenge",
    );
    // With the right challenge, the fields come before the time.
    const rightChallenge = request({ host: "other", issuedAt: 0, expiresAt: 5 });
    expect(refusal(rightChallenge)).toContain("field=host");
    expect(
      refusal(request({ issuedAt: 0, expiresAt: 5 }), { now: NOW, expect: { ...EXPECT } }),
    ).toBe("91904 The approval has expired");
  });

  it("compares the challenge before every field, the binding and the time", () => {
    const wrong = { challenge: new Uint8Array(32).fill(9) };
    const s = statement();
    const challengeFirst = (
      req: ApprovalRequest,
      options: Parameters<typeof reviewApproval>[1] = { now: NOW, expect: EXPECT },
    ) =>
      expect(refusal(req, options)).toBe(
        "91903 The approval is for another action field=challenge",
      );
    for (const field of ["deployment", "host", "proposal", "capability", "jobVersion"] as const) {
      challengeFirst(request({}, wrong), { now: NOW, expect: { ...EXPECT, [field]: "other" } });
    }
    challengeFirst(request({}, { ...wrong, args: `{"other":1}` }));
    challengeFirst(request({}, { ...wrong, evidence: text("other") }));
    challengeFirst(request({}, wrong), {
      now: NOW,
      expect: { ...EXPECT, nonce: new Uint8Array(16), issuedAt: 1, expiresAt: 2 },
    });
    challengeFirst(request({}, wrong), { now: s.expiresAt + 1, expect: EXPECT });
    challengeFirst(request({}, wrong), { now: s.issuedAt - 600, expect: EXPECT });
    challengeFirst(request({ expiresAt: s.issuedAt + 900 }, wrong));
    // A lifetime that is not positive is judged with the time, after the challenge.
    const req = request();
    const doc = (req.statement as string).replace(
      '"expiresAt":1764700000',
      '"expiresAt":1764699880',
    );
    challengeFirst({ ...req, statement: doc });
  });

  it("judges the arguments, the statement and the suite before the challenge", () => {
    const wrong = { challenge: new Uint8Array(32).fill(9) };
    expect(refusal(request({}, { ...wrong, args: "{" }))).toContain("91917");
    expect(refusal(request({}, { ...wrong, statement: "{}" }))).toBe(
      "91901 The approval receipt is malformed part=statement reason=Missing member",
    );
    const req = request({}, wrong);
    const doc = (req.statement as string).replace("webauthn-es256", "webauthn-es512");
    expect(refusal({ ...req, statement: doc })).toBe("91902 The approval suite is not supported");
    expect(refusal(req, { now: NOW, expect: { ...EXPECT, host: "" } })).toBe(
      "91916 Invalid call to approvals argument=want.Host",
    );
  });
});

describe("resolveLifetimePolicy", () => {
  it("fills the defaults: 5 minutes and 30 seconds, and 0 takes the default as in Go", () => {
    const expected = { maxTtlSeconds: 300, clockSkewSeconds: 30 };
    for (const policy of [undefined, {}, { maxTtlSeconds: 0, clockSkewSeconds: 0 }]) {
      const got = resolveLifetimePolicy(policy);
      expect(got.ok && got.value).toEqual(expected);
    }
    expect(POLICY.defaultMaxTtlSeconds).toBe(300);
    expect(POLICY.defaultClockSkewSeconds).toBe(30);
  });

  it("refuses a setting out of range, naming it and never its value", () => {
    const cases: [Parameters<typeof resolveLifetimePolicy>[0], string][] = [
      [{ maxTtlSeconds: -1 }, "91915 Invalid approvals setting setting=MaxTTL reason=Negative"],
      [
        { maxTtlSeconds: 9 },
        "91915 Invalid approvals setting setting=MaxTTL reason=Below the minimum",
      ],
      [
        { maxTtlSeconds: 901 },
        "91915 Invalid approvals setting setting=MaxTTL reason=Above the maximum",
      ],
      [{ maxTtlSeconds: 1.5 }, "91915 Invalid approvals setting setting=MaxTTL reason=Invalid"],
      [
        { maxTtlSeconds: Number.NaN },
        "91915 Invalid approvals setting setting=MaxTTL reason=Invalid",
      ],
      [
        { clockSkewSeconds: -1 },
        "91915 Invalid approvals setting setting=ClockSkew reason=Negative",
      ],
      [
        { clockSkewSeconds: 121 },
        "91915 Invalid approvals setting setting=ClockSkew reason=Above the maximum",
      ],
      [
        { clockSkewSeconds: Number.POSITIVE_INFINITY },
        "91915 Invalid approvals setting setting=ClockSkew reason=Invalid",
      ],
    ];
    for (const [policy, message] of cases) {
      const got = resolveLifetimePolicy(policy);
      expect(!got.ok && got.error.message, JSON.stringify(policy)).toBe(message);
    }
  });

  it("takes the bounds themselves", () => {
    for (const policy of [
      { maxTtlSeconds: 10 },
      { maxTtlSeconds: 900 },
      { clockSkewSeconds: 1 },
      { clockSkewSeconds: 120 },
    ]) {
      expect(resolveLifetimePolicy(policy).ok).toBe(true);
    }
  });

  it("refuses a policy the review is given badly, before it reads anything", () => {
    expect(
      refusal(request(), {
        now: NOW,
        policy: { maxTtlSeconds: 5 },
        expect: EXPECT,
      }),
    ).toContain("setting=MaxTTL");
  });
});

describe("what is displayed", () => {
  it("escapes every character a person cannot see, in values and in names, as JSON escapes", () => {
    const tricky: [string, string][] = [
      ["a right-to-left override", "\u202e"],
      ["a left-to-right isolate", "\u2066"],
      ["a zero-width space", "\u200b"],
      ["a zero-width joiner", "\u200d"],
      ["a byte order mark", "\ufeff"],
      ["a soft hyphen", "\u00ad"],
      ["DEL", "\u007f"],
      ["a C1 control", "\u0085"],
      ["a line separator", "\u2028"],
      ["a paragraph separator", "\u2029"],
      ["a no-break space", "\u00a0"],
      ["an ideographic space", "\u3000"],
      ["a private-use character", "\ue000"],
      ["a variation selector", "\ufe0f"],
      ["a Hangul filler", "\u3164"],
      ["a Braille blank", "\u2800"],
      ["a tag character", "\u{e0041}"],
      ["a NUL", "\u0000"],
    ];
    for (const [name, ch] of tricky) {
      const shown = escapeInvisible(`"a${ch}b"`);
      expect(shown, name).not.toContain(ch);
      expect(shown, name).toMatch(/"a(\\u[0-9a-f]{4})+b"/);
    }
  });

  it("leaves what can be seen alone: ASCII, accents, scripts, emoji and the plain space", () => {
    for (const visible of [
      "abc XYZ 019 <>&/",
      "caf\u00e9",
      "\u0416\u4e2d\u6587",
      "\u{1F600}",
      "\u20ac",
    ]) {
      expect(escapeInvisible(visible)).toBe(visible);
    }
  });

  it("escapes what the bidirectional algorithm moves: right-to-left letters and Arabic numbers", () => {
    expect(escapeInvisible("\u05d0")).toBe("\\u05d0");
    expect(escapeInvisible("\u0627\u0660")).toBe("\\u0627\\u0660");
    expect(escapeInvisible("\u{10800}")).toBe("\\ud802\\udc00");
    // A weak character of a right-to-left block (the Extended Arabic-Indic digits, the Arabic percent
    // sign) is escaped with the letters beside it.
    expect(escapeInvisible("\u06f1")).toBe("\\u06f1");
    expect(escapeInvisible("\u066a")).toBe("\\u066a");
  });

  it("escapes the blank that is not a space, and a space the renderer may drop", () => {
    expect(escapeInvisible("a\ufffcb")).toBe("a\\ufffcb");
    expect(escapeInvisible("a b")).toBe("a b");
    expect(escapeInvisible("a  b")).toBe("a\\u0020\\u0020b");
    expect(escapeInvisible('" a"')).toBe('"\\u0020a"');
    expect(escapeInvisible('"a "')).toBe('"a\\u0020"');
    expect(escapeInvisible(" a")).toBe("\\u0020a");
    expect(escapeInvisible("a ")).toBe("a\\u0020");
  });

  it("escapes an unassigned code point", () => {
    expect(escapeInvisible("\u0378")).toBe("\\u0378");
  });

  it("escapes an astral invisible character as the two escapes of its surrogate pair", () => {
    expect(escapeInvisible("\u{e0001}")).toBe("\\udb40\\udc01");
  });

  it("never lets an escape read as the text it stands for: a backslash is shown as the canonical form writes it", () => {
    // A value that is the six characters \u202e, and a value that is the one character U+202E.
    const literal = must(canonicalOf(`"\\\\u202e"`));
    const real = must(canonicalOf(`"\\u202e"`));
    expect(escapeInvisible(literal)).toBe(`"\\\\u202e"`);
    expect(escapeInvisible(real)).toBe(`"\\u202e"`);
    expect(escapeInvisible(literal)).not.toBe(escapeInvisible(real));
  });

  it("shows a document the strict reader reads as the very same value", () => {
    const doc = `{"\\u202e":"x\\u200by","a":["\\u00a0","\\ud83d\\ude00","\\u2028"],"\\u0000":1}`;
    const original = parse(doc, 4096);
    const shown = escapeInvisible(must(canonicalOf(doc)));
    const reread = parse(shown, 4096);
    expect(original.ok && reread.ok).toBe(true);
    if (original.ok && reread.ok) {
      expect(canonical(reread.value)).toBe(canonical(original.value));
    }
  });

  it("is what the review returns for the statement and the arguments", () => {
    const args = `{"note":"pay \\u202eelbaT\\u202c","\\u200b":1}`;
    const s = statement({ argsHash: must(argsHash(args)), evidenceHash: evidenceHash(EVIDENCE) });
    const got = reviewApproval(
      {
        statement: must(statementJson(s)),
        args,
        evidence: EVIDENCE,
        challenge: must(statementChallenge(s)),
      },
      { now: NOW, expect: EXPECT },
    );
    expect(got.ok).toBe(true);
    if (got.ok) {
      expect(got.value.canonical.args).toContain("\u202e");
      expect(got.value.display.args).not.toContain("\u202e");
      expect(got.value.display.args).not.toContain("\u200b");
      expect(got.value.display.args).toContain("\\u202e");
      expect(got.value.display.statement).toBe(got.value.canonical.statement);
    }
  });
});

function canonicalOf(doc: string) {
  const got = parse(doc, 4096);
  return got.ok ? { ok: true as const, value: canonical(got.value) } : got;
}
