// Blind tests of reviewApproval and the lifetime policy, from the README ("The review", "Errors",
// "Security considerations": the clock is the device's) and spec/approvals-doc.go / the design's Verify
// order of checks (the review is documented to follow it).

import { createHash } from "node:crypto";
import {
  type ApprovalReview,
  type ApprovalsErrorKind,
  argsHash,
  type Expectation,
  encodeBase64Url,
  evidenceHash,
  POLICY,
  type Result,
  type ReviewOptions,
  resolveLifetimePolicy,
  reviewApproval,
  type Statement,
  SUITE_WEBAUTHN_ES256,
  statementChallenge,
  statementJson,
  TAGS,
} from "@g3deon/approvals";
import { canonicalize } from "@g3deon/approvals/jcs";
import { describe, expect, it } from "vitest";

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const T = 1764699880;
const ARGS = `{"patch":{"name":"Ana"},"contactId":"c_42"}`;
const ARGS_CANON = `{"contactId":"c_42","patch":{"name":"Ana"}}`;
const EVIDENCE = enc("the customer's request, as received");
const NONCE = new Uint8Array(16).fill(7);
// What the app knows about the action: required by the review, and equal to what `issue` makes.
const EXPECT = {
  deployment: "mejia-prod",
  host: "host_01",
  proposal: "p_123",
  capability: "crm.contacts.update",
  jobVersion: "7",
} as const;

function must<T>(r: Result<T>): T {
  if (!r.ok) throw new Error(`unexpected refusal: ${r.error.message}`);
  return r.value;
}

interface Want {
  code: number;
  kind: ApprovalsErrorKind;
  part?: string;
  reason?: string;
  field?: string;
  argument?: string;
  setting?: string;
  message?: string;
}
function refused<T>(r: Result<T>, want: Want, label = ""): void {
  expect(r.ok, `${label} expected ${JSON.stringify(want)}`).toBe(false);
  if (r.ok) return;
  const e = r.error;
  expect(e.code, label).toBe(want.code);
  expect(e.kind, label).toBe(want.kind);
  if (want.part !== undefined) expect(e.part, label).toBe(want.part);
  if (want.reason !== undefined) expect(e.reason, label).toBe(want.reason);
  if (want.field !== undefined) expect(e.field, label).toBe(want.field);
  if (want.argument !== undefined) expect(e.argument, label).toBe(want.argument);
  if (want.setting !== undefined) expect(e.setting, label).toBe(want.setting);
  if (want.message !== undefined) expect(e.message, label).toBe(want.message);
}

function swap(text: string, from: string, to: string): string {
  expect(text.includes(from), `"${from}" not found`).toBe(true);
  return text.replace(from, to);
}

function statementWith(over: Partial<Statement> = {}): Statement {
  return {
    suite: SUITE_WEBAUTHN_ES256,
    deployment: "mejia-prod",
    host: "host_01",
    proposal: "p_123",
    capability: "crm.contacts.update",
    argsHash: must(argsHash(ARGS)),
    evidenceHash: evidenceHash(EVIDENCE),
    jobVersion: "7",
    nonce: NONCE,
    issuedAt: T,
    expiresAt: T + 120,
    ...over,
  };
}

interface Issued {
  statement: Statement;
  doc: string;
  challenge: Uint8Array;
}
function issue(over: Partial<Statement> = {}): Issued {
  const statement = statementWith(over);
  return {
    statement,
    doc: must(statementJson(statement)),
    challenge: must(statementChallenge(statement)),
  };
}

function review(
  issued: { doc: string; challenge: Uint8Array | string },
  options: ReviewOptions,
  args: string | Uint8Array = ARGS,
  evidence: Uint8Array = EVIDENCE,
): Result<ApprovalReview> {
  return reviewApproval(
    { statement: issued.doc, args, evidence, challenge: issued.challenge },
    options,
  );
}

const mismatch = (field: string): Want => ({
  code: 91903,
  kind: "mismatch",
  field,
  message: `91903 The approval is for another action field=${field}`,
});

describe("blind: reviewApproval \u2014 what passes and what it gives (README 'The review')", () => {
  it("blind: an honest approval passes and the review gives the statement, challenge, canonical texts and times", () => {
    const i = issue();
    const r = must(
      review(i, {
        now: T + 10,
        expect: EXPECT,
      }),
    );
    expect(Array.from(r.challenge)).toEqual(Array.from(i.challenge));
    expect(r.canonical.statement).toBe(i.doc);
    expect(r.canonical.args).toBe(ARGS_CANON);
    expect(r.display.args).toBe(ARGS_CANON);
    expect(r.display.statement).toBe(i.doc);
    expect(r.lifetimeSeconds).toBe(120);
    expect(r.secondsLeft).toBe(110);
    expect(r.statement.host).toBe("host_01");
    expect(Array.from(r.statement.argsHash)).toEqual(Array.from(i.statement.argsHash));
    // The arguments may be bytes too, and in any spelling of the same value.
    expect(review(i, { now: T + 10, expect: EXPECT }, enc(ARGS)).ok).toBe(true);
    expect(
      review(
        i,
        { now: T + 10, expect: EXPECT },
        ` { "contactId" : "c_\\u0034\\u0032" , "patch" : {"name":"Ana"} } `,
      ).ok,
    ).toBe(true);
  });

  it("blind: the challenge may be its canonical base64url text; a non-canonical spelling is refused", () => {
    const i = issue();
    const text = encodeBase64Url(i.challenge);
    expect(review({ doc: i.doc, challenge: text }, { now: T + 10, expect: EXPECT }).ok).toBe(true);
    // ambiguity: the README does not name the fault for a challenge text that is not canonical
    // base64url; the stricter reading is that it is refused (whatever its kind), never decoded leniently.
    expect(review({ doc: i.doc, challenge: `${text}=` }, { now: T + 10, expect: EXPECT }).ok).toBe(
      false,
    );
    expect(review({ doc: i.doc, challenge: ` ${text}` }, { now: T + 10, expect: EXPECT }).ok).toBe(
      false,
    );
    expect(
      review({ doc: i.doc, challenge: text.slice(0, -1) }, { now: T + 10, expect: EXPECT }).ok,
    ).toBe(false);
  });
});

describe("blind: reviewApproval \u2014 what does not match is refused (README checks 5 and 7)", () => {
  it("blind: other arguments than the statement's are mismatch field=argsHash, with the Go message", () => {
    const i = issue();
    refused(review(i, { now: T + 10, expect: EXPECT }, `{"deleteAll":true}`), mismatch("argsHash"));
    refused(
      review(i, { now: T + 10, expect: EXPECT }, `{"contactId":"c_42","patch":{"name":"Ana "}}`),
      mismatch("argsHash"),
    );
    refused(
      review(
        i,
        { now: T + 10, expect: EXPECT },
        `{"contactId":"c_42","patch":{"name":"Ana"},"x":1}`,
      ),
      mismatch("argsHash"),
    );
  });

  it("blind: other evidence is mismatch field=evidenceHash", () => {
    const i = issue();
    refused(
      review(i, { now: T + 10, expect: EXPECT }, ARGS, enc("the customer's request, as received ")),
      mismatch("evidenceHash"),
    );
    refused(
      review(i, { now: T + 10, expect: EXPECT }, ARGS, new Uint8Array(0)),
      mismatch("evidenceHash"),
    );
  });

  it("blind: a received challenge that differs in one bit is mismatch field=challenge", () => {
    const i = issue();
    const bad = new Uint8Array(i.challenge);
    bad[31] = (bad[31] ?? 0) ^ 1;
    refused(
      review({ doc: i.doc, challenge: bad }, { now: T + 10, expect: EXPECT }),
      mismatch("challenge"),
    );
    // The challenge of another, valid statement does not pass either.
    refused(
      review(
        { doc: i.doc, challenge: issue({ proposal: "p_124" }).challenge },
        { now: T + 10, expect: EXPECT },
      ),
      mismatch("challenge"),
    );
  });

  it("blind: expect binds every member of the action, and the binding when it is set", () => {
    const i = issue();
    const binding = { nonce: NONCE, issuedAt: T, expiresAt: T + 120 };
    expect(review(i, { now: T + 10, expect: { ...EXPECT, ...binding } }).ok).toBe(true);
    expect(review(i, { now: T + 10, expect: EXPECT }).ok).toBe(true);
    refused(
      review(i, { now: T + 10, expect: { ...EXPECT, deployment: "mejia-test" } }),
      mismatch("deployment"),
    );
    refused(review(i, { now: T + 10, expect: { ...EXPECT, host: "host_02" } }), mismatch("host"));
    refused(
      review(i, { now: T + 10, expect: { ...EXPECT, proposal: "p_124" } }),
      mismatch("proposal"),
    );
    refused(
      review(i, { now: T + 10, expect: { ...EXPECT, capability: "crm.contacts.delete" } }),
      mismatch("capability"),
    );
    refused(
      review(i, { now: T + 10, expect: { ...EXPECT, jobVersion: "8" } }),
      mismatch("jobVersion"),
    );
    refused(
      review(i, {
        now: T + 10,
        expect: { ...EXPECT, ...binding, nonce: new Uint8Array(16).fill(8) },
      }),
      mismatch("nonce"),
    );
    refused(
      review(i, { now: T + 10, expect: { ...EXPECT, ...binding, issuedAt: T + 1 } }),
      mismatch("issuedAt"),
    );
    refused(
      review(i, { now: T + 10, expect: { ...EXPECT, ...binding, expiresAt: T + 119 } }),
      mismatch("expiresAt"),
    );
    // Expectations are exact text: no case folding, no trimming.
    refused(review(i, { now: T + 10, expect: { ...EXPECT, host: "HOST_01" } }), mismatch("host"));
  });

  it("blind: fields are compared in the documented order: deployment, host, proposal, capability, jobVersion, argsHash, evidenceHash, nonce", () => {
    const i = issue();
    const other = `{"deleteAll":true}`;
    refused(
      review(i, { now: T + 10, expect: { ...EXPECT, deployment: "x", host: "y" } }),
      mismatch("deployment"),
    );
    refused(
      review(i, { now: T + 10, expect: { ...EXPECT, host: "y", proposal: "z" } }),
      mismatch("host"),
    );
    refused(
      review(i, { now: T + 10, expect: { ...EXPECT, proposal: "z", capability: "c" } }),
      mismatch("proposal"),
    );
    refused(
      review(i, { now: T + 10, expect: { ...EXPECT, capability: "c", jobVersion: "9" } }),
      mismatch("capability"),
    );
    refused(
      review(i, { now: T + 10, expect: { ...EXPECT, jobVersion: "9" } }, other),
      mismatch("jobVersion"),
    );
    refused(
      review(i, { now: T + 10, expect: EXPECT }, other, enc("other evidence")),
      mismatch("argsHash"),
    );
    const wrongNonce = { nonce: new Uint8Array(16).fill(8), issuedAt: T, expiresAt: T + 120 };
    refused(
      review(i, { now: T + 10, expect: { ...EXPECT, ...wrongNonce } }, ARGS, enc("other evidence")),
      mismatch("evidenceHash"),
    );
  });

  it("blind: a partial Atta binding (a nonce without its times) is refused, not half-checked", () => {
    // The Go verifier refuses a partial binding of nonce/issuedAt/expiresAt as invalid_call, naming
    // the first unset one in that order: a nonce bound without the times accepts a lifetime moved.
    const i = issue();
    const argument = (partial: object) => {
      const r = review(i, { now: T + 10, expect: { ...EXPECT, ...partial } as Expectation });
      expect(r.ok, JSON.stringify(Object.keys(partial))).toBe(false);
      if (r.ok) return undefined;
      expect(r.error.kind).toBe("invalid_call");
      return r.error.argument;
    };
    expect(argument({ nonce: NONCE })).toBe("want.IssuedAt");
    expect(argument({ issuedAt: T })).toBe("want.Nonce");
    expect(argument({ nonce: NONCE, issuedAt: T })).toBe("want.ExpiresAt");
    expect(argument({ expiresAt: T + 120 })).toBe("want.Nonce");
    expect(argument({ issuedAt: T, expiresAt: T + 120 })).toBe("want.Nonce");
  });

  it("blind: an expectation that leaves out, nulls or misspells a member of the action is refused", () => {
    // A statement for another capability, host and deployment must never pass because the app's
    // expectation was incomplete: each of these is invalid_call, not an accepted approval.
    const i = issue();
    const argument = (expectation: unknown) => {
      const r = review(i, { now: T + 10, expect: expectation as Expectation });
      expect(r.ok, JSON.stringify(expectation)).toBe(false);
      if (r.ok) return undefined;
      expect(r.error.kind).toBe("invalid_call");
      return r.error.argument;
    };
    expect(argument(undefined)).toBe("expect");
    expect(argument(null)).toBe("expect");
    expect(argument("host_01")).toBe("expect");
    expect(argument({})).toBe("want.Deployment");
    const { deployment, host, proposal, capability, jobVersion, ...rest } = EXPECT;
    expect(argument({ ...rest, host, proposal, capability, jobVersion })).toBe("want.Deployment");
    expect(argument({ ...rest, deployment, proposal, capability, jobVersion })).toBe("want.Host");
    expect(argument({ ...rest, deployment, host, capability, jobVersion })).toBe("want.Proposal");
    expect(argument({ ...rest, deployment, host, proposal, jobVersion })).toBe("want.Capability");
    expect(argument({ ...rest, deployment, host, proposal, capability })).toBe("want.JobVersion");
    // Misspelt, empty, null and not a string.
    expect(argument({ ...EXPECT, capability: undefined, capabilty: "crm.contacts.update" })).toBe(
      "expect",
    );
    expect(argument({ ...EXPECT, host: "" })).toBe("want.Host");
    expect(argument({ ...EXPECT, host: null })).toBe("want.Host");
    expect(argument({ ...EXPECT, proposal: 5 })).toBe("want.Proposal");
    expect(argument({ ...EXPECT, capability: "crm contacts" })).toBe("want.Capability");
    // A nonce that is not bytes, times that are not whole numbers.
    const binding = { nonce: NONCE, issuedAt: T, expiresAt: T + 120 };
    expect(argument({ ...EXPECT, ...binding, nonce: "AAAA" })).toBe("want.Nonce");
    expect(argument({ ...EXPECT, ...binding, nonce: new ArrayBuffer(16) })).toBe("want.Nonce");
    expect(argument({ ...EXPECT, ...binding, issuedAt: "1" })).toBe("want.IssuedAt");
    expect(argument({ ...EXPECT, ...binding, expiresAt: 1.5 })).toBe("want.ExpiresAt");
  });

  it("blind: the statement of another host, capability and deployment is not accepted for want", () => {
    // The reviewer's reproduction: a crm.contacts.delete for another host and deployment, with the
    // app's expectation naming the action it opened.
    const other = issue({
      deployment: "other-prod",
      host: "host_99",
      capability: "crm.contacts.delete",
    });
    refused(review(other, { now: T + 10, expect: EXPECT }), mismatch("deployment"));
    refused(
      review(other, { now: T + 10, expect: { ...EXPECT, deployment: "other-prod" } }),
      mismatch("host"),
    );
  });
});

describe("blind: reviewApproval \u2014 the order of the checks (README checks 1 to 7)", () => {
  it("blind: unsupported suite is reported after arguments and parsing, before any field mismatch", () => {
    const i = issue();
    const doc = swap(i.doc, `"suite":"webauthn-es256"`, `"suite":"webauthn-es384"`);
    refused(
      review(
        { doc, challenge: i.challenge },
        { now: T + 10, expect: { ...EXPECT, host: "host_02" } },
      ),
      {
        code: 91902,
        kind: "unsupported_suite",
        message: "91902 The approval suite is not supported",
      },
    );
    // Arguments come first.
    refused(
      review({ doc, challenge: i.challenge }, { now: T + 10, expect: EXPECT }, `{"a":null}`),
      {
        code: 91917,
        kind: "invalid_args",
        reason: "Null",
      },
    );
  });

  it("blind: a bad policy or clock comes first, then the arguments, then the statement", () => {
    const i = issue();
    refused(
      review(
        { doc: "not json", challenge: i.challenge },
        { now: T, policy: { maxTtlSeconds: 5 }, expect: EXPECT },
        `{"a":null}`,
      ),
      {
        code: 91915,
        kind: "invalid_config",
        setting: "MaxTTL",
      },
    );
    for (const now of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      refused(
        review({ doc: "not json", challenge: i.challenge }, { now, expect: EXPECT }, `{"a":null}`),
        {
          code: 91916,
          kind: "invalid_call",
          argument: "now",
        },
        `now=${now}`,
      );
    }
    refused(
      review({ doc: "not json", challenge: i.challenge }, { now: T, expect: EXPECT }, `{"a":null}`),
      {
        code: 91917,
        kind: "invalid_args",
        reason: "Null",
        message: "91917 The action's arguments are not acceptable JSON reason=Null",
      },
    );
    refused(review({ doc: "not json", challenge: i.challenge }, { now: T, expect: EXPECT }, ""), {
      code: 91917,
      kind: "invalid_args",
    });
    refused(review({ doc: "{}", challenge: i.challenge }, { now: T, expect: EXPECT }), {
      code: 91901,
      kind: "malformed",
      part: "statement",
      reason: "Missing member",
    });
    refused(review({ doc: `\ufeff${i.doc}`, challenge: i.challenge }, { now: T, expect: EXPECT }), {
      code: 91901,
      kind: "malformed",
      part: "json",
      reason: "Byte order mark",
    });
    refused(
      review({ doc: i.doc + " ".repeat(5000), challenge: i.challenge }, { now: T, expect: EXPECT }),
      {
        code: 91901,
        kind: "malformed",
        part: "json",
        reason: "Too long",
      },
    );
  });

  // Changed by the founder's decision of 2026-12-05 (the review compares the challenge first): the
  // challenge is compared right after the suite, before every field and the time.
  it("blind: the challenge is compared before field mismatches and time failures", () => {
    const i = issue();
    const badChallenge = new Uint8Array(32).fill(1);
    refused(
      review({ doc: i.doc, challenge: badChallenge }, { now: T + 120, expect: EXPECT }),
      mismatch("challenge"),
    );
    refused(
      review(
        { doc: i.doc, challenge: badChallenge },
        { now: T + 10, expect: { ...EXPECT, host: "host_02" } },
      ),
      mismatch("challenge"),
    );
    refused(review(i, { now: T + 120, expect: EXPECT }), { code: 91904, kind: "expired" });
    refused(
      review(i, { now: T + 120, expect: EXPECT }, `{"deleteAll":true}`),
      mismatch("argsHash"),
    );
    // Within the time step: not yet valid, then expired, then the lifetime.
    const long = issue({ expiresAt: T + 301 });
    refused(review(long, { now: T - 31, expect: EXPECT }), { code: 91905, kind: "not_yet_valid" });
    refused(review(long, { now: T + 301, expect: EXPECT }), { code: 91904, kind: "expired" });
    refused(review(long, { now: T, expect: EXPECT }), { code: 91906, kind: "ttl_too_long" });
  });

  it("blind: expiresAt not after issuedAt is malformed, after the challenge is compared", () => {
    const i = issue();
    // The challenge over the edited bytes: SHA-256(tag || statement bytes), as the README gives it.
    const over = (doc: string): Uint8Array =>
      new Uint8Array(createHash("sha256").update(TAGS.approval).update(doc).digest());
    const same = swap(i.doc, `"expiresAt":${T + 120}`, `"expiresAt":${T}`);
    refused(review({ doc: same, challenge: over(same) }, { now: T - 5, expect: EXPECT }), {
      code: 91901,
      kind: "malformed",
    });
    const before = swap(i.doc, `"expiresAt":${T + 120}`, `"expiresAt":${T - 1}`);
    refused(review({ doc: before, challenge: over(before) }, { now: T - 5, expect: EXPECT }), {
      code: 91901,
      kind: "malformed",
    });
    // With the challenge of the statement before the edit, the challenge is what is refused.
    refused(
      review({ doc: same, challenge: i.challenge }, { now: T - 5, expect: EXPECT }),
      mismatch("challenge"),
    );
  });
});

describe("blind: reviewApproval \u2014 lifetime boundaries (README: MaxTTL 10 s to 15 min, default 5 min; skew 0 to 2 min, default 30 s)", () => {
  it("blind: issuedAt up to now + skew passes, one second more is not_yet_valid (default, 0 = default, 120)", () => {
    const i = issue();
    const nyv: Want = {
      code: 91905,
      kind: "not_yet_valid",
      message: "91905 The approval is not valid yet",
    };
    expect(review(i, { now: T - 30, expect: EXPECT }).ok).toBe(true);
    refused(review(i, { now: T - 31, expect: EXPECT }), nyv);
    expect(review(i, { now: T - 30, policy: { clockSkewSeconds: 0 }, expect: EXPECT }).ok).toBe(
      true,
    );
    refused(review(i, { now: T - 31, policy: { clockSkewSeconds: 0 }, expect: EXPECT }), nyv);
    expect(review(i, { now: T - 120, policy: { clockSkewSeconds: 120 }, expect: EXPECT }).ok).toBe(
      true,
    );
    refused(review(i, { now: T - 121, policy: { clockSkewSeconds: 120 }, expect: EXPECT }), nyv);
    expect(review(i, { now: T - 1, policy: { clockSkewSeconds: 1 }, expect: EXPECT }).ok).toBe(
      true,
    );
    refused(review(i, { now: T - 2, policy: { clockSkewSeconds: 1 }, expect: EXPECT }), nyv);
  });

  it("blind: now = expiresAt \u2212 1 passes with one second left; now = expiresAt is expired", () => {
    const i = issue();
    const last = must(review(i, { now: T + 119, expect: EXPECT }));
    expect(last.secondsLeft).toBe(1);
    refused(review(i, { now: T + 120, expect: EXPECT }), {
      code: 91904,
      kind: "expired",
      message: "91904 The approval has expired",
    });
    refused(review(i, { now: T + 100000, expect: EXPECT }), { code: 91904, kind: "expired" });
  });

  it("blind: a lifetime at the maximum passes and one second more is ttl_too_long (300 default, 10, 900)", () => {
    const ttl: Want = {
      code: 91906,
      kind: "ttl_too_long",
      message: "91906 The approval's lifetime is too long",
    };
    expect(
      must(review(issue({ expiresAt: T + 300 }), { now: T, expect: EXPECT })).lifetimeSeconds,
    ).toBe(300);
    refused(review(issue({ expiresAt: T + 301 }), { now: T, expect: EXPECT }), ttl);
    expect(
      review(issue({ expiresAt: T + 300 }), {
        now: T,
        policy: { maxTtlSeconds: 0 },
        expect: EXPECT,
      }).ok,
    ).toBe(true);
    refused(
      review(issue({ expiresAt: T + 301 }), {
        now: T,
        policy: { maxTtlSeconds: 0 },
        expect: EXPECT,
      }),
      ttl,
    );
    expect(
      review(issue({ expiresAt: T + 10 }), {
        now: T,
        policy: { maxTtlSeconds: 10 },
        expect: EXPECT,
      }).ok,
    ).toBe(true);
    refused(
      review(issue({ expiresAt: T + 11 }), {
        now: T,
        policy: { maxTtlSeconds: 10 },
        expect: EXPECT,
      }),
      ttl,
    );
    expect(
      review(issue({ expiresAt: T + 900 }), {
        now: T,
        policy: { maxTtlSeconds: 900 },
        expect: EXPECT,
      }).ok,
    ).toBe(true);
    refused(
      review(issue({ expiresAt: T + 901 }), {
        now: T,
        policy: { maxTtlSeconds: 900 },
        expect: EXPECT,
      }),
      ttl,
    );
    // Times at the ends of the range do not overflow into acceptance.
    refused(
      review(issue({ issuedAt: 0, expiresAt: 9007199254740991 }), { now: 1, expect: EXPECT }),
      ttl,
    );
  });

  it("blind: resolveLifetimePolicy fills the defaults and refuses out-of-range settings with setting and reason", () => {
    expect(POLICY.defaultMaxTtlSeconds).toBe(300);
    expect(POLICY.minMaxTtlSeconds).toBe(10);
    expect(POLICY.maxMaxTtlSeconds).toBe(900);
    expect(POLICY.defaultClockSkewSeconds).toBe(30);
    expect(POLICY.maxClockSkewSeconds).toBe(120);
    expect(must(resolveLifetimePolicy())).toEqual({ maxTtlSeconds: 300, clockSkewSeconds: 30 });
    expect(must(resolveLifetimePolicy({}))).toEqual({ maxTtlSeconds: 300, clockSkewSeconds: 30 });
    expect(must(resolveLifetimePolicy({ maxTtlSeconds: 0, clockSkewSeconds: 0 }))).toEqual({
      maxTtlSeconds: 300,
      clockSkewSeconds: 30,
    });
    expect(must(resolveLifetimePolicy({ maxTtlSeconds: 10, clockSkewSeconds: 120 }))).toEqual({
      maxTtlSeconds: 10,
      clockSkewSeconds: 120,
    });
    expect(must(resolveLifetimePolicy({ maxTtlSeconds: 900, clockSkewSeconds: 1 }))).toEqual({
      maxTtlSeconds: 900,
      clockSkewSeconds: 1,
    });
    const cfg = (setting: string, reason: string): Want => ({
      code: 91915,
      kind: "invalid_config",
      setting,
      reason,
      message: `91915 Invalid approvals setting setting=${setting} reason=${reason}`,
    });
    refused(resolveLifetimePolicy({ maxTtlSeconds: 9 }), cfg("MaxTTL", "Below the minimum"));
    refused(resolveLifetimePolicy({ maxTtlSeconds: 901 }), cfg("MaxTTL", "Above the maximum"));
    refused(resolveLifetimePolicy({ maxTtlSeconds: -1 }), cfg("MaxTTL", "Negative"));
    refused(
      resolveLifetimePolicy({ clockSkewSeconds: 121 }),
      cfg("ClockSkew", "Above the maximum"),
    );
    refused(resolveLifetimePolicy({ clockSkewSeconds: -1 }), cfg("ClockSkew", "Negative"));
    for (const bad of [1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      refused(
        resolveLifetimePolicy({ maxTtlSeconds: bad }),
        { code: 91915, kind: "invalid_config", setting: "MaxTTL" },
        `maxTtl ${bad}`,
      );
      refused(
        resolveLifetimePolicy({ clockSkewSeconds: bad }),
        { code: 91915, kind: "invalid_config", setting: "ClockSkew" },
        `skew ${bad}`,
      );
    }
  });
});

describe("blind: reviewApproval \u2014 what it computes it computes itself", () => {
  it("blind: the review's challenge and canonical arguments are recomputed, equal to an independent canonicalize", () => {
    const args = ` {"z":[3,2,1],"a":{"\\u0062":"\\u00e9"}} `;
    const canon = must(canonicalize(args, 1 << 16));
    const i = issue({ argsHash: must(argsHash(args)) });
    const r = must(review(i, { now: T, expect: EXPECT }, args));
    expect(r.canonical.args).toBe(canon);
    expect(canon).toBe(`{"a":{"b":"\u00e9"},"z":[3,2,1]}`);
    expect(Array.from(r.challenge)).toEqual(Array.from(must(statementChallenge(r.statement))));
    // A respelled statement document is still one statement: same canonical text, same challenge.
    const respelled = ` ${swap(i.doc, `"host":"host_01"`, `"host" : "host\\u005f01"`)}\n`;
    const r2 = must(
      review({ doc: respelled, challenge: i.challenge }, { now: T, expect: EXPECT }, args),
    );
    expect(r2.canonical.statement).toBe(i.doc);
  });
});
