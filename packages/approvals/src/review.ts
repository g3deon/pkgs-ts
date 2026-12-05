import { decodeBase64Url, equalBytes } from "./bytes.js";
import { escapeInvisible } from "./display.js";
import { fail, ok, type Result } from "./errors.js";
import { canonicalizeArgs, type JsonDocument } from "./jcs/index.js";
import {
  argsDigest,
  evidenceHash,
  isValidText,
  LIMITS,
  parseStatement,
  type Statement,
  SUITE_WEBAUTHN_ES256,
  statementChallenge,
  statementJson,
} from "./statement.js";

/**
 * The bounds of the lifetime a statement may have, the Go verifier's own (Config.MaxTTL and
 * Config.ClockSkew), in whole seconds. The app applies them to what it is about to have signed, so a
 * statement the server would refuse as too long, not yet valid or expired never reaches a passkey.
 */
export const POLICY = {
  defaultMaxTtlSeconds: 5 * 60,
  /** Under this no person can read a statement and touch a passkey in time. */
  minMaxTtlSeconds: 10,
  maxMaxTtlSeconds: 15 * 60,
  defaultClockSkewSeconds: 30,
  maxClockSkewSeconds: 2 * 60,
} as const;

export interface LifetimePolicy {
  /**
   * The longest lifetime (`expiresAt - issuedAt`) a statement may have: 10 seconds to 15 minutes.
   * Left out or 0 it is 5 minutes, as in the Go twin, where zero cannot be told from unset.
   */
  readonly maxTtlSeconds?: number | undefined;
  /**
   * How far `issuedAt` may be ahead of the device's clock: 0 to 2 minutes. Left out or 0 it is 30
   * seconds.
   */
  readonly clockSkewSeconds?: number | undefined;
}

export interface ResolvedLifetimePolicy {
  readonly maxTtlSeconds: number;
  readonly clockSkewSeconds: number;
}

function invalidSetting(setting: string, reason: string): Result<never> {
  return fail("invalid_config", { setting, reason });
}

/**
 * Fills the defaults and refuses a setting out of range with `invalid_config`, whose pairs name the
 * setting (MaxTTL, ClockSkew) and a reason ("Invalid", "Negative", "Below the minimum", "Above the
 * maximum"), never its value.
 */
export function resolveLifetimePolicy(policy: LifetimePolicy = {}): Result<ResolvedLifetimePolicy> {
  const maxTtl = policy.maxTtlSeconds === 0 ? undefined : policy.maxTtlSeconds;
  const skew = policy.clockSkewSeconds === 0 ? undefined : policy.clockSkewSeconds;
  for (const [setting, value] of [
    ["MaxTTL", maxTtl],
    ["ClockSkew", skew],
  ] as const) {
    if (value !== undefined && !Number.isSafeInteger(value)) {
      return invalidSetting(setting, "Invalid");
    }
  }
  const ttl = maxTtl ?? POLICY.defaultMaxTtlSeconds;
  const clockSkew = skew ?? POLICY.defaultClockSkewSeconds;
  if (ttl < 0) return invalidSetting("MaxTTL", "Negative");
  if (ttl < POLICY.minMaxTtlSeconds) return invalidSetting("MaxTTL", "Below the minimum");
  if (ttl > POLICY.maxMaxTtlSeconds) return invalidSetting("MaxTTL", "Above the maximum");
  if (clockSkew < 0) return invalidSetting("ClockSkew", "Negative");
  if (clockSkew > POLICY.maxClockSkewSeconds)
    return invalidSetting("ClockSkew", "Above the maximum");
  return ok({ maxTtlSeconds: ttl, clockSkewSeconds: clockSkew });
}

/** What the app received from Atta to put in front of the person. */
export interface ApprovalRequest {
  /** The statement document Atta issued. */
  readonly statement: JsonDocument;
  /**
   * The action's arguments exactly as the executor will receive them. The review shows them in
   * canonical form and hashes that same form.
   */
  readonly args: JsonDocument;
  /** The evidence's raw bytes, whatever they are: what is hashed is what the app holds, not a description of it. */
  readonly evidence: Uint8Array;
  /** The challenge Atta says the passkey will sign: raw bytes, or their base64url text. */
  readonly challenge: Uint8Array | string;
}

/** What every expectation names: the action the person opened, from the app's own records. */
export interface ExpectedAction {
  /** The deployment this app belongs to. */
  readonly deployment: string;
  readonly host: string;
  readonly proposal: string;
  readonly capability: string;
  readonly jobVersion: string;
}

/**
 * Atta's binding of one issued statement: its nonce and its times, all three or none, as in Go's
 * `Expected`. A nonce bound without the times accepts a statement whose lifetime was moved.
 */
export type ExpectedBinding =
  | {
      readonly nonce: Uint8Array;
      readonly issuedAt: number;
      readonly expiresAt: number;
    }
  | {
      readonly nonce?: undefined;
      readonly issuedAt?: undefined;
      readonly expiresAt?: undefined;
    };

/**
 * What the app itself knows about the action, never taken from the request, and required: a
 * statement for another deployment, host, proposal, capability or job version than the one the
 * person opened is refused, not shown, and an expectation that leaves one out (or spells it wrong)
 * is a call the review refuses (`invalid_call`), not a licence to accept any. The binding is all or
 * none, as Go's `Expected` has it.
 */
export type Expectation = ExpectedAction & ExpectedBinding;

export interface ReviewOptions {
  /** The device's clock in whole Unix seconds: `Math.floor(Date.now() / 1000)`. Never a value from the request. */
  readonly now: number;
  readonly policy?: LifetimePolicy | undefined;
  /** What the app knows about the action; required, see {@link Expectation}. */
  readonly expect: Expectation;
}

/** An approval that passed every check the app can make before a passkey is asked to sign. */
export interface ApprovalReview {
  readonly statement: Statement;
  /**
   * The challenge, recomputed here from the statement: the bytes to give `navigator.credentials.get`
   * as `publicKey.challenge`, and the same bytes Atta said it issued.
   */
  readonly challenge: Uint8Array;
  /** The exact texts the digests are made over (UTF-8 of each), for a person who wants the raw document. */
  readonly canonical: { readonly statement: string; readonly args: string };
  /**
   * The same two documents with every character that cannot be seen escaped (see
   * {@link escapeInvisible}): what to put on screen. Each parses, with the strict reader, to the same
   * value as its canonical text.
   */
  readonly display: { readonly statement: string; readonly args: string };
  /** `expiresAt - issuedAt`. */
  readonly lifetimeSeconds: number;
  /** `expiresAt - now`: how long the person has. */
  readonly secondsLeft: number;
}

const EXPECTATION_MEMBERS: readonly string[] = [
  "deployment",
  "host",
  "proposal",
  "capability",
  "jobVersion",
  "nonce",
  "issuedAt",
  "expiresAt",
];

/**
 * The expectation, held to what Go's `Verify` holds `want` to: the action is complete, and the
 * binding is all or none. It also refuses a member this package does not know, which in an object a
 * caller builds by hand is a misspelling (`capabilty`) that would otherwise leave the real member
 * unset. The pair names the argument as Go does, never the value.
 */
function checkExpectation(expect: Expectation): Result<Expectation> {
  if (typeof expect !== "object" || expect === null)
    return fail("invalid_call", { argument: "expect" });
  for (const name of Object.keys(expect)) {
    if (!EXPECTATION_MEMBERS.includes(name)) return fail("invalid_call", { argument: "expect" });
  }
  for (const [name, argument] of [
    ["deployment", "want.Deployment"],
    ["host", "want.Host"],
    ["proposal", "want.Proposal"],
    ["capability", "want.Capability"],
    ["jobVersion", "want.JobVersion"],
  ] as const) {
    if (!isValidText(expect[name])) return fail("invalid_call", { argument });
  }
  const bound = [
    expect.nonce !== undefined,
    expect.issuedAt !== undefined,
    expect.expiresAt !== undefined,
  ];
  if (bound.some((set) => set) && !bound.every((set) => set)) {
    const names = ["want.Nonce", "want.IssuedAt", "want.ExpiresAt"];
    return fail("invalid_call", { argument: names[bound.indexOf(false)] as string });
  }
  if (expect.nonce !== undefined && !(expect.nonce instanceof Uint8Array)) {
    return fail("invalid_call", { argument: "want.Nonce" });
  }
  for (const [time, argument] of [
    [expect.issuedAt, "want.IssuedAt"],
    [expect.expiresAt, "want.ExpiresAt"],
  ] as const) {
    if (time !== undefined && !Number.isSafeInteger(time))
      return fail("invalid_call", { argument });
  }
  return ok(expect);
}

function mismatch(field: string): Result<never> {
  return fail("mismatch", { field });
}

/**
 * Everything the app must check before it starts the passkey ceremony, in one pass over one parse:
 * the statement and the arguments are read with the strict reader, the arguments' hash and the
 * evidence's hash are recomputed from what is about to be displayed and compared with the statement's,
 * the lifetime is held to the policy, and the challenge is recomputed from the statement and compared
 * with the one Atta handed over. A compromised or misled Atta can show the person "update a contact's
 * name" and issue a challenge over "delete all contacts"; this is the check that catches it, which is
 * why it recomputes everything from the bytes it shows and trusts nothing it was told.
 *
 * The checks run in the order the Go verifier's do, the first failure being returned:
 *
 * 1. the policy, the clock and the expectation are valid (`invalid_config`, `invalid_call`): the
 *    expectation names the deployment, host, proposal, capability and job version, each valid text,
 *    and has its nonce, `issuedAt` and `expiresAt` all set or all unset, naming the first unset one
 *    as Go does (`want.Nonce`, `want.IssuedAt`, `want.ExpiresAt`);
 * 2. the arguments are acceptable (`invalid_args`);
 * 3. the statement parses (`malformed`);
 * 4. its suite is `webauthn-es256` (`unsupported_suite`);
 * 5. it matches, field by field in this order: deployment, host, proposal, capability, jobVersion
 *    (against `expect`), argsHash and evidenceHash (against what was displayed), then nonce,
 *    issuedAt and expiresAt (only when the binding is set) (`mismatch`, pair `field`);
 * 6. the time: `expiresAt` after `issuedAt` (else `malformed`), `issuedAt` no later than `now` plus the
 *    skew (`not_yet_valid`), `now` before `expiresAt` (`expired`), a lifetime within the maximum
 *    (`ttl_too_long`);
 * 7. the challenge recomputed from the statement equals the one received (`mismatch`, field
 *    `challenge`, which the Go verifier never meets because it recomputes and never receives one).
 */
export function reviewApproval(
  request: ApprovalRequest,
  options: ReviewOptions,
): Result<ApprovalReview> {
  const policy = resolveLifetimePolicy(options.policy);
  if (!policy.ok) return policy;
  const { now } = options;
  if (!Number.isSafeInteger(now) || now < 0 || now > LIMITS.maxUnix) {
    return fail("invalid_call", { argument: "now" });
  }

  const want = checkExpectation(options.expect);
  if (!want.ok) return want;

  const args = canonicalizeArgs(request.args, LIMITS.maxArgsBytes);
  if (!args.ok) return args;
  const argsDigestBytes = argsDigest(args.value);

  const parsed = parseStatement(request.statement);
  if (!parsed.ok) return parsed;
  const s = parsed.value;
  if (s.suite !== SUITE_WEBAUTHN_ES256) return fail("unsupported_suite");

  const checks: readonly (readonly [string, boolean])[] = [
    ["deployment", s.deployment === want.value.deployment],
    ["host", s.host === want.value.host],
    ["proposal", s.proposal === want.value.proposal],
    ["capability", s.capability === want.value.capability],
    ["jobVersion", s.jobVersion === want.value.jobVersion],
    ["argsHash", equalBytes(s.argsHash, argsDigestBytes)],
    ["evidenceHash", equalBytes(s.evidenceHash, evidenceHash(request.evidence))],
    ["nonce", want.value.nonce === undefined || equalBytes(s.nonce, want.value.nonce)],
    ["issuedAt", want.value.issuedAt === undefined || s.issuedAt === want.value.issuedAt],
    ["expiresAt", want.value.expiresAt === undefined || s.expiresAt === want.value.expiresAt],
  ];
  for (const [field, matches] of checks) {
    if (!matches) return mismatch(field);
  }

  // The positivity check comes first so that a statement with expiresAt <= issuedAt is malformed
  // whatever the clock says.
  if (s.expiresAt <= s.issuedAt) {
    return fail("malformed", { part: "statement", reason: "Lifetime not positive" });
  }
  if (s.issuedAt > now + policy.value.clockSkewSeconds) return fail("not_yet_valid");
  if (now >= s.expiresAt) return fail("expired");
  if (s.expiresAt - s.issuedAt > policy.value.maxTtlSeconds) return fail("ttl_too_long");

  const challenge = statementChallenge(s);
  if (!challenge.ok) return challenge;
  const received =
    typeof request.challenge === "string" ? decodeBase64Url(request.challenge) : request.challenge;
  if (received === undefined || !equalBytes(received, challenge.value)) {
    return mismatch("challenge");
  }

  const json = statementJson(s);
  if (!json.ok) return json;
  return ok({
    statement: s,
    challenge: challenge.value,
    canonical: { statement: json.value, args: args.value },
    display: { statement: escapeInvisible(json.value), args: escapeInvisible(args.value) },
    lifetimeSeconds: s.expiresAt - s.issuedAt,
    secondsLeft: s.expiresAt - now,
  });
}
