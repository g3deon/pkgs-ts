/**
 * The failures of this package, the ones of the Go twin's module 919 that a browser can meet. Codes,
 * texts, pair names and reasons are the Go ones, so a failure reads the same on both sides of the wire
 * and a person (or a log search) can follow it from the app to the server.
 *
 * The verifier's own failures (an untrusted key, a replay, a bad counter, a manifest) are Host's and
 * Atta's to raise; they have no code here because nothing in the browser can produce them.
 *
 * No error ever carries a piece of what was refused (a document, a nonce, a hash, a setting's value):
 * only a fixed reason from a closed list.
 */

/** The kind of a failure; each has the code of the Go fault of the same meaning. */
export type ApprovalsErrorKind =
  | "malformed"
  | "unsupported_suite"
  | "mismatch"
  | "expired"
  | "not_yet_valid"
  | "ttl_too_long"
  | "assertion"
  | "invalid_config"
  | "invalid_call"
  | "invalid_args";

interface Definition {
  readonly code: number;
  readonly text: string;
}

const DEFINITIONS: { readonly [K in ApprovalsErrorKind]: Definition } = {
  malformed: { code: 91901, text: "The approval receipt is malformed" },
  unsupported_suite: { code: 91902, text: "The approval suite is not supported" },
  mismatch: { code: 91903, text: "The approval is for another action" },
  expired: { code: 91904, text: "The approval has expired" },
  not_yet_valid: { code: 91905, text: "The approval is not valid yet" },
  ttl_too_long: { code: 91906, text: "The approval's lifetime is too long" },
  assertion: { code: 91910, text: "The passkey assertion is invalid" },
  invalid_config: { code: 91915, text: "Invalid approvals setting" },
  invalid_call: { code: 91916, text: "Invalid call to approvals" },
  invalid_args: { code: 91917, text: "The action's arguments are not acceptable JSON" },
};

/**
 * The pairs a failure may carry, none of them a value from the input. `part` and `reason` say where a
 * receipt or document broke and why, `field` which statement field did not match, `check` which
 * WebAuthn check failed, `argument` which argument of a call was wrong and `setting` which setting.
 */
export interface ApprovalsErrorPairs {
  readonly part?: string;
  readonly reason?: string;
  readonly field?: string;
  readonly check?: string;
  readonly argument?: string;
  readonly setting?: string;
}

// The order Go's fault prints its pairs in, so `message` is byte for byte Go's `Error()`.
const PAIR_ORDER = ["part", "field", "check", "argument", "setting", "reason"] as const;

export class ApprovalsError extends Error implements ApprovalsErrorPairs {
  readonly code: number;
  readonly kind: ApprovalsErrorKind;
  readonly part?: string;
  readonly reason?: string;
  readonly field?: string;
  readonly check?: string;
  readonly argument?: string;
  readonly setting?: string;

  constructor(kind: ApprovalsErrorKind, pairs: ApprovalsErrorPairs = {}) {
    const { code, text } = DEFINITIONS[kind];
    let message = `${code} ${text}`;
    for (const name of PAIR_ORDER) {
      const value = pairs[name];
      if (value !== undefined) {
        message += ` ${name}=${value}`;
      }
    }
    super(message);
    this.name = "ApprovalsError";
    this.code = code;
    this.kind = kind;
    if (pairs.part !== undefined) this.part = pairs.part;
    if (pairs.reason !== undefined) this.reason = pairs.reason;
    if (pairs.field !== undefined) this.field = pairs.field;
    if (pairs.check !== undefined) this.check = pairs.check;
    if (pairs.argument !== undefined) this.argument = pairs.argument;
    if (pairs.setting !== undefined) this.setting = pairs.setting;
  }
}

/** The outcome of an operation that can be refused: a value, or the reason it was not. */
export type Result<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: ApprovalsError };

export function ok<T>(value: T): Result<T> {
  return { ok: true, value };
}

export function fail(kind: ApprovalsErrorKind, pairs?: ApprovalsErrorPairs): Result<never> {
  return { ok: false, error: new ApprovalsError(kind, pairs) };
}
