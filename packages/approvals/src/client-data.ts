import { encodeBase64Url } from "./bytes.js";
import { fail, ok, type Result } from "./errors.js";
import { foldName } from "./jcs/fold.js";
import { lookup, parse } from "./jcs/index.js";
import { redactClientData } from "./print.js";

/**
 * The client data of an assertion, the JSON the browser wrote and the authenticator signed (the
 * signature is over its SHA-256, so what is signed is its bytes as received). The checks are the
 * client-data steps of WebAuthn Level 3 section 7.2, as the Go verifier makes them, so the app finds
 * out a ceremony went wrong, or went to another challenge, before it sends anything.
 */

/** The largest client data read: real ones are a few hundred bytes, and a receipt allows 4096. */
export const MAX_CLIENT_DATA_BYTES = 4096;

/** The client data members the checks read. */
const KNOWN_MEMBERS = ["type", "challenge", "origin", "crossOrigin", "topOrigin"] as const;
const KNOWN_FOLDED = KNOWN_MEMBERS.map((name) => foldName(name));

/** What encoding/json/v2's case-insensitive name matching ignores. */
const DELIMITERS = /[_-]/g;

export interface ClientDataExpectation {
  /** The challenge the app gave the ceremony, as raw bytes: their base64url text must be the one in the client data. */
  readonly challenge: Uint8Array;
  /** The exact origins the ceremony may run on, such as `[location.origin]`. */
  readonly origins: readonly string[];
}

export interface ClientData {
  readonly type: string;
  readonly challenge: string;
  readonly origin: string;
}

function refuse(check: string): Result<never> {
  return fail("assertion", { check });
}

/**
 * Runs the client-data checks and returns the first that fails as `assertion` with the pair `check`
 * (`clientData`, `type`, `challenge`, `origin`, `topOrigin` or `crossOrigin`), the names the Go
 * verifier uses:
 *
 * - `clientData`: not an object the strict reader accepts (a duplicate name, invalid UTF-8, a number
 *   that is not an integer anywhere in it, which fails closed as a future member would), or with a
 *   member whose name is `type`, `challenge`, `origin`, `crossOrigin` or `topOrigin` under Unicode
 *   simple folding once `_` and `-` are dropped, without being that name (`CrossOrigin`,
 *   `cross_origin`; a space or a dot is not dropped, so `crossOrigin ` is an unknown member), or
 *   without a string `type`, `challenge` and `origin`, or a `crossOrigin` that is not a boolean;
 * - `type`: not `webauthn.get`;
 * - `challenge`: not the base64url text, without padding, of the expected bytes;
 * - `origin`: not among the expected origins, compared as exact text;
 * - `topOrigin` or `crossOrigin`: the call came from an iframe that is not same-origin with its
 *   ancestors, where approvals are never given.
 *
 * A leading byte order mark is stripped before the reading, as WebAuthn requires; the signature is
 * still over the bytes as received.
 */
export function checkClientData(
  clientDataJSON: Uint8Array,
  expect: ClientDataExpectation,
): Result<ClientData> {
  // The types say what these are; a caller without them could pass a string of origins, which
  // `includes` would read as a substring test, or no challenge, which would match an empty one.
  if (!(clientDataJSON instanceof Uint8Array)) return refuse("clientData");
  if (!(expect.challenge instanceof Uint8Array) || expect.challenge.length === 0) {
    return fail("invalid_call", { argument: "expect.challenge" });
  }
  if (!Array.isArray(expect.origins) || expect.origins.length === 0) {
    return fail("invalid_call", { argument: "expect.origins" });
  }
  let body = clientDataJSON;
  if (body.length >= 3 && body[0] === 0xef && body[1] === 0xbb && body[2] === 0xbf) {
    body = body.subarray(3);
  }
  const root = parse(body, MAX_CLIENT_DATA_BYTES);
  if (!root.ok || root.value.kind !== "object") return refuse("clientData");
  const c = root.value;
  // A member that is one of the five names under Unicode simple folding, but not byte for byte, is
  // refused: a reader that matches names without case (Go's encoding/json into a struct) would read
  // it as that member, and this one, which looks names up exactly, as an unknown one. Two readings of
  // one signed document (the Go twin's security review S2-2). encoding/json/v2's case-insensitive
  // matching also skips "_" and "-", so they are dropped before the comparison, as Go does.
  for (const { name } of c.members) {
    const bare = foldName(name.replace(DELIMITERS, ""));
    for (const [i, known] of KNOWN_MEMBERS.entries()) {
      if (name !== known && bare === KNOWN_FOLDED[i]) return refuse("clientData");
    }
  }
  const type = lookup(c, "type");
  const challenge = lookup(c, "challenge");
  const origin = lookup(c, "origin");
  if (type?.kind !== "string" || challenge?.kind !== "string" || origin?.kind !== "string") {
    return refuse("clientData");
  }
  const crossOrigin = lookup(c, "crossOrigin");
  if (crossOrigin !== undefined && crossOrigin.kind !== "bool") return refuse("clientData");

  if (type.value !== "webauthn.get") return refuse("type");
  if (!equalText(challenge.value, encodeBase64Url(expect.challenge))) return refuse("challenge");
  if (!expect.origins.includes(origin.value)) return refuse("origin");
  // topOrigin is checked first so that a client data carrying both reports topOrigin, as Go does.
  if (lookup(c, "topOrigin") !== undefined) return refuse("topOrigin");
  if (crossOrigin?.kind === "bool" && crossOrigin.value) return refuse("crossOrigin");
  return ok(
    redactClientData({ type: type.value, challenge: challenge.value, origin: origin.value }),
  );
}

/** Text equality that does not stop at the first difference: the text is a challenge. */
function equalText(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
