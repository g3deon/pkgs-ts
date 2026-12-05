import { encodeBase64Url } from "./bytes.js";
import { fail, ok, type Result } from "./errors.js";
import { lookup, parse } from "./jcs/index.js";

/**
 * The client data of an assertion, the JSON the browser wrote and the authenticator signed (the
 * signature is over its SHA-256, so what is signed is its bytes as received). The checks are the
 * client-data steps of WebAuthn Level 3 section 7.2, as the Go verifier makes them, so the app finds
 * out a ceremony went wrong, or went to another challenge, before it sends anything.
 */

/** The largest client data read: real ones are a few hundred bytes, and a receipt allows 4096. */
export const MAX_CLIENT_DATA_BYTES = 4096;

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
 *   that is not an integer anywhere in it, which fails closed as a future member would), or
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
  return ok({ type: type.value, challenge: challenge.value, origin: origin.value });
}

/** Text equality that does not stop at the first difference: the text is a challenge. */
function equalText(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
