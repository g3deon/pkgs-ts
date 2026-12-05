import { encodeBase64Url } from "./bytes.js";
import { fail, ok, type Result } from "./errors.js";
import { type JsonDocument, parse } from "./jcs/index.js";
import {
  bytesOf,
  isValidText,
  membersOf,
  readStatement,
  type Statement,
  statementJson,
} from "./statement.js";

/**
 * The receipt: the statement the person signed, the ID of the key that signed, and the passkey's
 * assertion, which is what the app sends back to Atta and Host once the ceremony is over. Its shape,
 * limits and every refusal are those of the Go `ParseReceipt`, so a receipt built here is one Host
 * reads, and one Host would refuse is refused here before it is sent.
 *
 *     {"keyId":"k_9f2c","statement":{...},
 *      "webauthn":{"authenticatorData":"<b64url>","clientDataJSON":"<b64url>","signature":"<b64url>"}}
 *
 * Verifying the signature is Host's: the app never holds the public key's trust, only the person's
 * passkey and the statement they saw.
 */

/** What the passkey ceremony returns, as raw bytes (`new Uint8Array(response.authenticatorData)`...). */
export interface Assertion {
  readonly authenticatorData: Uint8Array;
  readonly clientDataJSON: Uint8Array;
  /** The DER ECDSA signature. */
  readonly signature: Uint8Array;
}

export interface Receipt {
  readonly statement: Statement;
  readonly keyId: string;
  readonly webauthn: Assertion;
}

/** The limits of a receipt, the Go twin's. */
export const RECEIPT_LIMITS = {
  /** The whole document: 16 KiB. */
  maxBytes: 16 << 10,
  authenticatorData: { min: 37, max: 1024 },
  clientDataJSON: { min: 1, max: 4096 },
  signature: { min: 8, max: 72 },
} as const;

const ASSERTION_MEMBERS = ["authenticatorData", "clientDataJSON", "signature"] as const;
const RECEIPT_MEMBERS = ["keyId", "statement", "webauthn"] as const;

function malformed(part: string, reason: string): Result<never> {
  return fail("malformed", { part, reason });
}

/**
 * Reads a receipt through the strict reader: at most 16 KiB, every member required and none unknown
 * (so "factors", reserved for a second factor, is refused in v1). Byte fields are base64url without
 * padding in their one canonical spelling; authenticator data is 37 to 1024 bytes, client data 1 to
 * 4096, the signature 8 to 72; an argsHash or evidenceHash of 32 zero bytes is "Zero hash". Parsing
 * proves the shape only. Every refusal is `malformed` with a part (json, receipt, statement or
 * webauthn) and a reason of a closed list, never a piece of the input.
 */
export function parseReceipt(doc: JsonDocument): Result<Receipt> {
  const root = parse(doc, RECEIPT_LIMITS.maxBytes);
  if (!root.ok) return root;
  const got = membersOf(root.value, RECEIPT_MEMBERS);
  if ("reason" in got) return malformed("receipt", got.reason);
  const { keyId } = got.members;
  if (keyId.kind !== "string") return malformed("receipt", "Not a string");
  if (!isValidText(keyId.value)) return malformed("receipt", "Invalid key ID");
  const statement = readStatement(got.members.statement);
  if (!statement.ok) return statement;
  const assertion = membersOf(got.members.webauthn, ASSERTION_MEMBERS);
  if ("reason" in assertion) return malformed("webauthn", assertion.reason);
  const { authenticatorData, clientDataJSON, signature } = assertion.members;
  const authData = bytesOf(
    authenticatorData,
    RECEIPT_LIMITS.authenticatorData.min,
    RECEIPT_LIMITS.authenticatorData.max,
  );
  if ("reason" in authData) return malformed("webauthn", authData.reason);
  const clientData = bytesOf(
    clientDataJSON,
    RECEIPT_LIMITS.clientDataJSON.min,
    RECEIPT_LIMITS.clientDataJSON.max,
  );
  if ("reason" in clientData) return malformed("webauthn", clientData.reason);
  const sig = bytesOf(signature, RECEIPT_LIMITS.signature.min, RECEIPT_LIMITS.signature.max);
  if ("reason" in sig) return malformed("webauthn", sig.reason);
  return ok({
    statement: statement.value,
    keyId: keyId.value,
    webauthn: {
      authenticatorData: authData.bytes,
      clientDataJSON: clientData.bytes,
      signature: sig.bytes,
    },
  });
}

/**
 * The receipt document for a statement and the assertion a passkey made over its challenge, members
 * in RFC 8785 order and no whitespace. The statement is written as {@link statementJson} writes it,
 * so Host rebuilds the very challenge the passkey signed. The document is read back with
 * {@link parseReceipt} before it is returned, so what leaves here is never something the Go
 * `ParseReceipt` would refuse: a key ID outside the text rule, an assertion field of a length no
 * authenticator produces, a document over 16 KiB.
 */
export function buildReceipt(input: {
  readonly statement: Statement;
  readonly keyId: string;
  readonly assertion: Assertion;
}): Result<string> {
  const statement = statementJson(input.statement);
  if (!statement.ok) return statement;
  const { assertion, keyId } = input;
  // The key ID is written only after the text rule, so it needs no escape; one that fails is left for
  // the read-back below to name.
  const id = isValidText(keyId) ? keyId : "";
  const doc =
    `{"keyId":"${id}","statement":${statement.value},"webauthn":{` +
    `"authenticatorData":"${encodeBase64Url(assertion.authenticatorData)}",` +
    `"clientDataJSON":"${encodeBase64Url(assertion.clientDataJSON)}",` +
    `"signature":"${encodeBase64Url(assertion.signature)}"}}`;
  const back = parseReceipt(doc);
  return back.ok ? ok(doc) : back;
}
