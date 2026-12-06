import { encodeBase64Url } from "./bytes.js";
import { fail, ok, type Result } from "./errors.js";
import { type JsonDocument, parse, type Value } from "./jcs/index.js";
import {
  bytesOf,
  copyList,
  FACTOR_OTP,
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
 * and, for a statement that requires second factors, one proof per factor in the statement's order,
 * written first: `{"factors":[{"proof":"<b64url, 1 to 1024 bytes>","type":"otp"}],"keyId":...}`.
 *
 * Verifying the signature, and the proofs, is Host's: the app never holds the public key's trust, only
 * the person's passkey and the statement they saw.
 */

/** What the passkey ceremony returns, as raw bytes (`new Uint8Array(response.authenticatorData)`...). */
export interface Assertion {
  readonly authenticatorData: Uint8Array;
  readonly clientDataJSON: Uint8Array;
  /** The DER ECDSA signature. */
  readonly signature: Uint8Array;
}

/**
 * A receipt's proof for one second factor: its type and the bytes the calling system produced when
 * it checked the factor. The proof is opaque to this package and is not covered by the passkey's
 * signature: the server's check decides what it means.
 */
export interface FactorProof {
  readonly type: string;
  readonly proof: Uint8Array;
}

export interface Receipt {
  readonly statement: Statement;
  readonly keyId: string;
  readonly webauthn: Assertion;
  /**
   * The proofs of the second factors the statement requires, in the statement's order, one per
   * type. Present exactly when the statement has factors: a v1 receipt has no such field.
   */
  readonly factors?: readonly FactorProof[];
}

/** The limits of a receipt, the Go twin's. */
export const RECEIPT_LIMITS = {
  /** The whole document: 16 KiB. */
  maxBytes: 16 << 10,
  authenticatorData: { min: 37, max: 1024 },
  clientDataJSON: { min: 1, max: 4096 },
  signature: { min: 8, max: 72 },
  /** One factor proof, decoded. */
  factorProof: { min: 1, max: 1024 },
  /** The proofs of one receipt, as the factor types of one statement. */
  maxFactors: 4,
} as const;

const ASSERTION_MEMBERS = ["authenticatorData", "clientDataJSON", "signature"] as const;
const RECEIPT_MEMBERS = ["keyId", "statement", "webauthn"] as const;
const RECEIPT_OPTIONAL = ["factors"] as const;
const PROOF_MEMBERS = ["proof", "type"] as const;

function malformed(part: string, reason: string): Result<never> {
  return fail("malformed", { part, reason });
}

/**
 * Reads a receipt through the strict reader: at most 16 KiB, every member required but `factors`
 * (present exactly when the statement requires factors) and none unknown. Byte fields are base64url
 * without padding in their one canonical spelling; authenticator data is 37 to 1024 bytes, client data
 * 1 to 4096, the signature 8 to 72; an argsHash or evidenceHash of 32 zero bytes is "Zero hash".
 * Parsing proves the shape only. Every refusal is `malformed` with a part (json, receipt, statement or
 * webauthn) and a reason of a closed list, never a piece of the input.
 *
 * The rules are read in the order of Go's `ParseReceipt`, and the first one broken is the reason:
 *
 * 1. the document, by the strict reader (part json);
 * 2. the receipt's members: an object, no unknown member, none of the three required ones missing
 *    (part receipt: "Not an object", "Unknown member", "Missing member");
 * 3. `keyId`: "Not a string", "Invalid key ID";
 * 4. the statement (part statement), in the order {@link readStatement} gives;
 * 5. `webauthn` (part webauthn): authenticatorData, clientDataJSON, signature;
 * 6. the receipt's `factors`, when present: 1 to 4 objects of exactly `proof` and `type`, each proof
 *    1 to 1024 bytes in canonical base64url and each type a known one ("Invalid factors", part
 *    receipt: a proof's own damage is never "Invalid base64url" or "Wrong length");
 * 7. the proofs agree with the statement's factors: both absent, or the same types in the same order
 *    ("Factors disagree", part receipt).
 */
export function parseReceipt(doc: JsonDocument): Result<Receipt> {
  const root = parse(doc, RECEIPT_LIMITS.maxBytes);
  if (!root.ok) return root;
  const got = membersOf(root.value, RECEIPT_MEMBERS, RECEIPT_OPTIONAL);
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
  let proofs: FactorProof[] | undefined;
  if (got.members.factors !== undefined) {
    proofs = proofsOf(got.members.factors);
    if (proofs === undefined) return malformed("receipt", "Invalid factors");
  }
  // The proofs and the statement's types agree: both absent, or the same types in the same order.
  const types = statement.value.factors ?? [];
  const given = proofs ?? [];
  if (given.length !== types.length || given.some((p, i) => p.type !== types[i])) {
    return malformed("receipt", "Factors disagree");
  }
  return ok({
    statement: statement.value,
    keyId: keyId.value,
    webauthn: {
      authenticatorData: authData.bytes,
      clientDataJSON: clientData.bytes,
      signature: sig.bytes,
    },
    ...(proofs === undefined ? {} : { factors: proofs }),
  });
}

/** A receipt's `factors`: 1 to 4 objects of exactly `proof` and `type`, else undefined. */
function proofsOf(value: Value): FactorProof[] | undefined {
  if (value.kind !== "array") return undefined;
  if (value.items.length < 1 || value.items.length > RECEIPT_LIMITS.maxFactors) return undefined;
  const out: FactorProof[] = [];
  for (const item of value.items) {
    const m = membersOf(item, PROOF_MEMBERS);
    if ("reason" in m) return undefined;
    const proof = bytesOf(
      m.members.proof,
      RECEIPT_LIMITS.factorProof.min,
      RECEIPT_LIMITS.factorProof.max,
    );
    const { type } = m.members;
    if ("reason" in proof || type.kind !== "string" || type.value !== FACTOR_OTP) return undefined;
    out.push({ type: type.value, proof: proof.bytes });
  }
  return out;
}

/**
 * The `factors` member of a receipt for the proofs a caller gave, or "" for none (undefined or an
 * empty list). A value that is not what a proof must be is written so that the read-back refuses it
 * ("Invalid factors"), never as text that could add a member: a type other than the known ones, or a
 * proof that is not a `Uint8Array`, is written as an empty string.
 */
function factorsMember(factors: unknown): string {
  if (factors === undefined) return "";
  const list = copyList(factors);
  if (list === undefined) return `"factors":"",`;
  if (list.length === 0) return "";
  const items = list.map((item) => {
    const p = typeof item === "object" && item !== null ? (item as Partial<FactorProof>) : {};
    const { proof, type } = p;
    const text = proof instanceof Uint8Array ? encodeBase64Url(proof) : "";
    return `{"proof":"${text}","type":"${type === FACTOR_OTP ? type : ""}"}`;
  });
  return `"factors":[${items.join(",")}],`;
}

/**
 * The receipt document for a statement and the assertion a passkey made over its challenge, members
 * in RFC 8785 order and no whitespace. The statement is written as {@link statementJson} writes it,
 * so Host rebuilds the very challenge the passkey signed. A statement that requires second factors
 * needs their proofs in `factors`, in the statement's order (they come from the calling system that
 * checked the code); none, or an empty list, writes no member. The document is read back with
 * {@link parseReceipt} before it is returned, so what leaves here is never something the Go
 * `ParseReceipt` would refuse: a key ID outside the text rule, an assertion field of a length no
 * authenticator produces, proofs that do not match the statement, a document over 16 KiB.
 */
export function buildReceipt(input: {
  readonly statement: Statement;
  readonly keyId: string;
  readonly assertion: Assertion;
  readonly factors?: readonly FactorProof[] | undefined;
}): Result<string> {
  const statement = statementJson(input.statement);
  if (!statement.ok) return statement;
  const { assertion, keyId } = input;
  // The key ID is written only after the text rule, so it needs no escape; one that fails is left for
  // the read-back below to name.
  const id = isValidText(keyId) ? keyId : "";
  const doc =
    `{${factorsMember(input.factors)}"keyId":"${id}","statement":${statement.value},"webauthn":{` +
    `"authenticatorData":"${encodeBase64Url(assertion.authenticatorData)}",` +
    `"clientDataJSON":"${encodeBase64Url(assertion.clientDataJSON)}",` +
    `"signature":"${encodeBase64Url(assertion.signature)}"}}`;
  const back = parseReceipt(doc);
  return back.ok ? ok(doc) : back;
}
