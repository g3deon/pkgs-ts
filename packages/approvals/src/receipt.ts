import { encodeBase64Url } from "./bytes.js";
import { fail, ok, type Result } from "./errors.js";
import { type JsonDocument, parse, type Value } from "./jcs/index.js";
import { redactAssertion, redactProof, redactReceipt } from "./print.js";
import {
  bytesOf,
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
 * written first: `{"factors":[{"proof":"<b64url, 1 to 1024 bytes>","type":"otp"}],"keyId":...}`. Only
 * the calling system's server writes that member: the app builds the receipt without it
 * ({@link buildReceipt}) and the server adds the proofs before Go's `Verify`.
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
 *
 * It reads the full Go wire shape, proofs included, exactly as Go does: the receipt of a factor
 * statement that {@link buildReceipt} made is "Factors disagree" here until the calling system's
 * server has added the proofs.
 */
export function parseReceipt(doc: JsonDocument): Result<Receipt> {
  return readReceipt(doc, false);
}

/**
 * {@link parseReceipt}, and, when `proofsPending` is set, a factor statement's receipt that has no
 * `factors` member at all passes step 7: the receipt {@link buildReceipt} writes for the server to
 * complete. Proofs that are present are still judged by steps 6 and 7.
 */
function readReceipt(doc: JsonDocument, proofsPending: boolean): Result<Receipt> {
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
  const pending = proofsPending && proofs === undefined;
  const given = proofs ?? [];
  if (!pending && (given.length !== types.length || given.some((p, i) => p.type !== types[i]))) {
    return malformed("receipt", "Factors disagree");
  }
  return ok(
    redactReceipt({
      statement: statement.value,
      keyId: keyId.value,
      webauthn: redactAssertion({
        authenticatorData: authData.bytes,
        clientDataJSON: clientData.bytes,
        signature: sig.bytes,
      }),
      ...(proofs === undefined ? {} : { factors: proofs }),
    }),
  );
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
    out.push(redactProof({ type: type.value, proof: proof.bytes }));
  }
  return out;
}

/** What the app gives {@link buildReceipt}: never a factor proof, which only the server adds. */
export interface ReceiptInput {
  readonly statement: Statement;
  readonly keyId: string;
  readonly assertion: Assertion;
}

/**
 * The receipt document for a statement and the assertion a passkey made over its challenge, members
 * in RFC 8785 order and no whitespace. The statement is written as {@link statementJson} writes it,
 * so Host rebuilds the very challenge the passkey signed.
 *
 * The app never writes a factor proof (decided by the founder on 2026-12-05): an input with a
 * `factors` member, whatever its value and even from plain JavaScript or through the prototype, is
 * `invalid_call` "input.factors", refused before anything else. For a statement that requires second
 * factors the receipt is written without proofs: the calling system's server, which checked the code,
 * adds the `factors` member (first, as "factors" sorts before "keyId") before Go's `Verify`, and
 * Go's `ParseReceipt`, like {@link parseReceipt}, refuses the receipt ("Factors disagree") until it
 * does. A proof is a credential for the approval's lifetime and the code's secret never reaches the
 * browser, so neither passes through the app.
 *
 * The document is read back before it is returned, by the rules of {@link parseReceipt} with the
 * proofs left to the server, so what leaves here is never something else the Go `ParseReceipt` would
 * refuse: a key ID outside the text rule, an assertion field of a length no authenticator produces, a
 * document over 16 KiB.
 */
export function buildReceipt(input: ReceiptInput): Result<string> {
  // `in` and not a read: a member set to undefined, or inherited, is a caller who meant to pass one.
  if (typeof input === "object" && input !== null && "factors" in input) {
    return fail("invalid_call", { argument: "input.factors" });
  }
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
  const back = readReceipt(doc, true);
  return back.ok ? ok(doc) : back;
}
