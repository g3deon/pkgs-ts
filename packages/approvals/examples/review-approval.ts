// examples/review-approval.ts
import {
  argsHash,
  buildReceipt,
  evidenceHash,
  parseReceipt,
  reviewApproval,
  type Statement,
  statementChallenge,
  statementJson,
} from "@g3deon/approvals";

/** Throws the error of a refused result: an example has no better answer to a refusal. */
function must<T>(result: { ok: true; value: T } | { ok: false; error: Error }): T {
  if (!result.ok) throw result.error;
  return result.value;
}

export function main(): string[] {
  const lines: string[] = [];

  // Atta's side: the action, the evidence behind it and the statement that binds them.
  const args = `{"patch":{"name":"Ana"},"contactId":"c_42"}`;
  const evidence = new TextEncoder().encode("the customer's request, as received");
  const issuedAt = 1764699880;
  const statement: Statement = {
    suite: "webauthn-es256",
    deployment: "mejia-prod",
    host: "host_01",
    proposal: "p_123",
    capability: "crm.contacts.update",
    argsHash: must(argsHash(args)),
    evidenceHash: evidenceHash(evidence),
    jobVersion: "7",
    nonce: new Uint8Array(16).fill(7), // 16 to 64 random bytes in practice
    issuedAt,
    expiresAt: issuedAt + 120,
  };
  const sent = {
    statement: must(statementJson(statement)),
    challenge: must(statementChallenge(statement)),
  };

  // The app's side: what it knows about the action, from its own records and never from the request.
  const expect = {
    deployment: "mejia-prod",
    host: "host_01",
    proposal: "p_123",
    capability: "crm.contacts.update",
    jobVersion: "7",
  };

  // Recompute everything from what is about to be shown, trusting nothing it was told.
  const review = must(
    reviewApproval(
      { statement: sent.statement, args, evidence, challenge: sent.challenge },
      {
        now: issuedAt + 10, // in the app: Math.floor(Date.now() / 1000)
        expect,
      },
    ),
  );
  lines.push(`show: ${review.display.args}`);
  lines.push(`seconds left: ${review.secondsLeft}`);

  // Only now is the passkey asked to sign review.challenge (navigator.credentials.get, as
  // publicKey.challenge). The ceremony's answer, with its fields as bytes, becomes the receipt.
  const assertion = {
    authenticatorData: new Uint8Array(37).fill(1),
    clientDataJSON: new TextEncoder().encode("{}"),
    signature: new Uint8Array(70).fill(2),
  };
  const receipt = must(buildReceipt({ statement: review.statement, keyId: "k_p1", assertion }));
  lines.push(`receipt reads back: ${must(parseReceipt(receipt)).keyId}`);

  // A statement over other arguments than the ones shown is refused, not shown.
  const swapped = reviewApproval(
    { statement: sent.statement, args: `{"deleteAll":true}`, evidence, challenge: sent.challenge },
    { now: issuedAt + 10, expect },
  );
  lines.push(swapped.ok ? "swapped: accepted" : `swapped: ${swapped.error.message}`);
  return lines;
}
