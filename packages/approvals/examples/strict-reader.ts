// examples/strict-reader.ts
import { canonicalize, canonicalizeArgs, parse } from "@g3deon/approvals/jcs";

const LIMIT = 1 << 16; // the caller's own bound on the document, in bytes

function reason(doc: string): string {
  const result = parse(doc, LIMIT);
  return result.ok ? "accepted" : (result.error.reason ?? result.error.message);
}

export function main(): string[] {
  const lines: string[] = [];

  // The canonical form of RFC 8785: members sorted, no whitespace, integers only.
  const canonical = canonicalize(` {"b": 2, "a": {"y": 1, "x": [true, null]}} `, LIMIT);
  lines.push(canonical.ok ? canonical.value : canonical.error.message);

  // What JSON.parse would accept and this reader refuses, each with a fixed reason.
  for (const doc of [
    `{"amount":1,"amount":2}`,
    `{"amount":1,"Amount":2}`,
    `{"amount":1.0}`,
    `{"amount":9007199254740992}`,
    `{"text":"\\ud800"}`,
    `\ufeff{}`,
  ]) {
    lines.push(`${doc.replace("\ufeff", "<BOM>")} -> ${reason(doc)}`);
  }

  // Arguments also refuse null: the executor could not decode them.
  const args = canonicalizeArgs(`{"note":null}`, LIMIT);
  lines.push(args.ok ? args.value : args.error.message);
  return lines;
}
