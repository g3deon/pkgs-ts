/**
 * The live Go\u2194TypeScript differential fuzzer of approvals: `just fuzz-diff N` (or
 * `bun packages/approvals/tests/fuzz/diff.ts N [--seed S]`). It generates N inputs (documents for
 * the strict reader, statements, receipts), asks the Go oracle (tools/fuzz-oracle, built against the
 * Go twin) and this package the same question, and compares accept/refuse, the fault text, canonical
 * bytes, hashes and challenges. Every mismatch is printed and saved under regressions/, which
 * regressions.fuzz.test.ts replays in the normal test run. Not part of `bun run check`.
 */

import { fileURLToPath } from "node:url";
import fc from "fast-check";
import {
  buildOracle,
  driverArgs,
  hex,
  Oracle,
  saveRegression,
} from "../../../../tools/fuzz-oracle/client.js";
import { encodeBase64Url, statementJson } from "../../src/index.js";
import { type Answer, differences, field, type Input, type StmtIn, tsAnswer } from "./answer.js";
import {
  badIdentifierArb,
  docBytesArb,
  jsonTextArb,
  mutate,
  mutationsArb,
  statementArb,
  utf8,
} from "./arbitraries.js";

// FUZZ_REGRESSIONS sends the files elsewhere, for a run that is not against the pinned oracle.
const { FUZZ_REGRESSIONS } = process.env;
const REGRESSIONS = FUZZ_REGRESSIONS ?? fileURLToPath(new URL("./regressions/", import.meta.url));

// --- inputs ---

const maxArb = fc.oneof(
  { weight: 6, arbitrary: fc.constant(1 << 16) },
  { weight: 1, arbitrary: fc.nat(80) },
);

const jcsInputArb: fc.Arbitrary<Input> = fc
  .tuple(docBytesArb, maxArb, fc.integer({ min: -2, max: 2 }), fc.boolean())
  .map(([doc, max, near, useNear]) => ({
    op: "jcs",
    doc: hex(doc),
    max: useNear ? Math.max(0, doc.length + near) : max,
  }));

const stmtFields = ["deployment", "host", "proposal", "capability", "jobVersion"] as const;

const stmtInputArb: fc.Arbitrary<Input> = fc
  .tuple(
    statementArb,
    fc.nat(14),
    badIdentifierArb,
    fc.integer({ min: -(2 ** 60), max: 2 ** 60 }),
    fc.nat(80),
    fc.boolean(),
  )
  .map(([s, which, bad, time, nonceLen, zero]): Input => {
    const base: StmtIn = {
      suite: s.suite,
      deployment: s.deployment,
      host: s.host,
      proposal: s.proposal,
      capability: s.capability,
      argsHash: hex(s.argsHash),
      evidenceHash: hex(s.evidenceHash),
      jobVersion: s.jobVersion,
      nonce: hex(s.nonce),
      issuedAt: s.issuedAt,
      expiresAt: s.expiresAt,
    };
    // Go's time.Unix takes an int64: only integers travel (JSON writes them exactly below 1e21).
    const t = Number.isSafeInteger(time) ? time : Math.trunc(time / 1024) * 1024;
    switch (which) {
      case 0:
      case 1:
      case 2:
      case 3:
      case 4:
        return { op: "stmt", s: { ...base, [stmtFields[which] as string]: bad } };
      case 5:
        return { op: "stmt", s: { ...base, suite: bad } };
      case 6:
        return { op: "stmt", s: { ...base, argsHash: zero ? "00".repeat(32) : base.argsHash } };
      case 7:
        return {
          op: "stmt",
          s: { ...base, evidenceHash: zero ? "00".repeat(32) : base.evidenceHash },
        };
      case 8:
        return { op: "stmt", s: { ...base, nonce: "ab".repeat(nonceLen) } };
      case 9:
        return { op: "stmt", s: { ...base, issuedAt: t } };
      case 10:
        return { op: "stmt", s: { ...base, expiresAt: t } };
      case 11:
        return { op: "stmt", s: { ...base, expiresAt: base.issuedAt } };
      default:
        return { op: "stmt", s: base };
    }
  });

const b64 = (n: number, fill: number) => encodeBase64Url(new Uint8Array(n).fill(fill));

type Obj = Record<string, unknown>;
type Part = "receipt" | "statement" | "webauthn";

/**
 * Ways to damage one member of a receipt, at the level of its JSON: the part, the member, and the
 * value to put there (undefined deletes it; a function takes a random JSON text).
 */
const RECEIPT_EDITS: readonly (readonly [Part, string, unknown])[] = [
  ["statement", "issuedAt", (v: string) => JSON.parse(v)],
  ["statement", "nonce", undefined],
  ["statement", "extra", 1],
  ["receipt", "factors", []],
  ["receipt", "keyId", (v: string) => v],
  ["statement", "argsHash", `${b64(32, 1)}=`],
  ["statement", "argsHash", b64(32, 0)],
  ["statement", "nonce", b64(15, 7)],
  ["statement", "nonce", "AQ+/AQ=="],
  ["statement", "argsHash", `${b64(32, 1).slice(0, -1)}B`],
  ["statement", "type", "g3deon.approvals.Approval"],
  ["statement", "suite", "webauthn-es384"],
  ["statement", "host", (v: string) => v],
  ["webauthn", "signature", b64(73, 1)],
  ["webauthn", "authenticatorData", b64(36, 1)],
  ["webauthn", "clientDataJSON", ""],
  ["receipt", "webauthn", []],
  ["statement", "expiresAt", -1],
  ["statement", "issuedAt", 9007199254740991],
];

function applyEdit(doc: Obj, edit: readonly [Part, string, unknown], v: string): void {
  const [part, member, value] = edit;
  const target = part === "receipt" ? doc : doc[part];
  if (typeof target !== "object" || target === null || Array.isArray(target)) return;
  const o = target as Obj;
  if (value === undefined) delete o[member];
  else o[member] = typeof value === "function" ? (value as (v: string) => unknown)(v) : value;
}

const receiptInputArb: fc.Arbitrary<Input> = fc
  .tuple(
    statementArb,
    fc.array(fc.tuple(fc.nat(RECEIPT_EDITS.length - 1), jsonTextArb), { maxLength: 2 }),
    fc.option(mutationsArb, { freq: 3 }),
    fc.integer({ min: 37, max: 1100 }),
    fc.integer({ min: 0, max: 4200 }),
    fc.integer({ min: 6, max: 75 }),
  )
  .map(([s, edits, bytes, authLen, cdLen, sigLen]): Input => {
    const json = statementJson(s);
    const doc: Obj = {
      keyId: "k_9f2c",
      statement: JSON.parse(json.ok ? json.value : "{}"),
      webauthn: {
        authenticatorData: b64(authLen, 2),
        clientDataJSON: b64(cdLen, 3),
        signature: b64(sigLen, 4),
      },
    };
    for (const [i, v] of edits) {
      try {
        const edit = RECEIPT_EDITS[i];
        if (edit !== undefined) applyEdit(doc, edit, v);
      } catch {
        // A value JSON.parse refuses leaves the member as it was.
      }
    }
    const text = JSON.stringify(doc);
    return { op: "receipt", doc: hex(bytes === null ? utf8(text) : mutate(utf8(text), bytes)) };
  });

const inputArb: fc.Arbitrary<Input> = fc.oneof(
  { weight: 6, arbitrary: jcsInputArb },
  { weight: 2, arbitrary: stmtInputArb },
  { weight: 2, arbitrary: receiptInputArb },
);

// --- the run ---

async function main(): Promise<void> {
  const { n, seed, batch } = driverArgs(process.argv.slice(2));
  const bin = buildOracle("oracle-approvals");
  const oracle = new Oracle(bin);
  const [version] = await oracle.ask([{ op: "version" }]);
  process.stdout.write(
    `approvals fuzz-diff: n=${n} seed=${seed} oracle ${field(version ?? {}, "go")} unicode ${field(version ?? {}, "unicode")}\n`,
  );
  const started = performance.now();
  const counts: Record<string, { total: number; ok: number }> = {};
  let mismatches = 0;
  let done = 0;
  for (let b = 0; done < n; b++) {
    const size = Math.min(batch, n - done);
    const inputs = fc.sample(inputArb, { numRuns: size, seed: (seed + b * 7919) | 0 });
    const answers = await oracle.ask(inputs);
    inputs.forEach((input, i) => {
      const go = answers[i] as Answer;
      const ts = tsAnswer(input);
      const c = counts[input.op] ?? { total: 0, ok: 0 };
      counts[input.op] = c;
      c.total++;
      if (field(ts, "ok") === true) c.ok++;
      const diff = field(go, "panic") !== undefined ? ["panic"] : differences(go, ts);
      if (diff.length === 0) return;
      mismatches++;
      const path = saveRegression(REGRESSIONS, input.op, {
        found: new Date().toISOString().slice(0, 10),
        seed,
        known: null,
        fields: diff,
        input,
        go,
        ts,
      });
      process.stdout.write(`MISMATCH ${input.op} on ${diff.join(",")}: ${path}\n`);
      if (mismatches <= 20)
        process.stdout.write(`  go ${JSON.stringify(go)}\n  ts ${JSON.stringify(ts)}\n`);
    });
    done += size;
    if (b % 20 === 19)
      process.stdout.write(
        `  ${done}/${n} (${Math.round((performance.now() - started) / 1000)} s)\n`,
      );
  }
  oracle.close();
  const seconds = ((performance.now() - started) / 1000).toFixed(1);
  process.stdout.write(
    `approvals fuzz-diff: ${done} inputs in ${seconds} s, ${mismatches} mismatches\n`,
  );
  for (const [op, c] of Object.entries(counts)) {
    process.stdout.write(`  ${op}: ${c.total} (${c.ok} accepted)\n`);
  }
  process.exitCode = mismatches === 0 ? 0 : 1;
}

await main();
