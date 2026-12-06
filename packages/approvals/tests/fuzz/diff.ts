/**
 * The live Go\u2194TypeScript differential fuzzer of approvals: `just fuzz-diff N` (or
 * `bun packages/approvals/tests/fuzz/diff.ts N [--seed S]`). It generates N inputs (documents for
 * the strict reader, statements and receipts with and without second factors, client data), asks the Go oracle (tools/fuzz-oracle, built against the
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
  anyStatementArb,
  badIdentifierArb,
  clientDataNameArb,
  docBytesArb,
  factorListArb,
  jsonTextArb,
  mutate,
  mutationsArb,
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
    anyStatementArb,
    fc.nat(17),
    badIdentifierArb,
    fc.integer({ min: -(2 ** 60), max: 2 ** 60 }),
    fc.nat(80),
    fc.boolean(),
    factorListArb,
    fc.constantFrom(
      "webauthn-es256",
      "webauthn-es256+factors",
      "webauthn-es384",
      "WEBAUTHN-ES256+FACTORS",
    ),
  )
  .map(([s, which, bad, time, nonceLen, zero, factors, suite]): Input => {
    const base: StmtIn = {
      suite: s.suite,
      deployment: s.deployment,
      host: s.host,
      proposal: s.proposal,
      capability: s.capability,
      argsHash: hex(s.argsHash),
      evidenceHash: hex(s.evidenceHash),
      jobVersion: s.jobVersion,
      ...(s.factors === undefined ? {} : { factors: s.factors }),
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
      case 12:
      case 13: {
        // Another factor list, with or without another suite: the coupling and the list rule.
        // Only a list of strings travels (Go reads []string); the TypeScript side gets the same.
        const list = Array.isArray(factors)
          ? factors.filter((f) => typeof f === "string")
          : undefined;
        const { factors: _drop, ...rest } = base;
        return {
          op: "stmt",
          s: {
            ...rest,
            ...(list === undefined ? {} : { factors: list }),
            ...(which === 13 ? { suite } : {}),
          },
        };
      }
      case 14:
        // Two faults: the factors and a text field, so their order is compared.
        return {
          op: "stmt",
          s: { ...base, factors: ["sms"], [stmtFields[nonceLen % 5] as string]: bad },
        };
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
  // The second factor (DEVOPS-575): the statement's list and the receipt's proofs.
  ["statement", "factors", undefined],
  ["statement", "factors", ["otp"]],
  ["statement", "factors", []],
  ["statement", "factors", ["otp", "otp"]],
  ["statement", "factors", ["sms"]],
  ["statement", "factors", "otp"],
  ["statement", "factors", (v: string) => JSON.parse(v)],
  ["statement", "suite", "webauthn-es256"],
  ["statement", "suite", "webauthn-es256+factors"],
  ["receipt", "factors", undefined],
  ["receipt", "factors", [{ proof: b64(16, 9), type: "otp" }]],
  ["receipt", "factors", [{ proof: b64(1024, 9), type: "otp" }]],
  ["receipt", "factors", [{ proof: b64(1025, 9), type: "otp" }]],
  ["receipt", "factors", [{ proof: `${b64(16, 9)}=`, type: "otp" }]],
  ["receipt", "factors", [{ proof: "", type: "otp" }]],
  ["receipt", "factors", [{ proof: b64(16, 9), type: "sms" }]],
  ["receipt", "factors", [{ proof: b64(16, 9), type: "otp", x: 1 }]],
  ["receipt", "factors", [{ type: "otp" }]],
  [
    "receipt",
    "factors",
    [
      { proof: b64(16, 9), type: "otp" },
      { proof: b64(16, 9), type: "otp" },
    ],
  ],
  ["receipt", "factors", Array(5).fill({ proof: b64(4, 9), type: "otp" })],
  ["receipt", "factors", (v: string) => JSON.parse(v)],
  ["receipt", "factors", {}],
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
    anyStatementArb,
    fc.array(fc.tuple(fc.nat(RECEIPT_EDITS.length - 1), jsonTextArb), { maxLength: 2 }),
    fc.option(mutationsArb, { freq: 3 }),
    fc.integer({ min: 37, max: 1100 }),
    fc.integer({ min: 0, max: 4200 }),
    fc.integer({ min: 6, max: 75 }),
    fc.integer({ min: 1, max: 1100 }),
  )
  .map(([s, edits, bytes, authLen, cdLen, sigLen, proofLen]): Input => {
    const json = statementJson(s);
    const doc: Obj = {
      // A factor statement's proof; its length is sometimes past the limit.
      ...(s.factors === undefined ? {} : { factors: [{ proof: b64(proofLen, 8), type: "otp" }] }),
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

/** Client data: the honest form, a member near one of the five names, and damaged bytes. */
const CLIENT_ORIGINS = ["https://app.example.org", "https://other.example.org:8443"];

const clientInputArb: fc.Arbitrary<Input> = fc
  .tuple(
    fc.uint8Array({ minLength: 1, maxLength: 48 }),
    fc.oneof(
      { weight: 2, arbitrary: fc.constant<(readonly [string, string])[]>([]) },
      // The members the checks read, exactly: crossOrigin and topOrigin reach their own checks.
      {
        weight: 1,
        arbitrary: fc.array(
          fc.tuple(
            fc.constantFrom("crossOrigin", "topOrigin", "extra"),
            fc.constantFrom("false", "true", `"x"`),
          ),
          { maxLength: 2 },
        ),
      },
      {
        weight: 3,
        arbitrary: fc.array(
          fc.tuple(clientDataNameArb, fc.constantFrom("false", "true", "1", `"x"`, "null", "[]")),
          { minLength: 1, maxLength: 3 },
        ),
      },
    ),
    fc.constantFrom("webauthn.get", "webauthn.get", "webauthn.get", "webauthn.create"),
    fc.oneof(fc.constant(0), fc.constant(1), fc.nat(3)),
    fc.option(mutationsArb, { freq: 5 }),
    fc.boolean(),
  )
  .map(([challenge, extra, type, originAt, bytes, shuffle]): Input => {
    const origin = [
      "https://app.example.org",
      "https://other.example.org:8443",
      "https://evil.example",
      "https://app.example.org/",
    ][originAt] as string;
    const members = [
      `"type":${JSON.stringify(type)}`,
      `"challenge":"${encodeBase64Url(challenge)}"`,
      `"origin":${JSON.stringify(origin)}`,
      ...extra.map(([name, value]) => `${JSON.stringify(name)}:${value}`),
    ];
    if (shuffle) members.reverse();
    const text = `{${members.join(",")}}`;
    return {
      op: "client",
      doc: hex(bytes === null ? utf8(text) : mutate(utf8(text), bytes)),
      challenge: hex(challenge),
      origins: CLIENT_ORIGINS,
    };
  });

const inputArb: fc.Arbitrary<Input> = fc.oneof(
  { weight: 6, arbitrary: jcsInputArb },
  { weight: 2, arbitrary: stmtInputArb },
  { weight: 3, arbitrary: receiptInputArb },
  { weight: 2, arbitrary: clientInputArb },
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
  const outcomes: Record<string, Record<string, number>> = {};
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
      const o = outcomes[input.op] ?? {};
      outcomes[input.op] = o;
      const key = outcomeOf(go);
      o[key] = (o[key] ?? 0) + 1;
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
    // What Go answered, by outcome, so a run shows which rules its inputs reached (jcs has too many).
    if (op === "jcs") continue;
    const sorted = Object.entries(outcomes[op] ?? {}).sort((a, b) => b[1] - a[1]);
    for (const [key, count] of sorted) process.stdout.write(`    ${count} ${key}\n`);
  }
  process.exitCode = mismatches === 0 ? 0 : 1;
}

/** One answer of the oracle as an outcome: accepted (with or without factors) or the refusal. */
function outcomeOf(a: Answer): string {
  if (field(a, "ok") === true) {
    const s = field(a, "s") as { factors?: unknown } | undefined;
    const proofs = field(a, "proofs");
    return s?.factors !== undefined || proofs !== undefined ? "ok, with factors" : "ok";
  }
  const check = field(a, "check");
  if (typeof check === "string") return `check=${check}`;
  const msg = String(field(a, "msg") ?? field(a, "panic") ?? "?");
  return msg.replace(/^\d+ [^=]*? (?=\w+=)/, "");
}

await main();
