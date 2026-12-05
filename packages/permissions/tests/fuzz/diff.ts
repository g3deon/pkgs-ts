/**
 * The live Go\u2194TypeScript differential fuzzer of permissions: `just fuzz-diff N` (or
 * `bun packages/permissions/tests/fuzz/diff.ts N [--seed S]`). It generates N inputs (permission
 * texts, requirements, catalogs, and set documents asked every requirement, can, coverage, denied,
 * checkSet and admit), asks the Go oracle (tools/fuzz-oracle) and this package, and compares
 * accept/refuse, the fault text, canonical documents and every decision. Mismatches are printed and
 * saved under regressions/, which regressions.fuzz.test.ts replays. Not part of `bun run check`.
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
import { type Answer, differences, field, type Input, tsAnswer } from "./answer.js";
import {
  anyPermissionArb,
  anyResourceArb,
  BAD_PERMISSIONS,
  BAD_RESOURCES,
  catalogDocArb,
  FIXED_CATALOGS,
  mutate,
  mutationsArb,
  PROBES,
  QUERY_TEXTS,
  setBytesArb,
  utf8,
} from "./arbitraries.js";

// FUZZ_REGRESSIONS sends the files elsewhere, for a run that is not against the pinned oracle.
const { FUZZ_REGRESSIONS } = process.env;
const REGRESSIONS = FUZZ_REGRESSIONS ?? fileURLToPath(new URL("./regressions/", import.meta.url));

/** Strings travel to Go as JSON: a lone surrogate would arrive as U+FFFD, so none is sent. */
const wellFormed = (s: string): boolean =>
  !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(s);

const goodBad = <T extends string>(xs: readonly T[]) => xs.filter(wellFormed);

const FIXED_QUERIES: readonly (readonly [string, string])[] = QUERY_TEXTS.flatMap((t) => [
  [t, ""] as const,
  ...PROBES.map((p) => [t, p] as const),
]);
const CANS = [...QUERY_TEXTS, ...goodBad(BAD_PERMISSIONS)];
const SCOPES = [...QUERY_TEXTS, ...goodBad(BAD_PERMISSIONS).slice(0, 8)];
const PROBE_LIST = [...PROBES, ...goodBad(BAD_RESOURCES)];
const CATALOGS = FIXED_CATALOGS.map((c) => hex(utf8(c)));

const catalogBytesArb = fc.oneof(
  { weight: 4, arbitrary: catalogDocArb.map(utf8) },
  { weight: 2, arbitrary: fc.tuple(catalogDocArb, mutationsArb).map(([t, m]) => mutate(t, m)) },
  { weight: 1, arbitrary: fc.uint8Array({ maxLength: 40 }) },
);

const inputArb: fc.Arbitrary<Input> = fc.oneof(
  {
    weight: 6,
    arbitrary: fc
      .tuple(
        setBytesArb,
        fc.array(
          fc
            .tuple(anyPermissionArb, anyResourceArb)
            .filter(([p, r]) => wellFormed(p) && wellFormed(r)),
          {
            maxLength: 6,
          },
        ),
        catalogDocArb,
      )
      .map(
        ([doc, extra, cat]): Input => ({
          op: "set",
          doc: hex(doc),
          queries: [...FIXED_QUERIES, ...extra],
          cans: CANS,
          scopes: SCOPES,
          probes: PROBE_LIST,
          catalogs: [...CATALOGS, hex(utf8(cat))],
        }),
      ),
  },
  {
    weight: 2,
    arbitrary: anyPermissionArb.filter(wellFormed).map((text): Input => ({ op: "perm", text })),
  },
  {
    weight: 2,
    arbitrary: fc
      .tuple(anyPermissionArb, fc.oneof(anyResourceArb, fc.constant("")))
      .filter(([p, r]) => wellFormed(p) && wellFormed(r))
      .map(([perm, res]): Input => ({ op: "req", perm, res })),
  },
  { weight: 2, arbitrary: catalogBytesArb.map((d): Input => ({ op: "catalog", doc: hex(d) })) },
);

async function main(): Promise<void> {
  const { n, seed, batch } = driverArgs(process.argv.slice(2));
  const oracle = new Oracle(buildOracle("oracle-permissions"));
  const [version] = await oracle.ask([{ op: "version" }]);
  process.stdout.write(
    `permissions fuzz-diff: n=${n} seed=${seed} oracle ${field(version ?? {}, "go")}\n`,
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
      if (mismatches <= 10) {
        const pick = (a: Answer) => JSON.stringify(Object.fromEntries(diff.map((k) => [k, a[k]])));
        process.stdout.write(`  go ${pick(go)}\n  ts ${pick(ts)}\n`);
      }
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
    `permissions fuzz-diff: ${done} inputs in ${seconds} s, ${mismatches} mismatches\n`,
  );
  for (const [op, c] of Object.entries(counts)) {
    process.stdout.write(`  ${op}: ${c.total} (${c.ok} accepted)\n`);
  }
  process.exitCode = mismatches === 0 ? 0 : 1;
}

await main();
