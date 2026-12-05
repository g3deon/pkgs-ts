/**
 * The TypeScript side of the Go oracle: builds tools/fuzz-oracle with the pinned toolchain, starts it,
 * and sends it batches of JSON-line requests. Used by packages/*\/tests/fuzz/diff.ts (`just fuzz-diff`),
 * never by the normal test run.
 */
import { type ChildProcessWithoutNullStreams, execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

const DIR = fileURLToPath(new URL(".", import.meta.url));
/** The toolchain the fold table and the static fixtures were made with (fixtures/sources.json). */
const { FUZZ_GOTOOLCHAIN } = process.env;
export const GOTOOLCHAIN = FUZZ_GOTOOLCHAIN ?? "go1.26.4";

export type OracleAnswer = Record<string, unknown> & { readonly panic?: string };

/**
 * Builds the oracle and returns the path of its binary. Each driver names its own binary: Windows will
 * not let one build overwrite an executable another driver is running.
 */
export function buildOracle(name = "oracle"): string {
  const bin = join(DIR, "bin", process.platform === "win32" ? `${name}.exe` : name);
  mkdirSync(join(DIR, "bin"), { recursive: true });
  execFileSync("go", ["build", "-o", bin, "."], {
    cwd: DIR,
    env: { ...process.env, GOTOOLCHAIN },
    stdio: ["ignore", "inherit", "inherit"],
  });
  return bin;
}

export class Oracle {
  readonly #child: ChildProcessWithoutNullStreams;
  readonly #waiting: ((line: string) => void)[] = [];
  readonly #early: string[] = [];

  constructor(bin: string) {
    this.#child = spawn(bin, [], { stdio: ["pipe", "pipe", "pipe"] });
    this.#child.stderr.pipe(process.stderr);
    const lines = createInterface({
      input: this.#child.stdout,
      crlfDelay: Number.POSITIVE_INFINITY,
    });
    lines.on("line", (line) => {
      const next = this.#waiting.shift();
      if (next === undefined) this.#early.push(line);
      else next(line);
    });
    this.#child.on("exit", (code) => {
      if (code !== 0 && code !== null) {
        process.stderr.write(`fuzz-oracle exited with ${code}\n`);
        process.exit(1);
      }
    });
  }

  /** Sends every request at once and waits for the answers, in order. */
  ask(requests: readonly object[]): Promise<OracleAnswer[]> {
    const answers = requests.map(
      () =>
        new Promise<OracleAnswer>((resolve) => {
          const take = (line: string) => resolve(JSON.parse(line) as OracleAnswer);
          const early = this.#early.shift();
          if (early === undefined) this.#waiting.push(take);
          else take(early);
        }),
    );
    this.#child.stdin.write(`${requests.map((r) => JSON.stringify(r)).join("\n")}\n`);
    return Promise.all(answers);
  }

  close(): void {
    this.#child.stdin.end();
  }
}

export const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

/** Saves a mismatch for the replay test; returns the file's path. Same input, same file. */
export function saveRegression(dir: string, kind: string, entry: object): string {
  mkdirSync(dir, { recursive: true });
  const body = JSON.stringify(entry);
  const name = `${kind}-${createHash("sha256").update(body).digest("hex").slice(0, 12)}.json`;
  const path = join(dir, name);
  writeFileSync(path, `${JSON.stringify(entry, null, 2)}\n`);
  // The repository's formatter has the last word on JSON layout, so `bun run lint` stays green.
  try {
    const biome = join(
      DIR,
      "..",
      "..",
      "node_modules",
      ".bin",
      process.platform === "win32" ? "biome.exe" : "biome",
    );
    execFileSync(biome, ["format", "--write", path], { stdio: "ignore" });
  } catch {
    // Unformatted is still a valid regression; `bun run format` fixes it.
  }
  return path;
}

/** The command-line arguments of a driver: `diff.ts [N] [--seed S] [--batch B]`. */
export function driverArgs(argv: readonly string[]): { n: number; seed: number; batch: number } {
  let n = 10_000;
  let seed = Date.now() % 2 ** 31;
  let batch = 500;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string;
    if (a === "--seed") seed = Number(argv[++i]);
    else if (a === "--batch") batch = Number(argv[++i]);
    else if (/^\d+$/.test(a)) n = Number(a);
  }
  return { n, seed, batch };
}
