import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { type Answer, differences, field, type Input, tsAnswer } from "./answer.js";

/**
 * Replays every mismatch the live differential (diff.ts) saved: the TypeScript answer must equal the
 * Go answer recorded in the file. An entry whose `known` names a finding is a bug not fixed yet; it
 * runs as `it.fails`, so the suite stays green and flags the fix (then set `known` to null).
 */
interface Regression {
  readonly known: string | null;
  readonly input: Input;
  readonly go: Answer;
}

const DIR = new URL("./regressions/", import.meta.url);
const files = readdirSync(DIR)
  .filter((f) => f.endsWith(".json"))
  .sort();

describe("saved Go differential regressions (permissions)", () => {
  it("every saved regression is readable", () => {
    for (const f of files) {
      const r = JSON.parse(readFileSync(new URL(f, DIR), "utf8")) as Regression;
      expect(r.input).toBeDefined();
      expect(r.go).toBeDefined();
    }
  });

  for (const f of files) {
    const r = JSON.parse(readFileSync(new URL(f, DIR), "utf8")) as Regression;
    const check = () => {
      expect(field(r.go, "panic")).toBeUndefined();
      expect(differences(r.go, tsAnswer(r.input))).toEqual([]);
    };
    if (r.known === null) it(`${f} agrees with Go`, check);
    else it.fails(`${f} agrees with Go (known: ${r.known})`, check);
  }
});
