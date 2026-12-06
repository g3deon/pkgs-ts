import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const here = (path: string): string => fileURLToPath(new URL(path, import.meta.url));
const readme = readFileSync(here("../README.md"), "utf8");

/** The code blocks of the README that start with `// example: name`, by name. */
function readmeExamples(): Map<string, string> {
  const blocks = new Map<string, string>();
  for (const match of readme.matchAll(/```ts\n([\s\S]*?)```/g)) {
    const code = match[1] ?? "";
    const first = /^\/\/ example: (\S+)\n/.exec(code);
    if (first?.[1] !== undefined) blocks.set(first[1], code);
  }
  return blocks;
}

const files = readdirSync(here("./examples")).filter((f) => f.endsWith(".ts"));

describe("README examples", () => {
  const blocks = readmeExamples();

  it("has one block per example file, and no block without a file", () => {
    const names = files.map((f) => {
      const first = /^\/\/ example: (\S+)\n/.exec(readFileSync(here(`./examples/${f}`), "utf8"));
      return first?.[1];
    });
    expect([...blocks.keys()].sort()).toEqual(names.slice().sort());
    expect(blocks.size).toBe(files.length);
  });

  it("shows exactly the code that is compiled and run here", () => {
    for (const f of files) {
      const source = readFileSync(here(`./examples/${f}`), "utf8");
      const name = /^\/\/ example: (\S+)\n/.exec(source)?.[1] ?? "";
      expect(blocks.get(name), f).toBe(source);
    }
  });

  it("quickstart", async () => {
    const m = await import("./examples/quickstart.js");
    expect(m.canRetry).toBe(true);
    expect(m.editable).toEqual([true, false, false]);
    expect(m.ownEight).toBe(true);
  });

  it("lists", async () => {
    const m = await import("./examples/lists.js");
    expect(m.answer).toBe("(id IN (12, 7) OR (owner = caller AND id NOT IN (9)))");
    expect(m.visible).toEqual([true, false, true, false]);
  });

  it("catalog", async () => {
    const m = await import("./examples/catalog.js");
    expect(m.checkReason).toBe("atta:agents.edit.own: Scope not admitted");
    expect(m.admitted).toBe(
      '[{"permission":"atta:agents.edit.selected","resources":["12"]},"atta:jobs.retry"]',
    );
    expect(m.refused).toEqual([
      "atta:agents.edit.own (Scope not admitted)",
      "atta:reports.read (Unknown permission)",
    ]);
  });

  it("errors", async () => {
    const m = await import("./examples/errors.js");
    expect(m.message).toBe("91801 Invalid permission reason=Invalid character");
    expect(m.kind).toBe("invalid_permission");
    expect(m.where).toBe("Invalid resource, grant 1, resource 1");
    expect(m.twiceReason).toBe("Malformed JSON");
  });

  it("two requirements", async () => {
    const m = await import("./examples/twoRequirements.js");
    expect(m.naive).toBe(true);
    expect(m.careful).toBe(false);
  });
});
