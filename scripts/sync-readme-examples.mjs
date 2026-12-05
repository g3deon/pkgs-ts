// Copies each package's examples into the README blocks that show them.
//
//   node scripts/sync-readme-examples.mjs
//
// A README block that shows an example starts with its path as a comment (`// examples/x.ts`); the
// tests fail when the block and the file differ, because the examples are what is compiled and run.
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const packages = join(import.meta.dirname, "..", "packages");
for (const name of readdirSync(packages)) {
  const readme = join(packages, name, "README.md");
  let text;
  try {
    text = readFileSync(readme, "utf8");
  } catch {
    continue;
  }
  const next = text.replace(
    /```ts\n(\/\/ examples\/([\w./-]+\.ts))\n[\s\S]*?```/g,
    (block, _first, file) => {
      let source;
      try {
        source = readFileSync(
          join(packages, name, "examples", file.replace(/^examples\//, "")),
          "utf8",
        );
      } catch {
        return block;
      }
      return `\`\`\`ts\n${source.replace(/\n$/, "")}\n\`\`\``;
    },
  );
  if (next !== text) {
    writeFileSync(readme, next);
    console.log(`updated ${name}/README.md`);
  }
}
