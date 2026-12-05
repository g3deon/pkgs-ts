# G3deon pkgs-ts

TypeScript twins of two Go packages of `g3deon/pkgs`: `approvals` and `permissions`. A rule written
here must read the same bytes and give the same answer as its Go twin. See the README for what each
package does and `docs/` for the testing and benchmark records.

## Tools

- `g3 tools` lists G3deon's shared tools. Use them before writing your own scripts.
- Run `just check` (lint, type check, tests, build) before reporting work as done. Fix what it reports.
- `g3 skills add <group|skill>` adds skills; `just skills` restores this project's.

## What the checks cannot tell you

- The Go repository is the specification. A vector or a differential case that fails here is a bug in
  one of the two sides, never a difference to keep. Never edit a file under `fixtures/` by hand:
  copy the Go file, or regenerate it (`fixtures/README.md`), and record the commit and sha256 in
  `fixtures/sources.json`.
- Go is pinned to go1.27.4 (Unicode 17.0.0) for the fixtures, the folding table and the bidi table.
  A newer Go that moves Unicode needs `tools/foldtable` and `tools/bidi-table` run again in the same
  change that moves the Go twin.
- The approval display is a security control: what a person sees must be what is signed. Any change
  to `display.ts`, the reader or the statement keeps the blind and fuzz tests for it passing.
- Source files are ASCII: write a non-ASCII character as an escape, so an invisible one can never hide
  in the code. `git diff` is not enough to see one.
- No runtime dependency unless a benchmark kept in the repository justifies it. Do not weaken
  `tsconfig.base.json` or a test to make something pass.
- A claim about speed or memory comes with its benchmark or test and with where it was measured. The
  numbers in `docs/bench/` are only meant for comparing runs on the same machine.

## Process

- Start every feature or design change with the `brainstorming` skill and turn the result into a plan
  with the `writing-plans` skill.
- Write a failing test first with the `test-driven-development` skill. Debug with the
  `systematic-debugging` skill.
- Apply the `verification-before-completion` skill before claiming success.
- Blind tests (`packages/*/tests/blind`) are written by an agent that sees only the public types, the
  READMEs and the Go specs, never the code or the other tests. A test is edited only if it contradicts
  the package's own design.
- Ask when an unanswered requirement changes what gets built.

## Repository

- Tests live in `packages/<name>/tests/`; the Go twin's vectors and differential answers in `fixtures/`.
- Make commits and push only when asked. Branch first on `main` and use scoped Conventional Commits.
- Answer the user in Spanish. Write code, comments and documentation in English.
- Write the brand as G3deon. Publish only verified claims and omit client names from public material.
