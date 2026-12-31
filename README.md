![pkgs-ts: written once, read the same everywhere](assets/banner.png)

# pkgs-ts

Shared TypeScript packages for G3deon's projects: the browser and Node side of
[`pkgs`](https://github.com/g3deon/pkgs), G3deon's Go packages. Where a rule must hold in the front end
exactly as it holds on the server (what a person approves, what a permission allows), it is written
here once, in the same style, and tested against the same vectors as its Go twin, so both sides read
the same bytes the same way.

## Packages

| Package | What it does | Go twin |
|---|---|---|
| [`@g3deon/approvals`](packages/approvals) | The canonical form (RFC 8785, integers only, a strict reader) and the statement and challenge a person signs with a passkey, and the checks an app makes so it shows exactly what is signed | `approvals` |
| [`@g3deon/permissions`](packages/permissions) | Permission checks in the front end that agree with the server's: the grammar, catalogs, grant sets from strict JSON with scopes and denials, and a pure `allows` that denies by default | [`permissions`](https://github.com/g3deon/pkgs/tree/main/permissions) |

Each has its own README with installation, the API, how it reads untrusted input, its errors, its
security notes and its measured performance. Both are written from the Go source and tested against it.

### `approvals`

The app is where a person is shown what a passkey is about to sign, and the challenge commits to hashes
the person cannot read. `@g3deon/approvals` rebuilds the challenge from the arguments and the evidence
the app is about to display, with the same strict reader, the same canonical form and the same bytes as
the server, and refuses the ceremony when they differ. It follows the approvals package of the Go `pkgs` at
the tag `approvals/v0.1.0`, second factors included; the commit these tests come from is in
[`fixtures/sources.json`](fixtures/sources.json).

```ts
import { argsHash, reviewApproval } from "@g3deon/approvals";
import { canonicalize } from "@g3deon/approvals/jcs";
```

### `permissions`

The front end is never the source of truth for authorization: these checks decide what the interface
offers, and the server decides what is allowed, by the same rule. `@g3deon/permissions` is that rule,
pinned by the Go package's vectors. There is no role model in it (as in Go): whoever assigns grants
expands roles into a flat set before an interface sees it.

```ts
import { allows, mustRequire, parseSet } from "@g3deon/permissions";
```

## Rules

- Each package passes its Go twin's test vectors byte for byte; a vector that fails here is a bug in
  one of the two, never a difference to keep. The vectors are the Go repository's own files, and a
  differential corpus made by running the real Go packages is replayed too
  ([`fixtures`](fixtures)).
- Each package is published on its own, so an app installs only what it uses.
- No runtime dependencies unless a benchmark kept in the repository justifies one. There are none.

## Tests

Each kind of test answers a different question, and they all run from the root:

| Kind | Where | What it shows | Run with |
|---|---|---|---|
| Go vectors | `packages/*/tests/vectors.test.ts` | the Go twin's own vector files pass byte for byte | `bun run check` |
| Differential | `packages/*/tests/differential.test.ts` | what the real Go packages answered to a large deterministic corpus, replayed | `bun run check` |
| Live Go oracle | `packages/*/tests/fuzz/diff.ts`, `tools/fuzz-oracle` | fresh random inputs sent to a Go program built with go1.27.4: no mismatch | `just fuzz-diff 300000` |
| Properties | `packages/*/tests/fuzz`, `packages/permissions/tests/property.test.ts` | fast-check properties of the reader, the canonical form, statements, the display and the decisions | `just fuzz 200000` |
| Blind | `packages/*/tests/blind` | tests written by an agent that saw only the public types, the READMEs and the Go specs | `bun run check` |
| Security, hostile input | `tests/security.test.ts`, `tests/hardening.test.ts` | prototype pollution, run-time types, lists that change between reads, a set keeping its document | `bun run check` |
| Performance | `tests/performance.test.ts`, `tests/allocation.test.ts` | cost grows linearly with the document, hot paths allocate nothing, no copy while hashing | `bun run check` |
| Examples | `tests/examples*`, `tests/readme.test.ts` | every example in a README compiles, runs and is shown exactly as run | `bun run check` |

The reasons behind each finding, and the test that pins it, are in
[`docs/testing`](docs/testing/2026-12-05-pr1-coverage.md) and [`docs/fuzz`](docs/fuzz/2026-12-05-pr1-fuzz.md).

## Benchmarks

`bun run bench` prints each package's benchmarks once (mitata, on the built package, in plain Node).
`just bench-save` runs them five times under Node and Bun, interleaved, and keeps the raw output, the
median table and the bundle sizes in [`docs/bench`](docs/bench). The session of 2026-12-05 (an Apple M5,
macOS, Node 24.19.0, Bun 1.4.4) gave, in Node:

| | Median |
|---|---:|
| `allows` (a permission check) | 6 to 18 ns, no allocation |
| `parseSet`, a typical set of 28 entries | 10 µs |
| `jcs.parse`, 100 B of arguments | 0.71 µs (`JSON.parse`: 0.24 µs) |
| `argsHash`, 100 B of arguments | 2.2 µs |
| `statementChallenge` | 2.3 µs |
| `reviewApproval`, typical | 10 µs |
| Bundle, minified and gzipped | 12.0 KB approvals, 7.7 KB permissions, no dependency |

Every benchmark kept in the repository comes from this one machine, at rest (a median of 1.5 percent
busy under Node and 1 under Bun) and plugged in; the runs of one line differ from each other by a
median of 3 percent under Node and under Bun. Compare lines of one table, never sessions or
machines. Each package's README has the full table, what it was compared with, and what each
optimization cost or gained; a claim that a benchmark did not reproduce was taken out.

## Agents

[`CLAUDE.md`](CLAUDE.md) holds the instructions for every coding agent here, and `skills-lock.json`
pins their skills. `just skills` restores them with `g3`, from [`g3deon/tools`](https://github.com/g3deon/tools).

## Repository

```
packages/approvals     @g3deon/approvals
packages/permissions   @g3deon/permissions
fixtures/              the Go twins' vectors and differential answers, with where each comes from
tools/                 the Go programs that make the differential fixtures and the folding table
scripts/               gen-fixtures.sh and the README example sync
```

Bun workspaces, TypeScript in strict mode (`noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`),
Biome, Vitest. From the root:

```sh
just install       # dependencies
just check         # lint, type check, tests, build
just bench         # the benchmarks of each package
```

The tests need nothing but Node: the Go fixtures are committed. Regenerating them needs Go and a checkout
of `g3deon/pkgs` ([`fixtures/README.md`](fixtures/README.md)).

## Credits

The banner's photograph, "Deep blue Cozumel 2018", is from
[Wikimedia Commons](https://commons.wikimedia.org/wiki/File:Deep_blue_cozumel_2018.jpg), dedicated to the
public domain (CC0). The banner is drawn by `g3 banner assets/banner.json`.
