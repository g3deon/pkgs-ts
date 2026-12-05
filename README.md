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
the server, and refuses the ceremony when they differ. The approvals package of the Go `pkgs` is on the
`feat/approvals` branch of that repository and not yet merged; the commit these tests come from is in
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
bun install
bun run check      # lint, type check, tests, build
bun run bench      # the benchmarks of each package
```

The tests need nothing but Node: the Go fixtures are committed. Regenerating them needs Go and a checkout
of `g3deon/pkgs` ([`fixtures/README.md`](fixtures/README.md)).

## Credits

The banner's photograph, "Deep blue Cozumel 2018", is from
[Wikimedia Commons](https://commons.wikimedia.org/wiki/File:Deep_blue_cozumel_2018.jpg), dedicated to the
public domain (CC0). The banner is drawn by `g3 banner assets/banner.json`.
