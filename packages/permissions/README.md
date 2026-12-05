# @g3deon/permissions

Permission checks for the front end that agree with the server's. It is the TypeScript twin of
[`permissions`](https://github.com/g3deon/pkgs) in G3deon's Go packages: one grammar for a permission's
text, a catalog of what a service understands, a set of grants and denials for a subject, and one pure
function, `allows`, that refuses by default. It passes the vectors of its Go twin byte for byte (see
[Compatibility](#compatibility-with-the-go-twin)).

> **The front end is never the source of truth.** These checks decide what the UI shows: which button
> is enabled, which row is listed, which route renders. The server enforces every permission again on
> every call, with the Go package. Hiding a button protects nothing, and a call the server refuses must
> still be handled in the UI. Do not make a decision here that the server does not also make.

No runtime dependencies. ESM, strict TypeScript. It uses only ES2022 and the standard `TextDecoder`, so it
runs in browsers and in Node; it is tested on Node 24.

```sh
bun add @g3deon/permissions   # or: npm install @g3deon/permissions
```

## Quick start

```ts
// example: quickstart
import { allows, mustRequire, parseSet } from "@g3deon/permissions";

// The server sends the subject's grants as JSON. The strict reader refuses anything ambiguous.
const body = `["atta:jobs.retry", "atta:agents.edit.own",
  {"permission": "atta:agents.edit.selected", "resources": ["12", "7"]},
  {"permission": "atta:agents.edit.selected", "resources": ["7"], "deny": true}]`;

const parsed = parseSet(body);
if (!parsed.ok) throw parsed.error; // never fall back to "allow" on a refusal
const granted = parsed.value;

// A permission with no resource: set.can is enough.
export const canRetry = granted.can("atta:jobs.retry"); // true

// A permission on one resource: build the requirement once, then say what it is on, per row.
const edit = mustRequire("atta:agents.edit.selected");
export const editable = ["12", "7", "8"].map((id) => {
  const onAgent = edit.on(id);
  return onAgent.ok && allows(granted, onAgent.value);
}); // [true, false, false]: a denial wins over a grant

// The service says who owns the resource it loaded; an own grant answers for the caller's own.
const eight = edit.on("8");
export const ownEight = eight.ok && allows(granted, eight.value.owned(true)); // true
```

## What is here, and what is not

| Here | Not here |
|---|---|
| The grammar `service:domain.action[.scope]` and its exact errors | **Roles.** The Go package has none: whoever assigns grants expands a role into a flat set before an enforcer sees it, and this package reads that flat set. There is no role model to resolve here. |
| Grants, denials, the scopes `all` and `own` and lists of resource IDs, merged into an immutable `PermissionSet` | Users, sessions, tenants. A set is one subject's in one tenant: load what a call acts on within the caller's tenant first, then ask `allows`. |
| `allows`, `denies`, `set.can`, `set.coverage`, `set.denied` | Fetching a set from the server. |
| `Catalog`: what an issuer may assign (`check`, `checkSet`) and what an enforcer keeps (`admit`) | |
| A strict reader for set and catalog documents | |

## Permissions

A permission is the text `service:domain.action`, with an optional scope as a third segment:

```
atta:jobs.retry             an action that is not about one resource
atta:agents.edit.all        the action on every resource of the kind
atta:agents.edit.own        the action on the resources the caller owns
atta:agents.edit.selected   the action on the resources a grant lists
```

A segment is `[a-z][a-z0-9_]{0,30}`: lowercase ASCII, digits and underscore. Nothing is ever trimmed or
case-folded, so no two implementations can disagree on a normalization. The word `all` is reserved as a
service, a domain or an action, and `*` is not a character of the grammar at all, so nothing reads like a
wildcard. The scope word decides what the scope is: `all` (every resource, takes none), `own` (the
resources the caller owns, takes none), and any other word is a list: the grant carries the IDs it
covers.

Every scope of one permission selects the same kind of resource, the one its domain names
(`agents.edit.selected` and `agents.edit.own` both select agents). A different kind of resource is a
different permission (`teams.edit.selected`), never a scope.

## Grants, denials and sets

A grant is a permission and, for a list, 1 to 1,024 resource IDs of 1 to 64 bytes of `A-Za-z0-9_-`,
compared as exact text: `"7"` and `"007"` are two resources. A denial (`newDenial`, `"deny": true` in
JSON) takes access away, and always wins over every grant, `all` and ownership included:

| Denial | What it denies |
|---|---|
| `atta:agents.read` | the requirement `atta:agents.read` |
| `atta:agents.read.all` | the whole permission: the requirement of scope all and every resource scope, any resource, owned or not |
| `atta:agents.read.selected` + `12`, `7` | those IDs under every scope of the permission (another list, owned, or through `all`), and the requirement of scope all |
| `atta:agents.read.own` | nothing: it is refused, `own` cannot be denied (whether the caller owns a resource is what the service says at the check, so such a denial would fail open) |

Exact text cuts both ways: a lost spelling loses a grant, which refuses, but it loses a denial too, which
allows. Write a denial's ID exactly as the service passes it to `requirement.on`.

A `PermissionSet` merges entries with the same text and the same kind (grants with grants and denials
with denials, their resources joined) and keeps both when a grant and a denial share a text. It is
immutable.

## Requirements, ownership and `allows`

A `Requirement` is what a call needs: a permission and, for a resource scope, the one resource the call
acts on. Build it once, usually as a constant (`mustRequire`), and `allows` only looks things up.

`requirement.owned(true)` says that the caller owns the resource. The package believes it: the service
that holds the resource is the only one that knows. It cannot fail open: ownership is of one resource
(`on` returns a requirement that is not owned, and a requirement without a resource is returned as it
is), not saying is not owned, and `owned(true)` only adds, and only through an `own` grant.

`allows(set, requirement)` is true exactly when no denial covers the requirement and a grant satisfies
it. The precedence: **denied** first, then **all** (a grant of scope all satisfies every resource scope
of its permission and itself), then **listed or owned** (a list satisfies a requirement under its own
name when it holds the resource, and an own grant satisfies any resource scope when the requirement is
owned). Everything else is refused: an empty set, the zero requirement, another service, another list's
name. `allows` reads no catalog, so pass it only the set `catalog.admit` returned.

### Two requirements

```ts
// example: two-requirements
import { allows, denies, mustRequire, parseSet } from "@g3deon/permissions";

const parsed = parseSet(
  `["atta:agents.edit.all", {"permission": "atta:teams.edit.all", "deny": true}]`,
);
if (!parsed.ok) throw parsed.error;
const granted = parsed.value;

// A handler that accepts either of two requirements. A denial wins inside one allows, but `||`
// joins two answers and would let the first grant through the second's denial: ask denies first.
const onAgent = mustRequire("atta:agents.edit.all");
const onTeam = mustRequire("atta:teams.edit.all");

export function mayEdit(): boolean {
  if (denies(granted, onAgent) || denies(granted, onTeam)) return false;
  return allows(granted, onAgent) || allows(granted, onTeam);
}

export const naive = allows(granted, onAgent) || allows(granted, onTeam); // true: wrong
export const careful = mayEdit(); // false
```

`denies(set, requirement)` is true exactly when no grant added to the set could make `allows` true: a
denial covers the requirement, or nothing can satisfy it (the zero requirement, a resource scope with no
resource), so a handler that ignored the error of `on` is refused and not waved through.

## Lists

```ts
// example: lists
import { parseSet } from "@g3deon/permissions";

const parsed = parseSet(`["atta:agents.edit.own",
  {"permission": "atta:agents.edit.selected", "resources": ["12", "7", "9"]},
  {"permission": "atta:agents.edit.selected", "resources": ["9"], "deny": true}]`);
if (!parsed.ok) throw parsed.error;

// A handler that lists what the caller may see asks for the coverage of the route's resource scope.
const coverage = parsed.value.coverage("atta:agents.edit.selected");

// Branch on the extent with a switch whose default answers nothing: it can only show less.
export function filter(): string {
  switch (coverage.extent) {
    case "some or own":
      return `(id IN (${coverage.resources().join(", ")}) OR owner = caller)`;
    case "some or own except":
      return `(id IN (${coverage.resources().join(", ")}) OR (owner = caller AND id NOT IN (${coverage.except().join(", ")})))`;
    default:
      return "no rows"; // none, and any extent a newer version adds
  }
}

export const answer = filter(); // (id IN (12, 7) OR (owner = caller AND id NOT IN (9)))

// Rows already in memory are filtered with the same answer.
export const visible = [
  coverage.covers("12", false), // true: listed
  coverage.covers("9", true), // false: denied, even though the caller owns it
  coverage.covers("5", true), // true: owned
  coverage.covers("5", false), // false
];
```

`set.coverage(scopeText)` answers with one of eight extents: `"none"`, `"some"`, `"all"`, `"own"`,
`"some or own"`, `"own except"`, `"some or own except"` and `"all except"`. `resources()` is the listed IDs
(never one the set denies) and `except()` the denied ones, both sorted and both copies. `covers` is the
same answer as `allows` for one resource, and false for a string that is no resource ID.
`set.denied(text)` is what the set denies of a permission whatever it grants: `all`, or the sorted IDs
(test `all` first). A text that is not a valid permission is denied whole, so a typo never reads as
"nothing denied". Keep your filter by tenant whatever the coverage says: `"all"` means every resource the
tenant holds, never every row of the table.

## Catalogs

```ts
// example: catalog
import { parseCatalog, parseSet } from "@g3deon/permissions";

const catalog = parseCatalog(`{"service": "atta", "permissions": [
  {"name": "jobs.retry", "description": "Retry a failed job"},
  {"name": "agents.edit", "description": "Edit an agent", "scopes": ["all", "selected"]}]}`);
if (!catalog.ok) throw catalog.error;

// A set that arrives with a scope the catalog dropped (own) and a permission it never had.
const loaded = parseSet(`["atta:jobs.retry", "atta:agents.edit.own", "atta:reports.read",
  {"permission": "atta:agents.edit.selected", "resources": ["12"]}]`);
if (!loaded.ok) throw loaded.error;

// An issuer refuses the whole set over one entry...
const check = catalog.value.checkSet(loaded.value);
export const checkReason = check.ok ? "" : `${check.error.permission}: ${check.error.reason}`;

// ...an enforcer drops what the catalog does not admit and keeps the caller.
const admit = catalog.value.admit(loaded.value);
if (!admit.ok) throw admit.error;
export const admitted = admit.value.admitted.toCanonicalJSON();
export const refused = admit.value.refused.map((r) => `${r.permission} (${r.reason})`);
```

A catalog names its permissions locally (`agents.edit`; the service is the catalog's) and says which
scopes each takes; `own` is declared like any other scope. `check` and `checkSet` tell an issuer whether
a grant, or a whole set, may be assigned. `admit` is for an enforcer: it keeps the grants the catalog
admits and lists the others in `refused`, and keeps every denial of the catalog's service, declared or
not, because a denial can only take access away. The zero catalog (`zeroCatalog`, what an ignored failed
load leaves behind) refuses everything.

## JSON

A set is

```json
["atta:jobs.retry",
 {"permission": "atta:agents.edit.selected", "resources": ["12"]},
 {"permission": "atta:agents.edit.selected", "resources": ["7"], "deny": true}]
```

and a catalog is `{"service": "atta", "permissions": [{"name": "jobs.retry", "description": "..."}]}`.
`parseSet` and `parseCatalog` take a `string` or the `Uint8Array` of a response body and are strict: they
read the structure of the whole document first and refuse, all as `Malformed JSON`, invalid UTF-8, a byte
order mark, a lone surrogate (an escape of one, or an unpaired surrogate in a JavaScript string, which is
never turned into U+FFFD), trailing data, a key other than the documented ones (case-sensitive, compared
after unescaping), a repeated key, a wrong type, `null`, and a `deny` that is not the literal `true` or
`false`. **`JSON.parse` must not read these documents**: it keeps the last of two equal keys, which is how
two implementations come to different decisions on one document. The size cap is 1 MiB of UTF-8 bytes. A
set writes a canonical form (`JSON.stringify(set)` or `set.toCanonicalJSON()`), sorted and without
whitespace, which `parseSet` reads back to the same set.

## Errors

Every fallible function returns a `Result<T>`: `{ ok: true, value }` or `{ ok: false, error }`. The error
is a `PermissionsError` with the Go fault's number in `code`, the name the vectors use in `kind`, the
reason in `reason`, the locating pairs as optional fields (`permission`, `grant`, `resourceIndex`,
`field`, `index`, `definition`) and, as `message`, exactly the text the Go fault prints. No error carries
a refused text or a resource ID, so one is safe to log. Programming mistakes throw instead: `mustRequire`
throws the `PermissionsError` of an invalid constant, and `newSet` and `newCatalog` throw a `TypeError`
when they are not given a list.

```ts
// example: errors
import { parsePermission, parseSet } from "@g3deon/permissions";

// Every fallible function returns a Result; a refusal carries the Go twin's code and reason.
const bad = parsePermission("atta:jobs.*");
export const message = bad.ok ? "" : bad.error.message; // 91801 Invalid permission reason=Invalid character
export const kind = bad.ok ? "" : bad.error.kind; // invalid_permission

// A set that is refused says which grant and, for a resource, which one: never what it held.
const refused = parseSet(
  `["atta:jobs.retry", {"permission": "atta:agents.edit.selected", "resources": ["12", "a b"]}]`,
);
export const where = refused.ok
  ? ""
  : `${refused.error.reason}, grant ${refused.error.grant}, resource ${refused.error.resourceIndex}`;

// The strict reader refuses a document with two readings, such as a repeated key.
const twice = parseSet(`[{"permission": "atta:jobs.retry", "permission": "atta:jobs.cancel"}]`);
export const twiceReason = twice.ok ? "" : twice.error.reason; // Malformed JSON
```

| `kind` | `code` | `reason` |
|---|---|---|
| `invalid_permission` | 91801 | Empty, Too long, Invalid character, No service, Too many colons, Too few segments, Too many segments, Empty segment, Segment too long, Segment must start with a letter, Reserved word |
| `invalid_grant` | 91802 | Resources not allowed, No resources, Too many resources, Invalid resource (`resourceIndex`), Zero grant, Own cannot be denied |
| `invalid_set` | 91803 | Too large, Malformed JSON, Too many grants |
| `invalid_requirement` | 91804 | Resource without a scope, Resource with scope all, Scope needs a resource, Invalid resource |
| `invalid_catalog` | 91805 | Too large, Malformed JSON, Zero catalog; with `field`, `index` and `definition`: Empty, Too long, Invalid character, Not domain.action, Reserved word, Repeated name, Control character, Too many scopes, Repeated scope, No permissions, Too many permissions, and the reasons of a segment |
| `not_in_catalog` | 91806 | Other service, Unknown permission, Scope not allowed, Scope required, Scope not admitted |

A set refused while it is read carries `grant`, the zero-based index of the entry. A refusal by `allows`
is not an error: `allows` is a boolean.

## API

```ts
// Parsing and building (each returns Result<T>)
parsePermission(text: string): Result<Permission>
newGrant(permission: string, resources?: readonly string[]): Result<Grant>
newDenial(permission: string, resources?: readonly string[]): Result<Grant>
newSet(grants: readonly Grant[]): Result<PermissionSet>
parseSet(document: string | Uint8Array): Result<PermissionSet>
newRequirement(permission: string, resource?: string): Result<Requirement>
mustRequire(permission: string): Requirement // throws PermissionsError on an invalid text
newCatalog(service: string, definitions: readonly Definition[]): Result<Catalog>
parseCatalog(document: string | Uint8Array): Result<Catalog>

// Decisions (plain booleans, no allocation)
allows(set: PermissionSet, requirement: Requirement): boolean
denies(set: PermissionSet, requirement: Requirement): boolean

class PermissionSet {
  readonly size: number // grants and denials
  can(permission: string): boolean // allows for a requirement with no resource
  coverage(permission: string): Coverage
  denied(permission: string): Denied
  grants(): Grant[] // canonical order, denials included
  toCanonicalJSON(): string
  toJSON(): SetDocumentEntry[]
}
class Requirement {
  readonly permission: string
  readonly resource: string
  readonly isOwned: boolean
  on(resource: string): Result<Requirement>
  owned(owned: boolean): Requirement
}
class Grant {
  readonly permission: Permission
  readonly isDenial: boolean
  resources(): string[]
}
class Permission {
  readonly service: string
  readonly name: string // domain.action
  readonly scope: string
  toString(): string
}
class Coverage {
  readonly extent: Extent
  resources(): string[]
  except(): string[]
  covers(resource: string, owned: boolean): boolean
}
class Denied {
  readonly all: boolean
  resources(): string[]
  covers(resource: string): boolean
}
class Catalog {
  readonly service: string
  permissions(): Definition[]
  check(grant: Grant): Result<void>
  checkSet(set: PermissionSet): Result<void>
  admit(set: PermissionSet): Result<{ admitted: PermissionSet; refused: readonly Refused[] }>
}
interface Definition { name: string; description: string; scopes?: readonly string[] }
interface Refused { permission: string; reason: string }
type Extent = "none" | "some" | "all" | "own" | "some or own" | "own except" | "some or own except" | "all except"

const emptySet: PermissionSet
const zeroRequirement: Requirement
const zeroCatalog: Catalog
const limits: Readonly<{ maxGrants: 1024; maxResources: 1024; maxDocumentBytes: 1048576; /* ... */ }>
```

Values are immutable and are made only by these functions: `new PermissionSet()` and the like throw, and a
hand-forged object (`Object.create(PermissionSet.prototype)`) is treated as empty and allows nothing.
Accessors that return lists return copies.

## Security notes

- **It fails closed.** Anything that is not a valid set, requirement or permission is refused: `can` of a
  misspelled text is false, a forged or zero value allows nothing, and `denies` is true for a requirement
  nothing can satisfy.
- **No normalization.** Case, spaces, Unicode look-alikes and NFC/NFD forms are different texts, and every
  one that is not in the grammar is refused.
- **Prototype pollution.** Documents are never assigned to objects: keys are compared as text and sets are
  held in `Map`s, so `__proto__`, `constructor` and `toString` are ordinary names. They are valid resource
  IDs (granted only when listed) and unknown keys in a document (refused).
- **Nothing printed holds an ID.** `toString`, `util.inspect` and `String(value)` of every value show
  counts, never resource IDs, and no error or message holds a refused text. The one place IDs are written
  is the set's own document (`toJSON`, `toCanonicalJSON`), as in the Go twin: a set nested in a value you
  log with `JSON.stringify` writes its document, so give your principal its own `toJSON`.
- **Tenant and ownership are the caller's.** `allows` knows no tenant. A grant of scope `all` names no
  resource, so it reaches as far as the service lets it: load what the call acts on within the caller's
  tenant first, say ownership per loaded resource (never from the request), and keep the same ownership
  rule in the check and in the list.
- **Caps.** 1,024 grants, 1,024 resources per grant, 1 MiB of UTF-8, 127-byte permissions, 64-byte
  resource IDs, 1,024 catalog permissions with 32 scopes each, 256-byte descriptions. They are constants
  (`limits`), never settings, so every implementation refuses the same documents.

## Compatibility with the Go twin

- **Vectors.** `fixtures/permissions/vectors.json` of this repository is the Go package's
  `permissions/vectors.json` (version 2) copied byte for byte. `tests/vectors.test.ts` runs every group
  (`permission`, `grant`, `set`, `requirement`, `allows`, `resources`, `catalog`, `check`, `check_set`,
  `caps`, `admit`, `denies`, `coverage`, `denied`) as the Go harness does, with the same reasons and pairs.
- **Differential fixture.** `fixtures/permissions/differential.json` holds what the Go package answered to
  5,000 permission texts, 2,010 requirement constructions, 3,200 set documents (971 with the answers of
  `allows`, `denies`, `can`, `coverage`, `denied` and `covers`, and 500 with `checkSet` and `admit`) and
  1,300 catalog documents, generated and mutated from a fixed seed by
  `tools/fixtures/permissions-differential`. `tests/differential.test.ts` replays all of it.
- A vector or a differential case that fails here is a bug in one of the two implementations, never a
  difference to keep.

What differs, on purpose, because the languages do:

| Go | TypeScript |
|---|---|
| `(value, error)` | `Result<T>`; `error.message` is the Go fault's text |
| `Set` | `PermissionSet` (`Set` is a JavaScript global) |
| zero values (`Set{}`, `Requirement{}`, `Catalog{}`) | `emptySet`, `zeroRequirement`, `zeroCatalog`; there is no zero `Grant`, and a forged value is the zero one |
| `[]byte` documents | `string` or `Uint8Array`; a JavaScript string with an unpaired surrogate is `Malformed JSON`, the analogue of invalid UTF-8; the size cap counts UTF-8 bytes |
| `fmt` verbs and `slog` hide IDs | `toString`, `util.inspect`, and private state |
| the pair `name` of a catalog fault | `error.definition` (`name` is `Error.name`) |
| `Extent` constants | the strings of `Extent`, the Go `String()` values |
| `MarshalJSON` and `UnmarshalJSON` | `toCanonicalJSON()` and `toJSON()`; `parseSet` |

## Performance

Measured by `scripts/bench-save.sh` (`bench/run.ts`, mitata, on the built package, in plain Node and in
Bun, five interleaved runs each) on an Intel i7-12700H laptop, Windows 11, Node v24.12.0 and Bun 1.4.4,
on 2026-12-05. Each cell is the median over the runs of mitata's median sample. **This machine was not
quiet**: other programs kept it 30 to 40 percent busy, and the runs of one line differ from each other by
about 50 percent (the spread is in [`docs/bench/results.md`](../../docs/bench/results.md), with the raw
output), so read these as orders of magnitude and compare lines of one table, never one session with
another. A case that allocates (a requirement, a coverage, a parsed set) moves with the garbage
collector.

| Case | Node | Bun |
|---|---:|---:|
| allows, a list holds the resource (no denials) | 39.8 ns | 39.3 ns |
| allows, a list does not hold it (no denials) | 57.2 ns | 64.9 ns |
| allows, an own grant on an owned resource | 26.8 ns | 13.9 ns |
| allows, a requirement with no scope | 12.9 ns | 21.6 ns |
| allows, a list hit with denials in the set | 44.6 ns | 58.7 ns |
| allows, refused by a denial | 30.4 ns | 90.3 ns |
| denies | 31.5 ns | 53.2 ns |
| set.can, a granted text | 12.2 ns | 21.7 ns |
| set.can, an absent text | 10.3 ns | 5.08 ns |
| coverage.covers | 42.0 ns | 75.1 ns |
| newRequirement(permission, resource) | 1.60 µs | 700.3 ns |
| requirement.on(resource) | 137.7 ns | 105.0 ns |
| requirement.on(resource).owned(true) | 237.1 ns | 178.7 ns |
| set.coverage(permission) | 1.90 µs | 514.5 ns |
| set.denied(permission) | 1.06 µs | 308.5 ns |
| parseSet, typical (28 entries, 710 bytes) | 31.1 µs | 22.5 µs |
| parseSet, the largest document (1020 KiB of full grants) | 35.1 ms | 115.2 ms |
| set.toCanonicalJSON, typical | 4.64 µs | 3.40 µs |
| parseCatalog, 24 permissions | 39.6 µs | 40.4 µs |
| newCatalog, 24 permissions | 13.4 µs | 18.8 µs |

Against the engine's own `JSON.parse` on the same text (which reads far less: no grammar, no caps, no
scopes), in Node: `parseSet` of a 64 KiB document of 746 entries takes 3.51 ms where `JSON.parse` of
the same text takes 516.4 µs.

The hot paths (`allows`, `denies`, `can`, `covers`) are a few `Map` lookups and a binary search, and they
allocate nothing: `tests/allocation.test.ts` runs 400,000 rounds of all of them and counts zero garbage
collections, and counts some in a control that does allocate. The texts a set and a requirement look up
are internalized when they are built, because a string built by concatenation (the `.all` and `.own`
keys) is slow as a `Map` key: 26 ns a lookup against 9 ns when interned, in the group `intern` of the
benchmark (a string cut from a larger text was measured too and is not slower on this engine). That is
why building costs a microsecond and checking costs tens of nanoseconds. `set.can` is fastest with a
string literal; a text made at run time is hashed once per call.

A resource ID cut from the document would keep the whole document (up to 1 MiB) alive for as long as the
set lives: 100 sets read from 1 MiB documents held about 100 MiB on Node (for IDs of 13 characters or
more) and on Bun (for any length). `buildGrant` detaches each ID, which makes a parse slower by 13 to 95
percent depending on the IDs (1,024 IDs, one run each: UUID-like 0.53 to 0.65 ms, short alphanumeric 0.16
to 0.31 ms, numeric 0.13 to 0.15 ms), and `tests/hardening.test.ts` fails if a set keeps its document.

## Develop

```sh
bun install
bun run lint && bun run typecheck && bun run test && bun run build   # from the repository root
bun run bench                                                         # from packages/permissions
```

The examples above are files under `tests/examples`, type-checked and run by the tests, and
`tests/readme.test.ts` fails if a block here differs from its file.
