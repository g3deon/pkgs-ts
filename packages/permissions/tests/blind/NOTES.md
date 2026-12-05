# Blind tests for @g3deon/permissions: notes

Written without seeing the implementation, its tests or fixtures. Only `types/`, `README.md`,
`package.json`, `HOW-TO-RUN.md` and `spec/` were read. Every test imports only from
`"@g3deon/permissions"` and is named `blind: ...`.

**Typecheck.** I could not run the tests. I did typecheck them with TypeScript 5.6.3 in a scratch folder,
with `@g3deon/permissions` mapped to `types/index.d.ts` and a minimal stub of vitest's `describe`, `it`,
`it.each` and `expect`. The settings were `strict`, `noUncheckedIndexedAccess`,
`exactOptionalPropertyTypes`, `noUnusedLocals`, `noUnusedParameters` and `verbatimModuleSyntax`, with
`lib: ES2022` only and `types: []`. It exits with 0 errors. The tests need no `@types/node` and no DOM
library: `util.inspect` is loaded through a dynamic import with a variable specifier, and UTF-8 bytes
come from a small hand-written encoder, not from `TextEncoder`.

**Size.** There are 8 files, 138 `it` / `it.each` definitions, and about 350 cases once the `it.each`
tables are expanded. That is above the 40–80 aimed for. Most of the extra cases are table rows (grammar
reasons, malformed documents, catalog rules), so each one stays small.

## Files and their contract sources

| File | Groups | Contract source |
|---|---|---|
| `grammar.test.ts` | valid texts and their pieces; every `invalid_permission` reason and the order of the checks; the 127-byte cap; no wildcard; resource IDs `[A-Za-z0-9_-]{1,64}`, valid and invalid | design spec "Grammar" (ordered checks 1–8, lone segment); README "Permissions"; ERRORS 91801; `limits.d.ts` |
| `grants-sets.test.ts` | resources deduplicated, sorted bytewise, exact text, copied; Resources not allowed / No resources / Too many resources / Invalid resource with `resourceIndex`; the order text → own → resources; Own cannot be denied; `newSet` merge per kind, order independence, Too many grants, the merge cap with the later index, Zero grant, TypeError | design spec "Grants, denials and sets", "Denials", "Sets"; `grant.d.ts`, `set.d.ts` (`newSet` doc); ERRORS 91802/91803 |
| `json.test.ts` | accepted documents (string and bytes, whitespace, `deny: false`, escaped keys and values, key order); exactly 1 MiB vs. one byte more; failure order Too large → Malformed → Too many grants → per entry with `grant`; the UTF-8 byte count; about 55 malformed shapes (structure, keys, repeats, `deny` values, BOM, surrogates, invalid UTF-8 bytes); per-entry reasons at grant 0; the merge cap in a document; the canonical form, its fixed point and `toJSON`; bytewise sort | design spec "JSON" (ParseSet steps 1–4, MarshalJSON); README "JSON"; `json.d.ts` `parseSet` doc |
| `allows.test.ts` | deny by default and the zero requirement; bare / all / list / own grants against every requirement shape; denials of resources (any list name, wins over all and own), of all (not the bare text), of the bare text (not all); no other action or service; 007 vs. 7; the two-requirement rule; `denies` for what nothing can satisfy; denies ⇒ !allows; `can`; all eight `Coverage` extents plus none cases; `covers` == `allows` on every string; `Denied` (joined list names, all, bare text, invalid text, `covers` == `denies`) | design spec "Allows" table and precedence, "Two requirements", "Can", "Coverage" table, Properties 7–8; README "Lists"; `coverage.d.ts`, `requirement.d.ts` |
| `requirement.test.ts` | `newRequirement` table and its order, `permission` pair, text first (91801); `mustRequire` throws a PermissionsError or returns a requirement with no resource; `on` checks, `on` of the zero requirement = Empty; ownership per resource, `owned` with no resource is a no-op, `owned(true)` only adds through own | design spec "Requirements, ownership and Allows", "Ownership"; `requirement.d.ts`; ERRORS 91804 |
| `catalog.test.ts` | parse, copies in and out, bytes; malformed catalog shapes (no field); Too large first; service / No permissions / Too many permissions / name / description / scopes rules with `field`, `index`, `definition`; Repeated name at the later index; `check` reasons in order, own declared, D5 denials, Zero grant, Zero catalog; `checkSet` canonical first failure, other services ignored; `admit` (README example, denials kept even undeclared, other services in neither, dropped own/all grants, idempotent) | design spec "Catalog"; `catalog.d.ts` docs; README "Catalogs"; ERRORS 91805/91806 |
| `errors-redaction.test.ts` | `faultCodes`; every kind is a PermissionsError with a matching code and message prefix; the README errors example byte for byte; pairs in the message; the Zero catalog fault has no other pair; no resource ID in `String`, templates, `util.inspect` (also with showHidden, also nested) or `JSON.stringify` of non-set values; no refused text, ID or description in any error's message, `String`, `JSON.stringify`, `inspect` or `stack` | ERRORS 918; README "Errors", "Security notes"; design spec "Printing", "Faults" |
| `hostile.test.ts` | `__proto__` / `constructor` / `toString` as IDs (granted only when listed, denied exactly), as texts (refused, denied whole) and as JSON keys (Malformed, no pollution); getter and Proxy arrays whose elements or length change between reads, and definitions whose fields do; classes cannot be constructed; forged and look-alike sets and requirements; non-string texts and resources to `can` / `coverage` / `denied` / `covers`; non-boolean `owned`; wrongly typed builder arguments; null and undefined passed to `allows` / `denies` | README "Security notes", "API" (forged values are empty), design spec "Sets" (every set marshals to an accepted document), task brief |

## Ambiguities (where I tested the stricter reading)

1. **Too long counts UTF-8 bytes.** `"é".repeat(64)` is 64 UTF-16 units and 128 bytes, and is expected
   to be `Too long`. `"é".repeat(63)` is `Invalid character`. (`grammar.test.ts`)
2. **Message text for one-pair faults.** The README pins only `91801 Invalid permission reason=Invalid
   character`. I extended that to `91801 Invalid permission reason=<reason>` for every `parsePermission`
   fault, and to exact messages for Malformed JSON, Too large, Too many grants and Zero catalog.
3. **Pair keys in messages.** A set fault's message is expected to contain `grant=1` and
   `resourceIndex=1`, spelled as the `Pair` type names them. (`errors-redaction.test.ts`)
4. **JSON.stringify of values other than a set.** Only `PermissionSet` documents `toJSON`.
   `Grant`, `Requirement`, `Coverage` and `Denied` are expected to write no resource ID at all.
5. **`util.inspect(..., { showHidden: true })`** must not reveal IDs either: "private state".
6. **Non-boolean `owned`.** `owned(1)`, `owned("true")` and `covers(id, 1)` are read as not owned, the
   closed side.
7. **Wrongly typed builder arguments.** These must throw or be refused, never coerced into a valid
   value: `newGrant(sel, "12")` (a string, not a list), `newRequirement(sel, 12)`,
   `on({toString})`, `parsePermission(["text"])`, a text object whose `toString` changes, and
   `parseSet` of a String object, a number or an array-like.
8. **Non-string texts to the decision helpers.** `can` gives false and `coverage` gives `"none"` (or
   throws). `denied(...)` gives `all: true` (or throws), following "a text that is not a valid
   permission is denied whole". The same applies to `String` objects and to objects whose `toString`
   returns a valid text.
9. **Forged and null values.** `allows` of a forged set is `false` without throwing; the README says it
   is "treated as empty". For `forgedSet.can`, a look-alike plain object, a Proxy of a real set, and
   `null` or `undefined`, either throwing or returning the closed answer is accepted.
10. **Repeated name.** `index` (the later one) and `field` are asserted. `definition` is not, since
    "name once the name is valid" could go either way for a repeat.
11. **Denial of `s:d.a.all` when `d.a` declares no scopes** (`atta:jobs.retry.all`) is expected to be
    `Scope not allowed`. D5's exception only covers permissions that declare scopes.
12. **Catalog name `jobs.`** is two pieces, so it is expected to be `Empty segment`, not `Not
    domain.action`.
13. **`newGrant(text, [])` for a grant that takes no resources** is accepted. The `.d.ts` says
    "present" means "any" outside JSON. In JSON, `"resources": []` is refused (`Resources not
    allowed`).
14. **Coverage asked with the `own` text** ignores lists ("L is none when X is own"), so `own` + a list
    gives `"own"`.
15. **`String(set)`** is expected to hold neither the ID nor the listed `"7"`. Its counts here are 2 and 1.
16. **Proxy / getter tests** assert only what holds whatever is read: whether the result is accepted or
    refused, nothing invalid gets in. That covers resources matching the ID regex, at most 1,024 of them,
    the canonical document re-parsing, and catalog names, descriptions and scopes being valid.

## Not covered

- The exact `toString` / `inspect` format (`permissions.Set{grants: 3}` is Go's). The TypeScript format
  is not specified, so only "no ID" is asserted.
- Performance and allocation.
- The vectors and the differential fixture. They are the implementation's own tests, and I was not
  allowed to read them.

## What the tester saw (snapshot)

The blind folder itself lives in scratch space that is not committed (`.superpowers/` is ignored), so
this is the record of it. The tester saw exactly these files, and nothing else of either repository:

| File | Source |
|---|---|
| `README.md` | `packages/permissions/README.md` at PR commit `534858b` (same blob, `98a48ec`) |
| `package.json` | `packages/permissions/package.json` at `534858b` (exports map) |
| `HOW-TO-RUN.md` | written for the tester: public imports only, vitest 5, where the files go |
| `types/index.d.ts`, `brand.d.ts`, `catalog.d.ts`, `coverage.d.ts`, `errors.d.ts`, `grant.d.ts`, `intern.d.ts`, `json.d.ts`, `limits.d.ts`, `permission.d.ts`, `requirement.d.ts`, `set.d.ts`, `sorted.d.ts` | `tsc -p tsconfig.build.json` output of `packages/permissions/src` at `534858b` |
| `spec/permissions-doc.go` | g3deon/pkgs `permissions/doc.go` at tag `permissions/v0.1.0` (`a79c65f`, blob `a23e919`) |
| `spec/2026-12-02-permissions-design.md` | g3deon/pkgs `docs/superpowers/specs/2026-12-02-permissions-design.md` at `permissions/v0.1.0` (blob `f17e973`) |
| `spec/2026-12-03-permissions-limited-scopes.md` | g3deon/pkgs `docs/superpowers/specs/2026-12-03-permissions-limited-scopes.md` at `permissions/v0.1.0` (blob `1fcea51`) |
| `spec/ERRORS-918-permissions.md` | the 918 (permissions) section of g3deon/pkgs `docs/ERRORS.md` at `permissions/v0.1.0`, extracted |

PR under test: g3deon/pkgs-ts#1, commit `534858b`. Go reference: g3deon/pkgs tag `permissions/v0.1.0`
(`a79c65f`).

## Results in the repo (2026-12-04)

Run with `bun run --filter @g3deon/permissions test`: 138 definitions, 346 cases once the `it.each`
tables expand; 345 passed as written and 1 failed. It was triaged against the implementation, the
README and the design spec. It is the known finding P2 and is now `it.fails` with a
`// known: P2 — flip to it() when fixed` comment. No test needed a `blind-fix`, and no new defect was
found.

| Test | Finding | Why it fails |
|---|---|---|
| `hostile.test.ts` › an element that reads valid then invalid never ends up in a grant | P2 | `src/grant.ts` validates `resources[i]` in one loop and then builds the stored list from a second read (`sortCompact(resources)`), so a getter that returns `"1"` then `"bad id!"` stores `"bad id!"` |

The blind tests on non-string arguments to `covers` (ambiguity 6, 8) pass. They call
`Coverage.covers`, where `false` is the closed answer. P1 is `Denied.covers` given a non-string ID,
where `false` is the open answer; no blind test asks that, and P1 is pinned by
`tests/fuzz/allows.fuzz.test.ts`.

## Mechanical edits made when the files entered the repo

Biome (`biome check --write`) formatted the files and sorted their imports. It made no other change,
except two that keep the same meaning: `Object.prototype.hasOwnProperty.call(o, k)` became
`Object.hasOwn(o, k)` (approvals `canonical.test.ts`), and `(x as Record<string, unknown>).polluted`
became `["polluted"]` for `noPropertyAccessFromIndexSignature` (permissions `hostile.test.ts`). No
assertion was changed.
