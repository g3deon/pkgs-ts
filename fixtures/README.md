# Shared fixtures

The packages here are tested against their Go twins' answers, not against answers written for this
repository. `sources.json` says where each file comes from (the commit of `g3deon/pkgs`, the generator,
the Go version) and holds its sha256, which a test checks: a fixture is never edited by hand.

| File | What it is |
|---|---|
| `approvals/vectors.json` | The Go `approvals` package's own committed vector file, copied byte for byte: arguments to canonical form to hash, evidence hashes, statements to bytes to challenge, and the `refused` documents with the reader's reason |
| `permissions/vectors.json` | The Go `permissions` package's own vector file, copied byte for byte: the grammar, grants, sets, requirements, catalogs, caps and the answers of `Allows`, `Denies`, `Coverage`, `Denied` and `Admit` |
| `approvals/differential.json` | What the real Go `approvals` package answered to a large deterministic corpus (documents, statements and receipts with and without second factors, client data, the case-folding key of every code point), made by `tools/approvals-fixtures` |
| `permissions/differential.json` | The same for `permissions` (permission texts, requirement constructions, set and catalog documents with the answers of every decision function), made by `tools/permissions-fixtures` |

A vector or a differential case that fails in TypeScript is a bug in one of the two implementations,
never a difference to keep.

## Refreshing a copied file

Copy it from the Go repository at the commit you want, byte for byte, then record the commit and the
sha256 in `sources.json`:

```sh
cp ../pkgs/permissions/vectors.json fixtures/permissions/vectors.json
sha256sum fixtures/permissions/vectors.json
```

The `approvals` package is released: the fixtures follow the tag `approvals/v0.1.0` of `g3deon/pkgs`
(on `main`). Its vector file is `tests/units/approvals/testdata/vectors.json`.

## Regenerating a differential file

Needs Go (the version `sources.json` records) and checkouts of `g3deon/pkgs`:

```sh
PKGS_APPROVALS=../pkgs-ts-goref PKGS_PERMISSIONS=../pkgs scripts/gen-fixtures.sh all
```

`scripts/gen-fixtures.sh approvals` or `permissions` runs one. Each generator is built in a temporary
module that replaces the Go modules with the checkout, from a fixed seed: the same Go version and
commit give the same bytes (the committed files were reproduced byte for byte before they were
committed). After a regeneration, record the new commit and sha256 in `sources.json`.
