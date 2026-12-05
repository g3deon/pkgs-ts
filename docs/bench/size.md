Bundled with bun 1.4.4 (`bun build --target browser --format esm`, then `--minify`), gzip level 9 and brotli quality 11 from node:zlib (Node 24.23.0).

| Entry point | Bundled | Minified | Min + gzip | Min + brotli |
| --- | ---: | ---: | ---: | ---: |
| `@g3deon/approvals` | 46,638 B | 26,214 B | 9,395 B | 8,200 B |
| `@g3deon/approvals/jcs` | 24,517 B | 13,150 B | 4,836 B | 4,204 B |
| `@g3deon/permissions` | 45,979 B | 25,530 B | 7,640 B | 6,938 B |

Checks: `dependencies` and `peerDependencies` are empty in every package, and no file in `dist/` nor any bundle imports a `node:` module.
