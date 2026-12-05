Bundled with bun 1.4.4 (`bun build --target browser --format esm`, then `--minify`), gzip level 9 and brotli quality 11 from node:zlib (Node 24.12.0).

| Entry point | Bundled | Minified | Min + gzip | Min + brotli |
| --- | ---: | ---: | ---: | ---: |
| `@g3deon/approvals` | 49,602 B | 28,193 B | 9,947 B | 8,684 B |
| `@g3deon/approvals/jcs` | 24,707 B | 13,256 B | 4,880 B | 4,238 B |
| `@g3deon/permissions` | 46,311 B | 25,731 B | 7,710 B | 6,990 B |

Checks: `dependencies` and `peerDependencies` are empty in every package, and no file in `dist/` nor any bundle imports a `node:` module.
