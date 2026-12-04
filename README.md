![pkgs-ts: written once, read the same everywhere](assets/banner.png)

# pkgs-ts

Shared TypeScript packages for G3deon's projects: the browser and Node side of
[`pkgs`](https://github.com/g3deon/pkgs), G3deon's Go packages. Where a rule must hold in the front end
exactly as it holds on the server (what a person approves, what a permission allows), it is written
here once, in the same style, and tested against the same vectors as its Go twin, so both sides read
the same bytes the same way.

## Packages

None yet. The first planned ones:

| Package | What it will do | Go twin |
|---|---|---|
| `approvals` | The canonical form (RFC 8785, integers only, a strict reader) and the statement and challenge a person signs with a passkey, so the app shows exactly what is signed | [`approvals`](https://github.com/g3deon/pkgs) |
| `permissions` | Permission checks in the front end that agree with the server's | [`permissions`](https://github.com/g3deon/pkgs) |

## Rules

- Each package passes its Go twin's test vectors byte for byte; a vector that fails here is a bug in
  one of the two, never a difference to keep.
- Each package is published on its own, so an app installs only what it uses.
- No runtime dependencies unless a benchmark kept in the repository justifies one.

## Credits

The banner's photograph, "Blue water ripples", is from
[Wikimedia Commons](https://commons.wikimedia.org/wiki/File:Blue_water_ripples_(Unsplash).jpg), dedicated
to the public domain (CC0). The banner is drawn by `g3 banner assets/banner.json`.
