/**
 * Returns the string as a property name, which the engine keeps in its table of internalized
 * strings. A string built by concatenation or by a template (the `.all` and `.own` keys) is slow as
 * a Map key: every lookup compares characters against a string that is not the internalized one,
 * which measured at 26 ns against 9 ns per lookup (`bun run bench`, the group `intern`). A string cut out of
 * a larger text was measured too and is not slower on this engine; it is internalized with the rest
 * so that every key a set and a requirement hold is one kind. The texts are made once and read many
 * times, so they are internalized once, here. A null-prototype object keeps a name like __proto__
 * an ordinary key.
 */
export function intern(text: string): string {
  const holder: Record<string, number> = Object.create(null) as Record<string, number>;
  holder[text] = 0;
  return Object.keys(holder)[0] as string;
}

/**
 * A copy of a text cut out of a larger one, that holds nothing but itself. A string sliced from a
 * document keeps the whole document alive (V8 slices from 13 characters, JavaScriptCore from fewer),
 * so a resource ID kept in a set would pin the up-to-1-MiB document the set was read from for as long
 * as the set lives: 100 sets read from 1 MiB documents held 100 MiB. Internalizing it, which the keys
 * of a set already are, cuts that tie, except for an ID that looks like an array index (up to ten
 * digits): as a property name it is stored as an element, which is slow (an 18 times slower parse of
 * 1,024 numeric IDs, measured) and gives back a fresh string, so that one is detached by a copy
 * through a longer string instead.
 */
export function detach(text: string): string {
  if (text.length > 10) return intern(text);
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x30 || c > 0x39) return intern(text);
  }
  return ` ${text}`.slice(1);
}
