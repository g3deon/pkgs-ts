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
