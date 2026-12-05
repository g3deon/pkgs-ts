/**
 * What the person is shown. RFC 8785 section 3.1 keeps strings "as is", so a canonical document may
 * hold characters that are valid, hashed exactly as they are, and drawn as something else: a
 * right-to-left override (U+202E) that reverses what follows it, a zero-width character, a NUL or a
 * line separator, a no-break space that pads a value so the real text hides off screen. Showing the
 * document is the app's duty, and it has to show what is signed, not what a text renderer makes of it.
 *
 * So the display escapes, visibly and in values and in names alike, every character that is a
 * control (Cc), a format character (Cf, which holds every bidirectional control, the joiners and
 * the byte order mark), a line or paragraph separator, a space other than U+0020, a private-use
 * character, or one that Unicode says is invisible by default (Default_Ignorable_Code_Point: the
 * variation selectors, the Hangul fillers, the soft hyphen...) or the blank Braille cell. Each becomes the JSON escape of its
 * UTF-16 units, so the displayed text is still a JSON document, one the strict reader reads as the
 * very same value, and an escape in it is never ambiguous with a backslash in the text (the
 * canonical form writes that one as two).
 *
 * What it cannot do: tell apart characters that look alike (a Cyrillic "a" and a Latin one), and
 * stop a run of combining marks from drawing over its neighbours. A person who has to tell those
 * apart needs the raw bytes, which {@link ApprovalReview} also gives.
 */

// U+2800, the blank Braille cell, is a symbol that draws nothing, and no property above names it.
const INVISIBLE =
  /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Zs}\p{Co}\p{Default_Ignorable_Code_Point}\u{2800}]/gu;

function escapeOne(match: string): string {
  // A plain space is the one space the person can see.
  if (match === " ") return match;
  let out = "";
  for (let i = 0; i < match.length; i++) {
    out += `\\u${match.charCodeAt(i).toString(16).padStart(4, "0")}`;
  }
  return out;
}

/**
 * The text with every character that cannot be seen escaped as in the module's description. Apply it
 * to what a person reads, never to what is hashed.
 */
export function escapeInvisible(text: string): string {
  return text.replace(INVISIBLE, escapeOne);
}
