import { BIDI_RTL_RANGES } from "./bidi-table.js";

/**
 * What the person is shown. RFC 8785 section 3.1 keeps strings "as is", so a canonical document may
 * hold characters that are valid, hashed exactly as they are, and drawn as something else: a
 * right-to-left override (U+202E) that reverses what follows it, a zero-width character, a NUL or a
 * line separator, a no-break space that pads a value so the real text hides off screen. Showing the
 * document is the app's duty, and it has to show what is signed, not what a text renderer makes of it.
 *
 * So the display escapes, visibly and in values and in names alike, every character that is
 *
 * - a control (Cc), a format character (Cf, which holds every bidirectional control, the joiners and
 *   the byte order mark), a line or paragraph separator, a space other than U+0020, a private-use
 *   character, or one that Unicode says is invisible by default (Default_Ignorable_Code_Point: the
 *   variation selectors, the Hangul fillers, the soft hyphen...), the blank Braille cell, or the object
 *   replacement character U+FFFC, which draws as a blank;
 * - unassigned (Cn), which no font draws and a later Unicode version may make anything;
 * - strongly right to left or an Arabic number (Bidi_Class R, AL or AN: Hebrew and Arabic letters, the
 *   Arabic-Indic digits...) and every other character of a right-to-left block, because the bidirectional algorithm reorders the punctuation and the
 *   digits around such a character, so `{"a":"1<hebrew letter>","<hebrew letter>":2}` and
 *   `{"a":"<hebrew letter>","<hebrew letter>":12}` are drawn alike while they are different documents.
 *   Text in those scripts is shown as its escapes, which cost legibility and nothing else: the person
 *   who must read it has the raw bytes {@link ApprovalReview} also gives;
 * - a space next to another space or next to a quote, which a renderer may collapse or trim (the
 *   other spaces are shown as they are).
 *
 * Each becomes the JSON escape of its UTF-16 units, so the displayed text is still a JSON document, one
 * the strict reader reads as the very same value, and an escape in it is never ambiguous with a
 * backslash in the text (the canonical form writes that one as two).
 *
 * What it cannot do alone: pin the direction and the white space of the element that draws the text.
 * With no strong right-to-left character left, an element in a right-to-left context still reorders
 * the numbers and the punctuation of plain ASCII (`["42","10"]` drawn as `["10","42"]`), so the app
 * must draw it with `dir="ltr"`, `unicode-bidi: bidi-override` and `white-space: pre-wrap`. And it
 * cannot tell apart characters that look alike (a Cyrillic "a" and a Latin one), or stop a run of
 * combining marks from drawing over its neighbours: a person who has to tell those apart needs the raw
 * bytes.
 */

// What the escaping covers beyond the general categories: the blank Braille cell U+2800 (a symbol that
// draws nothing), U+FFFC (a symbol that draws a blank) and the ranges of the right-to-left classes,
// from a table generated from the Unicode Character Database (tools/bidi-table).
const RTL = Array.from({ length: BIDI_RTL_RANGES.length / 2 }, (_, i) => {
  const first = (BIDI_RTL_RANGES[2 * i] as number).toString(16);
  const last = (BIDI_RTL_RANGES[2 * i + 1] as number).toString(16);
  return `\\u{${first}}-\\u{${last}}`;
}).join("");

const INVISIBLE = new RegExp(
  `[\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}\\p{Zs}\\p{Co}\\p{Cn}\\p{Default_Ignorable_Code_Point}\\u{2800}\\u{FFFC}${RTL}]`,
  "gu",
);

// A U+0020 that is first or last, or next to another or next to a quote (the canonical form has no
// white space but inside a string, so a quote is the edge of one or an escaped one: escaping a space
// beside an escaped quote costs nothing).
const SPACE_AT_RISK = /(?<=^|["\u0020])\u0020|\u0020(?=["\u0020]|$)/gu;

function escapeOne(match: string): string {
  // A plain space is escaped, when it must be, by the second pass.
  if (match === " ") return match;
  let out = "";
  for (let i = 0; i < match.length; i++) {
    out += `\\u${match.charCodeAt(i).toString(16).padStart(4, "0")}`;
  }
  return out;
}

/**
 * The text with every character that cannot be seen, or that reorders what is beside it, escaped as in
 * the module's description. Apply it to what a person reads, never to what is hashed, and draw the
 * result with a pinned direction and white space (see above).
 */
export function escapeInvisible(text: string): string {
  return text.replace(INVISIBLE, escapeOne).replace(SPACE_AT_RISK, "\\u0020");
}
