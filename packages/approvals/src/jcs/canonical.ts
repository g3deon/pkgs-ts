import type { Member, Value } from "./reader.js";

/**
 * The canonical form of RFC 8785 for the values the reader accepts: members sorted by the UTF-16 code
 * units of their names (section 3.2.3), no whitespace (3.2.1), strings escaped as 3.2.2.2 says and
 * integers in decimal. Every number the reader accepts is an integer within 2^53-1, so ECMAScript's
 * float serialization (3.2.2.3) is never needed and never written.
 *
 * It returns a string because that is what the RFC defines; a JavaScript string already is UTF-16, so
 * the member order is the language's own order for strings (`<`, and `sort()` without a comparator),
 * where Go has to compare runes by their UTF-16 units on purpose. The bytes that are hashed are the
 * UTF-8 of this string, and a string from the reader holds no lone surrogate to be misencoded.
 */
export function canonical(value: Value): string {
  return write("", value);
}

/** Appends the canonical form of a value to `out`: one growing string, not one string per node. */
function write(out: string, value: Value): string {
  switch (value.kind) {
    case "null":
      return `${out}null`;
    case "bool":
      return value.value ? `${out}true` : `${out}false`;
    case "integer":
      return out + String(value.value);
    case "string":
      return out + quote(value.value);
    case "array": {
      out += "[";
      for (let i = 0; i < value.items.length; i++) {
        if (i > 0) out += ",";
        out = write(out, value.items[i] as Value);
      }
      return `${out}]`;
    }
    case "object": {
      // Sorted on a copy: the tree keeps the document's order for the caller. Names are never equal
      // within one accepted object, so the comparison never has a tie to break.
      const members = sortedByName(value.members);
      out += "{";
      for (let i = 0; i < members.length; i++) {
        const member = members[i] as Member;
        if (i > 0) out += ",";
        out = write(`${out}${quote(member.name)}:`, member.value);
      }
      return `${out}}`;
    }
  }
}

/** The members in code-unit order of their names; the array itself, uncopied, when it already is. */
function sortedByName(members: readonly Member[]): readonly Member[] {
  let sorted = true;
  for (let i = 1; i < members.length; i++) {
    if ((members[i - 1] as Member).name > (members[i] as Member).name) {
      sorted = false;
      break;
    }
  }
  return sorted ? members : members.slice().sort(byName);
}

function byName(a: Member, b: Member): number {
  return a.name < b.name ? -1 : 1;
}

// The length above which `quote` leaves the work to JSON.stringify.
const NATIVE_FROM = 24;

const HEX = "0123456789abcdef";

/** The escape of a UTF-16 unit that RFC 8785 section 3.2.2.2 escapes. */
function escapeOf(unit: number): string {
  switch (unit) {
    case 0x08:
      return "\\b";
    case 0x09:
      return "\\t";
    case 0x0a:
      return "\\n";
    case 0x0c:
      return "\\f";
    case 0x0d:
      return "\\r";
    case 0x22:
      return '\\"';
    case 0x5c:
      return "\\\\";
    default:
      return `\\u00${HEX.charAt(unit >> 4)}${HEX.charAt(unit & 15)}`;
  }
}

/**
 * A string as RFC 8785 section 3.2.2.2 writes it: the five short escapes, other controls as lowercase
 * \u00xx, quote and backslash escaped, everything else as it is, DEL, the slash and every character
 * above U+007F included.
 */
export function quote(text: string): string {
  // Past a few dozen characters the engine's own serializer is faster than a loop here (measured: 2x
  // at 64 characters, 7x at 4,096). For a well-formed string it writes exactly these bytes: its five
  // short escapes are this RFC's, its other controls are lowercase \u00xx, and it leaves DEL, the
  // slash and everything above U+007F as they are. A lone surrogate, which the reader never returns,
  // it escapes where the loop below would pass it on.
  if (text.length > NATIVE_FROM) return JSON.stringify(text);
  let out = "";
  let run = 0;
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit >= 0x20 && unit !== 0x22 && unit !== 0x5c) continue;
    out += text.slice(run, i) + escapeOf(unit);
    run = i + 1;
  }
  // The common string has nothing to escape and is wrapped without being copied piece by piece.
  return run === 0 ? `"${text}"` : `"${out}${text.slice(run)}"`;
}
