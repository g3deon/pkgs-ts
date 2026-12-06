import { foldName } from "./fold.js";

/**
 * The strict reader. It reads the bytes of a document and nothing else reads them: not JSON.parse,
 * which keeps the last of two equal names, reads 1.0 and 1e2 as numbers, loses integers above 2^53,
 * replaces invalid UTF-8 and a lone surrogate with U+FFFD and drops a byte order mark, so a document
 * that one reader sees one way another sees another. Every document this package hashes, shows or
 * signs goes through here, and what is hashed and what is shown come from the one tree it returns.
 *
 * It follows RFC 8259's grammar and the I-JSON subset of RFC 7493, as the Go reader does, and refuses
 * with a reason from a closed list that never quotes the document.
 */

/** The reasons a document is refused, a closed list shared with the Go reader. */
export type JsonReason =
  | "Too long"
  | "Byte order mark"
  | "Syntax"
  | "Invalid UTF-8"
  | "Lone surrogate"
  | "Control character"
  | "Noncharacter"
  | "Duplicate name"
  | "Case-colliding name"
  | "Not an integer"
  | "Number out of range"
  | "Too deep"
  | "Trailing text";

export interface NullValue {
  readonly kind: "null";
}
export interface BoolValue {
  readonly kind: "bool";
  readonly value: boolean;
}
/** An integer within plus or minus 2^53-1, exactly representable as a number. */
export interface IntegerValue {
  readonly kind: "integer";
  readonly value: number;
}
export interface StringValue {
  readonly kind: "string";
  readonly value: string;
}
export interface ArrayValue {
  readonly kind: "array";
  readonly items: readonly Value[];
}
export interface Member {
  readonly name: string;
  readonly value: Value;
}
/**
 * An object keeps its members in document order, as a list, never as a JavaScript object: a name such
 * as `__proto__` is a name like any other and nothing it holds can reach a prototype.
 */
export interface ObjectValue {
  readonly kind: "object";
  readonly members: readonly Member[];
}

/** A parsed document. Only the reader makes one. */
export type Value = NullValue | BoolValue | IntegerValue | StringValue | ArrayValue | ObjectValue;

/** The largest nesting the reader accepts: 32 containers deep. */
export const MAX_DEPTH = 32;
/** 2^53-1, the largest integer a double (and so every reader of RFC 7493) holds exactly. */
export const MAX_INTEGER = Number.MAX_SAFE_INTEGER;

// How many names an object compares by scanning before it builds a set: below this a scan of a few
// short strings is cheaper than hashing them.
const SCAN_LIMIT = 8;
// String.fromCharCode takes its arguments on the stack: chunk what is passed to it.
const CHUNK = 4096;

const NULL: NullValue = Object.freeze({ kind: "null" });
const TRUE: BoolValue = Object.freeze({ kind: "bool", value: true });
const FALSE: BoolValue = Object.freeze({ kind: "bool", value: false });

/** The tree of an accepted document, or the reason the document is refused. */
export type Reading = Value | JsonReason;

/** Reads the whole document: one value and nothing after it. `doc` is already known to be within its limit. */
export function readDocument(doc: Uint8Array): Reading {
  // RFC 8259 section 8.1 lets a parser ignore a BOM, which is exactly the two-readings risk this
  // reader exists to remove.
  if (doc.length >= 3 && doc[0] === 0xef && doc[1] === 0xbb && doc[2] === 0xbf) {
    return "Byte order mark";
  }
  const reader = new Reader(doc);
  const value = reader.value(0);
  if (value === undefined) return reader.reason as JsonReason;
  reader.skipSpace();
  if (reader.pos !== doc.length) return "Trailing text";
  return value;
}

class Reader {
  pos = 0;
  /** Why the last method that returned undefined did. */
  reason: JsonReason | undefined;

  private readonly doc: Uint8Array;

  constructor(doc: Uint8Array) {
    this.doc = doc;
  }

  private fail(reason: JsonReason): undefined {
    this.reason = reason;
    return undefined;
  }

  /** Skips the whitespace of RFC 8259 section 2: space, tab, line feed and carriage return. */
  skipSpace(): void {
    const doc = this.doc;
    let pos = this.pos;
    while (pos < doc.length) {
      const c = doc[pos];
      if (c !== 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0d) break;
      pos++;
    }
    this.pos = pos;
  }

  /** Reads one value; depth is the number of containers around it. */
  value(depth: number): Value | undefined {
    this.skipSpace();
    const doc = this.doc;
    if (this.pos >= doc.length) return this.fail("Syntax");
    const c = doc[this.pos] as number;
    switch (c) {
      case 0x7b: // {
        return this.object(depth + 1);
      case 0x5b: // [
        return this.array(depth + 1);
      case 0x22: {
        // "
        const text = this.string();
        return text === undefined ? undefined : { kind: "string", value: text };
      }
      case 0x74: // t
        return this.literal("true", TRUE);
      case 0x66: // f
        return this.literal("false", FALSE);
      case 0x6e: // n
        return this.literal("null", NULL);
    }
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return this.integer();
    return this.fail("Syntax");
  }

  private literal(word: string, value: Value): Value | undefined {
    const doc = this.doc;
    if (doc.length - this.pos < word.length) return this.fail("Syntax");
    for (let i = 0; i < word.length; i++) {
      if (doc[this.pos + i] !== word.charCodeAt(i)) return this.fail("Syntax");
    }
    this.pos += word.length;
    return value;
  }

  /**
   * Reads -?(0|[1-9][0-9]*) and refuses everything else a number can be: -0, a leading zero, a fraction,
   * an exponent and anything outside plus or minus 2^53-1.
   */
  private integer(): Value | undefined {
    const doc = this.doc;
    let pos = this.pos;
    let negative = false;
    if (doc[pos] === 0x2d) {
      negative = true;
      pos++;
    }
    let c = doc[pos];
    if (c === undefined || c < 0x30 || c > 0x39) {
      this.pos = pos;
      return this.fail("Syntax");
    }
    const start = pos;
    if (c === 0x30) {
      pos++;
      this.pos = pos;
      if (negative) return this.fail("Not an integer"); // -0
      c = doc[pos];
      if (c !== undefined && c >= 0x30 && c <= 0x39) return this.fail("Not an integer"); // leading zero
    } else {
      while (pos < doc.length) {
        c = doc[pos];
        if (c === undefined || c < 0x30 || c > 0x39) break;
        pos++;
      }
      this.pos = pos;
    }
    c = doc[pos];
    if (c === 0x2e || c === 0x65 || c === 0x45) return this.fail("Not an integer"); // . e E
    const digits = pos - start;
    // 2^53-1 has 16 digits: a longer run is out of range without being added up.
    if (digits > 16) return this.fail("Number out of range");
    let n = 0;
    for (let i = start; i < pos; i++) n = n * 10 + ((doc[i] as number) - 0x30);
    // A 16-digit run can pass 2^53 and lose its last bit, but never rounds back below it.
    if (n > MAX_INTEGER) return this.fail("Number out of range");
    return { kind: "integer", value: negative ? -n : n };
  }

  private array(depth: number): Value | undefined {
    if (depth > MAX_DEPTH) return this.fail("Too deep");
    const doc = this.doc;
    this.pos++; // [
    const items: Value[] = [];
    this.skipSpace();
    if (this.pos < doc.length && doc[this.pos] === 0x5d) {
      this.pos++;
      return { kind: "array", items };
    }
    for (;;) {
      const item = this.value(depth);
      if (item === undefined) return undefined;
      items.push(item);
      this.skipSpace();
      if (this.pos >= doc.length) return this.fail("Syntax");
      const c = doc[this.pos];
      this.pos++;
      if (c === 0x2c) continue;
      if (c === 0x5d) return { kind: "array", items };
      return this.fail("Syntax");
    }
  }

  private object(depth: number): Value | undefined {
    if (depth > MAX_DEPTH) return this.fail("Too deep");
    const doc = this.doc;
    this.pos++; // {
    const members: Member[] = [];
    // The names under simple folding (the match Go's encoding/json makes between a name and a struct
    // field), so two names that one reader could take for one are refused whatever their case or
    // Kelvin-sign spelling.
    const folded: string[] = [];
    let foldedSet: Set<string> | undefined;
    this.skipSpace();
    if (this.pos < doc.length && doc[this.pos] === 0x7d) {
      this.pos++;
      return { kind: "object", members };
    }
    for (;;) {
      this.skipSpace();
      if (this.pos >= doc.length || doc[this.pos] !== 0x22) return this.fail("Syntax");
      const name = this.string();
      if (name === undefined) return undefined;
      const key = foldName(name);
      const seen = foldedSet === undefined ? folded.includes(key) : foldedSet.has(key);
      if (seen) {
        return this.fail(hasMember(members, name) ? "Duplicate name" : "Case-colliding name");
      }
      if (foldedSet !== undefined) {
        foldedSet.add(key);
      } else {
        folded.push(key);
        if (folded.length > SCAN_LIMIT) foldedSet = new Set(folded);
      }
      this.skipSpace();
      if (this.pos >= doc.length || doc[this.pos] !== 0x3a) return this.fail("Syntax");
      this.pos++;
      const value = this.value(depth);
      if (value === undefined) return undefined;
      members.push({ name, value });
      this.skipSpace();
      if (this.pos >= doc.length) return this.fail("Syntax");
      const c = doc[this.pos];
      this.pos++;
      if (c === 0x2c) continue;
      if (c === 0x7d) return { kind: "object", members };
      return this.fail("Syntax");
    }
  }

  /**
   * Reads a string whose opening quote is at pos, checking UTF-8 (RFC 8259 section 8.1), refusing
   * unescaped controls (section 7), lone surrogate escapes (RFC 8785 section 3.2.2.2, RFC 7493 section
   * 2.1) and noncharacters (RFC 7493 section 2.1).
   */
  private string(): string | undefined {
    const doc = this.doc;
    const start = this.pos + 1;
    let pos = start;
    // The common string is ASCII with no escape: found and sliced in one pass.
    for (; pos < doc.length; pos++) {
      const c = doc[pos] as number;
      if (c === 0x22) {
        this.pos = pos + 1;
        return asciiSlice(doc, start, pos);
      }
      if (c < 0x20) {
        this.pos = pos;
        return this.fail("Control character");
      }
      if (c === 0x5c || c >= 0x80) break;
    }
    if (pos >= doc.length) {
      this.pos = pos;
      return this.fail("Syntax");
    }
    return this.slowString(start, pos);
  }

  /** The rest of a string that has an escape or a non-ASCII byte in it, from the first one. */
  private slowString(start: number, from: number): string | undefined {
    const doc = this.doc;
    let out = asciiSlice(doc, start, from);
    let units: number[] = [];
    let pos = from;
    for (;;) {
      if (units.length >= CHUNK) {
        out += String.fromCharCode(...units);
        units = [];
      }
      if (pos >= doc.length) {
        this.pos = pos;
        return this.fail("Syntax");
      }
      const c = doc[pos] as number;
      if (c === 0x22) {
        this.pos = pos + 1;
        return units.length === 0 ? out : out + String.fromCharCode(...units);
      }
      if (c < 0x20) {
        this.pos = pos;
        return this.fail("Control character");
      }
      if (c === 0x5c) {
        pos++;
        if (pos >= doc.length) {
          this.pos = pos;
          return this.fail("Syntax");
        }
        const e = doc[pos] as number;
        pos++;
        switch (e) {
          case 0x22:
          case 0x5c:
          case 0x2f:
            units.push(e);
            continue;
          case 0x62:
            units.push(0x08);
            continue;
          case 0x66:
            units.push(0x0c);
            continue;
          case 0x6e:
            units.push(0x0a);
            continue;
          case 0x72:
            units.push(0x0d);
            continue;
          case 0x74:
            units.push(0x09);
            continue;
          case 0x75: {
            const u = this.hex4(pos);
            if (u < 0) {
              this.pos = pos;
              return this.fail("Syntax");
            }
            pos += 4;
            if (u >= 0xd800 && u <= 0xdbff) {
              // A high surrogate needs a \u low surrogate straight after it.
              if (doc.length - pos < 2 || doc[pos] !== 0x5c || doc[pos + 1] !== 0x75) {
                this.pos = pos;
                return this.fail("Lone surrogate");
              }
              pos += 2;
              const low = this.hex4(pos);
              if (low < 0) {
                this.pos = pos;
                return this.fail("Syntax");
              }
              pos += 4;
              if (low < 0xdc00 || low > 0xdfff) {
                this.pos = pos;
                return this.fail("Lone surrogate");
              }
              const pair = 0x10000 + ((u - 0xd800) << 10) + (low - 0xdc00);
              if (isNoncharacter(pair)) {
                this.pos = pos;
                return this.fail("Noncharacter");
              }
              units.push(u, low);
              continue;
            }
            if (u >= 0xdc00 && u <= 0xdfff) {
              this.pos = pos;
              return this.fail("Lone surrogate");
            }
            if (isNoncharacter(u)) {
              this.pos = pos;
              return this.fail("Noncharacter");
            }
            units.push(u);
            continue;
          }
        }
        this.pos = pos;
        return this.fail("Syntax");
      }
      if (c < 0x80) {
        units.push(c);
        pos++;
        continue;
      }
      // Strict UTF-8, the set Go's utf8.DecodeRune accepts: no overlong form, no encoded surrogate, no
      // value above U+10FFFF, no stray continuation byte, no truncated sequence.
      let cp: number;
      let size: number;
      const b1 = doc[pos + 1];
      const b2 = doc[pos + 2];
      const b3 = doc[pos + 3];
      if (c >= 0xc2 && c <= 0xdf && isContinuation(b1)) {
        cp = ((c & 0x1f) << 6) | ((b1 as number) & 0x3f);
        size = 2;
      } else if (
        c >= 0xe0 &&
        c <= 0xef &&
        b1 !== undefined &&
        isContinuation(b2) &&
        (c === 0xe0
          ? b1 >= 0xa0 && b1 <= 0xbf
          : c === 0xed
            ? b1 >= 0x80 && b1 <= 0x9f
            : isContinuation(b1))
      ) {
        cp = ((c & 0x0f) << 12) | ((b1 & 0x3f) << 6) | ((b2 as number) & 0x3f);
        size = 3;
      } else if (
        c >= 0xf0 &&
        c <= 0xf4 &&
        b1 !== undefined &&
        isContinuation(b2) &&
        isContinuation(b3) &&
        (c === 0xf0
          ? b1 >= 0x90 && b1 <= 0xbf
          : c === 0xf4
            ? b1 >= 0x80 && b1 <= 0x8f
            : isContinuation(b1))
      ) {
        cp =
          ((c & 0x07) << 18) |
          ((b1 & 0x3f) << 12) |
          (((b2 as number) & 0x3f) << 6) |
          ((b3 as number) & 0x3f);
        size = 4;
      } else {
        this.pos = pos;
        return this.fail("Invalid UTF-8");
      }
      if (isNoncharacter(cp)) {
        this.pos = pos;
        return this.fail("Noncharacter");
      }
      if (cp >= 0x10000) {
        const v = cp - 0x10000;
        units.push(0xd800 + (v >> 10), 0xdc00 + (v & 0x3ff));
      } else {
        units.push(cp);
      }
      pos += size;
    }
  }

  /** Four hexadecimal digits, either case, at `at`; -1 when they are not there. */
  private hex4(at: number): number {
    const doc = this.doc;
    if (doc.length - at < 4) return -1;
    let u = 0;
    for (let i = 0; i < 4; i++) {
      const c = doc[at + i] as number;
      let d: number;
      if (c >= 0x30 && c <= 0x39) d = c - 0x30;
      else if (c >= 0x61 && c <= 0x66) d = c - 0x61 + 10;
      else if (c >= 0x41 && c <= 0x46) d = c - 0x41 + 10;
      else return -1;
      u = (u << 4) | d;
    }
    return u;
  }
}

function isContinuation(byte: number | undefined): boolean {
  return byte !== undefined && (byte & 0xc0) === 0x80;
}

/** A Unicode noncharacter: U+FDD0 to U+FDEF and the last two code points of each plane (RFC 7493 section 2.1). */
function isNoncharacter(cp: number): boolean {
  return (cp >= 0xfdd0 && cp <= 0xfdef) || (cp & 0xfffe) === 0xfffe;
}

function hasMember(members: readonly Member[], name: string): boolean {
  for (const member of members) {
    if (member.name === name) return true;
  }
  return false;
}

/** The string of ASCII bytes doc[start..end): already known to hold nothing above 0x7f. */
function asciiSlice(doc: Uint8Array, start: number, end: number): string {
  if (end - start <= CHUNK) {
    return String.fromCharCode.apply(null, doc.subarray(start, end) as unknown as number[]);
  }
  let out = "";
  for (let at = start; at < end; at += CHUNK) {
    out += String.fromCharCode.apply(
      null,
      doc.subarray(at, Math.min(at + CHUNK, end)) as unknown as number[],
    );
  }
  return out;
}
