import { fail, ok, type Result, reasons } from "./errors.js";
import { buildGrant, problemError } from "./grant.js";
import { limits } from "./limits.js";
import { Build, type PermissionSet } from "./set.js";
import { isWellFormed, utf8Length } from "./sorted.js";

/** What a document is read from: text, or the UTF-8 bytes of a response body. */
export type JsonDocument = string | Uint8Array;

// A fatal decoder refuses exactly what UTF-8 refuses (an overlong form, an encoded surrogate, a
// value above U+10FFFF, a truncated sequence), as Go's utf8.Valid does. ignoreBOM keeps a leading
// U+FEFF in the text, where the scanner refuses it like any byte that is not a token.
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/**
 * The text of a document, or the reason it is refused before any structure is read: more than
 * `limits.maxDocumentBytes` (counted in UTF-8 bytes), then text that is not UTF-8. A JS string with
 * an unpaired surrogate is the analogue of invalid UTF-8 and is never turned into U+FFFD.
 */
export function documentText(doc: JsonDocument): { text: string } | { reason: string } {
  if (typeof doc === "string") {
    if (doc.length > limits.maxDocumentBytes) return { reason: reasons.tooLarge };
    if (utf8Length(doc) > limits.maxDocumentBytes) return { reason: reasons.tooLarge };
    if (!isWellFormed(doc)) return { reason: reasons.malformedJSON };
    return { text: doc };
  }
  if (!(doc instanceof Uint8Array)) return { reason: reasons.malformedJSON };
  if (doc.length > limits.maxDocumentBytes) return { reason: reasons.tooLarge };
  try {
    return { text: decoder.decode(doc) };
  } catch {
    return { reason: reasons.malformedJSON };
  }
}

/**
 * Reads the JSON this package accepts. It is not a general JSON reader: every method reports false
 * for anything outside the grammar it was asked for, which is how a type that is not the expected
 * one (a number, null, a nested array) becomes Malformed JSON without being parsed. The document is
 * valid UTF-8 text by now, so only ASCII structure matters.
 */
export class Scanner {
  readonly #data: string;
  #pos = 0;

  constructor(data: string) {
    this.#data = data;
  }

  #skipSpace(): void {
    const data = this.#data;
    while (this.#pos < data.length) {
      const c = data.charCodeAt(this.#pos);
      if (c === 32 || c === 9 || c === 10 || c === 13) this.#pos++;
      else return;
    }
  }

  /** The next character code after whitespace, or -1 at the end. */
  #peek(): number {
    this.#skipSpace();
    return this.#pos < this.#data.length ? this.#data.charCodeAt(this.#pos) : -1;
  }

  #consume(c: number): boolean {
    if (this.#peek() !== c) return false;
    this.#pos++;
    return true;
  }

  /** Whether the next token, after whitespace, opens a string. */
  peekString(): boolean {
    return this.#peek() === 34;
  }

  /** True when only whitespace is left, so trailing data is refused. */
  atEnd(): boolean {
    this.#skipSpace();
    return this.#pos === this.#data.length;
  }

  /**
   * Reads the literal true or false and nothing else: null, a number, a string and a capital are
   * refused, and so is a literal glued to what follows it (the object's reader wants a comma or a
   * brace next).
   */
  boolean(): boolean | undefined {
    this.#skipSpace();
    if (this.#data.startsWith("true", this.#pos)) {
      this.#pos += 4;
      return true;
    }
    if (this.#data.startsWith("false", this.#pos)) {
      this.#pos += 5;
      return false;
    }
    return undefined;
  }

  /** Reads [ element, element ]; element reads one value and says whether it was well formed. */
  array(element: () => boolean): boolean {
    if (!this.#consume(91)) return false;
    if (this.#consume(93)) return true;
    for (;;) {
      if (!element()) return false;
      if (this.#consume(44)) continue;
      return this.#consume(93);
    }
  }

  /**
   * Reads { "key": value, ... }; member reads the value of key (the colon is already taken) and says
   * whether the key is known, not repeated and its value well formed.
   */
  object(member: (key: string) => boolean): boolean {
    if (!this.#consume(123)) return false;
    for (;;) {
      const key = this.str();
      if (key === undefined || !this.#consume(58) || !member(key)) return false;
      if (this.#consume(44)) continue;
      return this.#consume(125);
    }
  }

  /**
   * Reads an array of strings. Every element is read, so a malformed one anywhere still decides, but
   * no more than limit + 1 are kept: one past the cap is all the caller needs to see that the cap was
   * crossed, and what is kept never grows with a document of empty strings. `undefined` is a
   * malformed array.
   */
  strings(limit: number): string[] | undefined {
    const list: string[] = [];
    const ok = this.array(() => {
      const item = this.str();
      if (list.length <= limit) list.push(item ?? "");
      return item !== undefined;
    });
    return ok ? list : undefined;
  }

  /**
   * Reads a JSON string and returns its text with the escapes resolved. It refuses a control
   * character, an unknown escape and a \u surrogate that is not part of a pair.
   */
  str(): string | undefined {
    if (this.#peek() !== 34) return undefined;
    const data = this.#data;
    this.#pos++;
    const start = this.#pos;
    while (this.#pos < data.length) {
      const c = data.charCodeAt(this.#pos);
      if (c === 34) {
        const text = data.slice(start, this.#pos);
        this.#pos++;
        return text;
      }
      if (c === 92) return this.#escaped(start);
      if (c < 0x20) return undefined;
      this.#pos++;
    }
    return undefined;
  }

  /** Finishes a string that has an escape in it, from the start of its text. */
  #escaped(start: number): string | undefined {
    const data = this.#data;
    let out = "";
    let run = start;
    while (this.#pos < data.length) {
      const c = data.charCodeAt(this.#pos);
      if (c === 34) {
        out += data.slice(run, this.#pos);
        this.#pos++;
        return out;
      }
      if (c < 0x20) return undefined;
      if (c !== 92) {
        this.#pos++;
        continue;
      }
      out += data.slice(run, this.#pos);
      this.#pos++;
      if (this.#pos >= data.length) return undefined;
      const esc = data.charCodeAt(this.#pos);
      this.#pos++;
      switch (esc) {
        case 34:
        case 92:
        case 47:
          out += String.fromCharCode(esc);
          break;
        case 98:
          out += String.fromCharCode(8);
          break;
        case 102:
          out += String.fromCharCode(12);
          break;
        case 110:
          out += String.fromCharCode(10);
          break;
        case 114:
          out += String.fromCharCode(13);
          break;
        case 116:
          out += String.fromCharCode(9);
          break;
        case 117: {
          const u = this.#unicodeEscape();
          if (u === undefined) return undefined;
          out += u;
          break;
        }
        default:
          return undefined;
      }
      run = this.#pos;
    }
    return undefined;
  }

  /**
   * Reads the four hex digits after \u. A high surrogate must be followed by \u and a low one, and a
   * low surrogate may not come alone: serde refuses both and a lenient decoder would hide them as
   * U+FFFD, so this is checked by hand.
   */
  #unicodeEscape(): string | undefined {
    const data = this.#data;
    const first = this.#hex4();
    if (first < 0) return undefined;
    if (first >= 0xd800 && first < 0xdc00) {
      if (this.#pos + 1 >= data.length || data.charCodeAt(this.#pos) !== 92) return undefined;
      if (data.charCodeAt(this.#pos + 1) !== 117) return undefined;
      this.#pos += 2;
      const second = this.#hex4();
      if (second < 0xdc00 || second >= 0xe000) return undefined;
      return String.fromCharCode(first, second);
    }
    if (first >= 0xdc00 && first < 0xe000) return undefined;
    return String.fromCharCode(first);
  }

  /** Four hex digits of either case as a number, or -1. */
  #hex4(): number {
    const data = this.#data;
    if (this.#pos + 4 > data.length) return -1;
    let r = 0;
    for (let i = 0; i < 4; i++) {
      const c = data.charCodeAt(this.#pos + i);
      let v: number;
      if (c >= 48 && c <= 57) v = c - 48;
      else if (c >= 97 && c <= 102) v = c - 87;
      else if (c >= 65 && c <= 70) v = c - 55;
      else return -1;
      r = (r << 4) | v;
    }
    this.#pos += 4;
    return r;
  }
}

/** A grant as written, before any rule about permissions or resources is applied. */
interface RawGrant {
  permission: string;
  resources: string[];
  hasResources: boolean;
  /** The value of the key deny; false is the same as no key. */
  deny: boolean;
}

function scanGrant(s: Scanner): { grant: RawGrant; ok: boolean } {
  const g: RawGrant = { permission: "", resources: [], hasResources: false, deny: false };
  // The element is a permission string or an object.
  const peeked = s.peekString();
  if (peeked) {
    const permission = s.str();
    if (permission === undefined) return { grant: g, ok: false };
    g.permission = permission;
    return { grant: g, ok: true };
  }
  let seenPermission = false;
  let seenDeny = false;
  const done = s.object((key) => {
    switch (key) {
      case "deny": {
        if (seenDeny) return false;
        seenDeny = true;
        const v = s.boolean();
        if (v === undefined) return false;
        g.deny = v;
        return true;
      }
      case "permission": {
        if (seenPermission) return false;
        seenPermission = true;
        const v = s.str();
        if (v === undefined) return false;
        g.permission = v;
        return true;
      }
      case "resources": {
        if (g.hasResources) return false;
        g.hasResources = true;
        const v = s.strings(limits.maxResources);
        if (v === undefined) return false;
        g.resources = v;
        return true;
      }
    }
    return false;
  });
  return { grant: g, ok: done && seenPermission };
}

/**
 * Reads the structure of a set document: it accepts exactly the grammar of {@link parseSet} and
 * nothing else, so anything it does not understand is Malformed JSON by construction. It does not
 * stop at the cap: a bad element after the 1,025th is still malformed, which outranks Too many
 * grants.
 */
function scanSet(text: string): RawGrant[] | undefined {
  const s = new Scanner(text);
  const grants: RawGrant[] = [];
  const done = s.array(() => {
    const { grant, ok } = scanGrant(s);
    if (grants.length <= limits.maxGrants) grants.push(grant);
    return ok;
  });
  return done && s.atEnd() ? grants : undefined;
}

/**
 * Reads a set from JSON:
 *
 *     ["atta:jobs.retry", {"permission": "atta:agents.edit.selected", "resources": ["12", "7"]},
 *      {"permission": "atta:agents.edit.selected", "resources": ["7"], "deny": true}]
 *
 * An entry is a string (a grant with no resources) or an object, which may carry `"deny": true` to
 * be a denial. It reads in this order, and the first failure decides:
 *
 * 1. more than `limits.maxDocumentBytes` bytes: Too large;
 * 2. the structure of the whole document, all of it as Malformed JSON: invalid UTF-8, a byte order
 *    mark, a \u escape of a lone surrogate, trailing data, a top level that is not an array, an
 *    element that is neither a string nor an object, a key other than permission, resources and deny
 *    (case-sensitive, compared after unescaping), a repeated key, a missing permission, a value of
 *    the wrong JSON type, null included, and a deny that is not the literal true or false;
 * 3. more than `limits.maxGrants` elements: Too many grants;
 * 4. each entry from the left, as {@link newGrant} or {@link newDenial} checks it, with the pair
 *    `grant` (its zero-based index).
 *
 * `JSON.parse` cannot read it: it keeps the last of two equal keys and turns nothing into an error
 * where this reader must refuse, so the document is read by a reader of this package.
 */
export function parseSet(doc: JsonDocument): Result<PermissionSet> {
  const read = documentText(doc);
  if ("reason" in read) return fail("invalid_set", ["reason", read.reason]);
  const raws = scanSet(read.text);
  if (raws === undefined) return fail("invalid_set", ["reason", reasons.malformedJSON]);
  if (raws.length > limits.maxGrants) {
    return fail("invalid_set", ["reason", reasons.tooManyGrants]);
  }
  const b = new Build();
  for (let i = 0; i < raws.length; i++) {
    const r = raws[i] as RawGrant;
    const g = buildGrant(r.permission, r.resources, r.hasResources, r.deny);
    const p = "problem" in g ? g : b.add(g);
    if (p !== undefined) return { ok: false, error: problemError(p, i) };
  }
  return ok(b.set());
}
