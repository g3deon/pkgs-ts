/**
 * Helpers over lists of resource IDs. A list is sorted and without repeats, and its elements are
 * ASCII (A-Za-z0-9_-), so JavaScript's code-unit order is the bytewise order the Go twin sorts by.
 */

export function contains(sorted: readonly string[], value: string): boolean {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    const item = sorted[mid] as string;
    if (item < value) lo = mid + 1;
    else if (item > value) hi = mid;
    else return true;
  }
  return false;
}

/** How many elements of `add` the list `have` does not hold; allocates nothing. */
export function countMissing(have: readonly string[], add: readonly string[]): number {
  let missing = 0;
  let i = 0;
  for (const r of add) {
    while (i < have.length && (have[i] as string) < r) i++;
    if (i < have.length && have[i] === r) {
      i++;
      continue;
    }
    missing++;
  }
  return missing;
}

/** Joins two sorted lists without repeats into a new one. */
export function mergeCopy(a: readonly string[], b: readonly string[]): string[] {
  const out: string[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    if (j === b.length || (i < a.length && (a[i] as string) < (b[j] as string))) {
      out.push(a[i++] as string);
    } else if (i === a.length || (b[j] as string) < (a[i] as string)) {
      out.push(b[j++] as string);
    } else {
      out.push(a[i] as string);
      i++;
      j++;
    }
  }
  return out;
}

/**
 * The list without the elements of `drop`: the list itself when it holds none of them, and an empty
 * list when nothing is left.
 */
export function withoutAny(list: readonly string[], drop: readonly string[]): readonly string[] {
  if (list.length === 0) return list;
  if (drop.length === 0 || countMissing(drop, list) === list.length) return list;
  return list.filter((r) => !contains(drop, r));
}

/** Sorts a list of valid (ASCII) resources and drops repeats. */
export function sortCompact(resources: readonly string[]): string[] {
  const sorted = resources.slice().sort();
  const out: string[] = [];
  for (const r of sorted) {
    if (out.length === 0 || out[out.length - 1] !== r) out.push(r);
  }
  return out;
}

/**
 * Whether the text is longer than `limit` UTF-8 bytes. A lone surrogate counts as three bytes, the
 * size of the replacement character it would become.
 */
export function tooLong(text: string, limit: number): boolean {
  if (text.length > limit) return true;
  return text.length * 3 > limit && utf8Length(text) > limit;
}

/** The UTF-8 size of a string, counting an unpaired surrogate as 3 bytes. */
export function utf8Length(text: string): number {
  let bytes = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x80) bytes += 1;
    else if (c < 0x800) bytes += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length && isLow(text.charCodeAt(i + 1))) {
      bytes += 4;
      i++;
    } else bytes += 3;
  }
  return bytes;
}

export function isWellFormed(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0xd800 || c > 0xdfff) continue;
    if (c <= 0xdbff && i + 1 < text.length && isLow(text.charCodeAt(i + 1))) {
      i++;
      continue;
    }
    return false;
  }
  return true;
}

function isLow(c: number): boolean {
  return c >= 0xdc00 && c <= 0xdfff;
}
