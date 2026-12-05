import { FOLD_RUNS } from "./fold-table.js";

const RUN_COUNT = FOLD_RUNS.length / 4;

/**
 * The smallest member of a code point's Unicode simple-folding orbit, the code point itself when it
 * is the smallest. Two names are the same name under simple folding exactly when their folded forms
 * are equal; this is the key Go's reader gives a name (`jcs.foldName`), so the two readers refuse
 * the same pairs: "amount" and "Amount", but also "k" and the Kelvin sign, "s" and the long s.
 */
function orbitMin(codePoint: number): number {
  let lo = 0;
  let hi = RUN_COUNT - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const base = mid * 4;
    const start = FOLD_RUNS[base] as number;
    if (codePoint < start) {
      hi = mid - 1;
      continue;
    }
    const count = FOLD_RUNS[base + 1] as number;
    const stride = FOLD_RUNS[base + 2] as number;
    const offset = codePoint - start;
    if (offset <= (count - 1) * stride) {
      // Inside the run: a member of it, or a gap between two members, which no run holds.
      return offset % stride === 0 ? codePoint + (FOLD_RUNS[base + 3] as number) : codePoint;
    }
    // Past the run's last member: the next run, which may start before the run's stride would have
    // reached it, is the one to look at.
    lo = mid + 1;
  }
  return codePoint;
}

/** The name under simple case folding: equal for two names exactly when `bytes.EqualFold` says so. */
export function foldName(name: string): string {
  let ascii = true;
  for (let i = 0; i < name.length; i++) {
    if (name.charCodeAt(i) >= 0x80) {
      ascii = false;
      break;
    }
  }
  // For ASCII the orbit's smallest is the capital, which is what upper-casing gives.
  if (ascii) return name.toUpperCase();
  let out = "";
  for (const ch of name) {
    out += String.fromCodePoint(orbitMin(ch.codePointAt(0) as number));
  }
  return out;
}
