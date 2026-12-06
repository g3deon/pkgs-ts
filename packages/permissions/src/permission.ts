import { construct, opened, refuseConstruction } from "./brand.js";
import { fail, ok, type Result, reasons } from "./errors.js";
import { intern } from "./intern.js";
import { limits } from "./limits.js";
import { tooLong } from "./sorted.js";

/** What a scope is, decided by its word alone: allows reads no catalog. */
export const ScopeKind = Object.freeze({ none: 0, all: 1, own: 2, list: 3 } as const);
export type ScopeKind = (typeof ScopeKind)[keyof typeof ScopeKind];

/** The parsed pieces of a valid permission text. */
export interface PermissionData {
  readonly text: string;
  /** Where the service ends: the index of the colon. */
  readonly colon: number;
  /** The index of the dot before the scope, or 0 without a scope (a dot is never first). */
  readonly scopeDot: number;
  readonly kind: ScopeKind;
}

export const inspectSymbol = Symbol.for("nodejs.util.inspect.custom");

// Assigned by the class's static block, so no other module can read or build the private state.
export let makePermission: (d: PermissionData) => Permission;
export let readPermission: (p: Permission) => PermissionData;

/**
 * A parsed permission text, `service:domain.action` or `service:domain.action.scope`. Only
 * {@link parsePermission} makes one, and a valid text has one spelling, so parsing `toString()`
 * again gives the same permission.
 */
export class Permission {
  readonly #d: PermissionData;

  private constructor(d: PermissionData) {
    if (!opened()) refuseConstruction();
    this.#d = d;
    Object.freeze(this);
  }

  static {
    makePermission = (d) => construct(() => new Permission(d));
    readPermission = (p) => p.#d;
  }

  /** The exact text. */
  toString(): string {
    return this.#d.text;
  }

  /** The part before the colon. */
  get service(): string {
    return this.#d.text.slice(0, this.#d.colon);
  }

  /** `domain.action`, the entry a catalog declares. */
  get name(): string {
    const d = this.#d;
    return d.text.slice(d.colon + 1, d.scopeDot === 0 ? d.text.length : d.scopeDot);
  }

  /** The optional third segment, or "" when there is none. */
  get scope(): string {
    const d = this.#d;
    return d.scopeDot === 0 ? "" : d.text.slice(d.scopeDot + 1);
  }

  toJSON(): string {
    return this.#d.text;
  }

  [inspectSymbol](): string {
    return `Permission(${this.#d.text})`;
  }
}

function isSegmentChar(c: number): boolean {
  return (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95;
}

/**
 * The rule of one segment text[start, end), the same for the pieces of a permission and for a
 * catalog's service and scopes, so the two cannot drift. Returns the reason, or "" when valid.
 */
export function checkSegmentRange(text: string, start: number, end: number): string {
  if (end === start) return reasons.emptySegment;
  for (let i = start; i < end; i++) {
    if (!isSegmentChar(text.charCodeAt(i))) return reasons.invalidCharacter;
  }
  if (end - start > limits.maxSegmentBytes) return reasons.segmentTooLong;
  const first = text.charCodeAt(start);
  if (first < 97 || first > 122) return reasons.segmentStart;
  return "";
}

export function checkSegment(segment: string): string {
  return checkSegmentRange(segment, 0, segment.length);
}

export function isReserved(segment: string): boolean {
  return segment === "all";
}

function isReservedRange(text: string, start: number, end: number): boolean {
  return end - start === 3 && text.startsWith("all", start);
}

/**
 * The grammar is permission = service ":" domain "." action [ "." scope ] with segment =
 * [a-z][a-z0-9_]{0,30}. The first rule broken, in the order of the Go twin, decides the reason; the
 * result is the reason when the text is refused. A caller that will use the text as a lookup key
 * passes `keep`, which internalizes it (see {@link intern}); one that only reads it does not pay.
 */
export function scanPermission(text: string, keep = false): PermissionData | string {
  if (typeof text !== "string" || text.length === 0) return reasons.empty;
  if (tooLong(text, limits.maxPermissionBytes)) return reasons.tooLong;
  let colon = -1;
  let colons = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (isSegmentChar(c) || c === 46) continue;
    if (c === 58) {
      if (colons === 0) colon = i;
      colons++;
      continue;
    }
    return reasons.invalidCharacter;
  }
  if (colons === 0) return reasons.noService;
  if (colons > 1) return reasons.tooManyColons;
  // The service is checked before the pieces after the colon are counted, so a dot in it is an
  // invalid character and not a longer service.
  const serviceReason = checkSegmentRange(text, 0, colon);
  if (serviceReason !== "") return serviceReason;

  let dots = 0;
  for (let i = colon + 1; i < text.length; i++) {
    if (text.charCodeAt(i) === 46) dots++;
  }
  if (dots < 1) return reasons.tooFewSegments;
  if (dots > 2) return reasons.tooManySegments;

  // Each piece, left to right, so the first one to fail decides the reason.
  let domainEnd = 0;
  let actionStart = 0;
  let actionEnd = 0;
  for (let start = colon + 1, piece = 0; ; piece++) {
    let end = text.indexOf(".", start);
    if (end < 0) end = text.length;
    const reason = checkSegmentRange(text, start, end);
    if (reason !== "") return reason;
    if (piece === 0) domainEnd = end;
    else if (piece === 1) {
      actionStart = start;
      actionEnd = end;
    }
    if (end === text.length) break;
    start = end + 1;
  }

  const scopeDot = dots === 2 ? text.lastIndexOf(".") : 0;
  if (
    isReservedRange(text, 0, colon) ||
    isReservedRange(text, colon + 1, domainEnd) ||
    isReservedRange(text, actionStart, actionEnd)
  ) {
    return reasons.reserved;
  }
  let kind: ScopeKind = ScopeKind.none;
  if (scopeDot !== 0) {
    const scopeStart = scopeDot + 1;
    if (text.length - scopeStart === 3 && text.startsWith("all", scopeStart)) {
      kind = ScopeKind.all;
    } else if (text.length - scopeStart === 3 && text.startsWith("own", scopeStart)) {
      kind = ScopeKind.own;
    } else {
      kind = ScopeKind.list;
    }
  }
  return { text: keep ? intern(text) : text, colon, scopeDot, kind };
}

/**
 * Reads the text of one permission. Nothing is trimmed or case-folded, so no two implementations
 * can disagree on a normalization. The word `all` is reserved as a service, a domain or an action.
 */
export function parsePermission(text: string): Result<Permission> {
  const parsed = scanPermission(text);
  if (typeof parsed === "string") return fail("invalid_permission", ["reason", parsed]);
  return ok(makePermission(parsed));
}
