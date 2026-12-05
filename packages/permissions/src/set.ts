import { construct, opened, refuseConstruction } from "./brand.js";
import {
  type Coverage,
  type CoverageData,
  type Denial,
  type Denied,
  EMPTY_COVERAGE,
  Extent,
  makeCoverage,
  makeDenied,
  NO_DENIAL,
} from "./coverage.js";
import { fail, ok, type Result, reasons } from "./errors.js";
import {
  type Grant,
  type GrantData,
  makeGrant,
  NO_RESOURCES,
  type Problem,
  problem,
  problemError,
  readGrant,
} from "./grant.js";
import { intern } from "./intern.js";
import { limits } from "./limits.js";
import { inspectSymbol, type PermissionData, ScopeKind, scanPermission } from "./permission.js";
import { countMissing, mergeCopy, sortCompact, withoutAny } from "./sorted.js";

/** A grant or a denial of a set under its permission text, with the list it holds. */
export interface Entry {
  readonly text: string;
  readonly perm: PermissionData;
  readonly resources: readonly string[];
  readonly kind: ScopeKind;
}

/**
 * The state of a set. `grants` and `denials` map a permission's exact text to the entry; a grant and
 * a denial of one text are both kept, each in its own map. `index` is built once, only when the set
 * holds a denial: for a permission without a scope its own text, for one with scopes its all text
 * (service:domain.action.all), and says what the set denies of it. It is what allows, denies and
 * {@link PermissionSet.denied} read.
 */
export interface SetData {
  readonly grants: ReadonlyMap<string, Entry>;
  readonly denials: ReadonlyMap<string, Entry>;
  readonly index: ReadonlyMap<string, Denial> | undefined;
}

const WHOLE: Denial = Object.freeze({ all: true, ids: Object.freeze([]) });

/**
 * Reads the denials into the index. A permission denied under one list name shares that list; under
 * several, the lists are joined, sorted and compacted once per permission. A whole denial (of the
 * text without a scope, or of scope all) leaves no IDs.
 */
function buildIndex(denials: ReadonlyMap<string, Entry>): Map<string, Denial> | undefined {
  if (denials.size === 0) return undefined;
  const index = new Map<string, Denial>();
  let more: Map<string, (readonly string[])[]> | undefined;
  for (const [text, e] of denials) {
    switch (e.kind) {
      case ScopeKind.none:
      case ScopeKind.all:
        index.set(text, WHOLE);
        break;
      case ScopeKind.list: {
        const key = intern(`${text.slice(0, e.perm.scopeDot)}.all`);
        const have = index.get(key);
        if (have === undefined) {
          index.set(key, { all: false, ids: e.resources });
        } else if (!have.all) {
          more ??= new Map();
          const lists = more.get(key);
          if (lists === undefined) more.set(key, [e.resources]);
          else lists.push(e.resources);
        }
        break;
      }
    }
  }
  if (more !== undefined) {
    for (const [key, lists] of more) {
      const have = index.get(key);
      if (have === undefined || have.all) continue;
      const joined = have.ids.slice();
      for (const l of lists) joined.push(...l);
      index.set(key, { all: false, ids: Object.freeze(sortCompact(joined)) });
    }
  }
  return index;
}

/** What one grant or denial is when written in a set's document. */
export type SetDocumentEntry =
  | string
  | {
      readonly permission: string;
      readonly resources?: readonly string[];
      readonly deny?: true;
    };

interface SortedEntry extends Entry {
  readonly denial: boolean;
}

const EMPTY: SetData = Object.freeze({
  grants: new Map<string, Entry>(),
  denials: new Map<string, Entry>(),
  index: undefined,
});

// Assigned by the class's static block, so no other module can read or build the private state.
export let makeSet: (
  grants: Map<string, Entry>,
  denials: Map<string, Entry> | undefined,
) => PermissionSet;
export let readSet: (s: PermissionSet) => SetData;

/**
 * The grants and denials of one subject, in any number of services. It is immutable. A denial
 * always wins over every grant (see {@link allows}). Roles are not here: whoever assigns grants
 * expands them into a flat set before an enforcer sees it.
 */
export class PermissionSet {
  readonly #d: SetData;

  private constructor(grants: Map<string, Entry>, denials: Map<string, Entry> | undefined) {
    if (!opened()) refuseConstruction();
    const d = denials ?? new Map<string, Entry>();
    this.#d = { grants, denials: d, index: buildIndex(d) };
    Object.freeze(this);
  }

  static {
    makeSet = (grants, denials) => construct(() => new PermissionSet(grants, denials));
    // A value that is not a PermissionSet (forged, or not an object) holds nothing: it allows nothing.
    readSet = (s) => (typeof s === "object" && s !== null && #d in s ? s.#d : EMPTY);
  }

  /** The number of entries, grants and denials. */
  get size(): number {
    return this.#d.grants.size + this.#d.denials.size;
  }

  /**
   * allows for a requirement with no resource, and false when the text is not a valid permission, so
   * a set fits a UI's `can("atta:jobs.retry")`. A text of a resource scope (a list or own) always
   * gives false, because it needs a resource: ask {@link allows} with a requirement. A denial is
   * honoured as {@link allows} honours it. It allocates nothing.
   */
  can(permission: string): boolean {
    // Every key of the grants was validated when the grant was built, so a text that is not a valid
    // permission is simply absent: no grammar check is needed on this path.
    const e = this.#d.grants.get(permission);
    if (e === undefined) return false;
    const index = this.#d.index;
    switch (e.kind) {
      case ScopeKind.none: {
        if (index === undefined) return true;
        const d = index.get(permission);
        return d === undefined || !d.all;
      }
      case ScopeKind.all:
        return index === undefined || !index.has(permission);
    }
    return false;
  }

  /**
   * The grants and the denials in canonical order: by permission text, bytewise, and for one text
   * the grant before the denial. It is the order the document is written in. Denials are among the
   * grants (see {@link Grant.isDenial}): rebuilding a set from them with `newGrant` would turn each
   * denial into a grant.
   */
  grants(): Grant[] {
    return sortedEntries(this.#d).map((e) =>
      makeGrant({ perm: e.perm, resources: e.resources, deny: e.denial }),
    );
  }

  /**
   * How much of the resources of a resource scope `service:domain.action.scope` (a list name or
   * own) the set covers: the filter a "list what I may see" handler needs. A text that is invalid,
   * has no scope or has the scope all covers nothing.
   */
  coverage(permission: string): Coverage {
    const p = scanPermission(permission);
    if (typeof p === "string" || (p.kind !== ScopeKind.own && p.kind !== ScopeKind.list)) {
      return makeCoverage(EMPTY_COVERAGE);
    }
    const prefix = p.text.slice(0, p.scopeDot);
    const allText = `${prefix}.all`;
    const d = this.#d.index?.get(allText) ?? NO_DENIAL;
    if (d.all) return makeCoverage(EMPTY_COVERAGE);
    const all = this.#d.grants.has(allText);
    const own = this.#d.grants.has(`${prefix}.own`);
    const listed =
      p.kind === ScopeKind.list
        ? withoutAny(this.#d.grants.get(permission)?.resources ?? NO_RESOURCES, d.ids)
        : NO_RESOURCES;
    const except = d.ids;
    const cover = (extent: Extent, l: readonly string[], e: readonly string[]): Coverage => {
      const data: CoverageData = { extent, listed: l, except: e };
      return makeCoverage(data);
    };
    if (all && except.length === 0) return cover(Extent.all, NO_RESOURCES, NO_RESOURCES);
    if (all) return cover(Extent.allExcept, NO_RESOURCES, except);
    if (own && listed.length === 0 && except.length === 0) {
      return cover(Extent.own, NO_RESOURCES, NO_RESOURCES);
    }
    if (own && listed.length === 0) return cover(Extent.ownExcept, NO_RESOURCES, except);
    if (own && except.length === 0) return cover(Extent.someOrOwn, listed, NO_RESOURCES);
    if (own) return cover(Extent.someOrOwnExcept, listed, except);
    if (listed.length > 0) return cover(Extent.some, listed, NO_RESOURCES);
    return makeCoverage(EMPTY_COVERAGE);
  }

  /**
   * What the set denies of the permission of a text, under any scope: `all` when it denies the whole
   * permission, otherwise the IDs it denies under any list name. For a scoped text that is a denial
   * of service:domain.action.all; for a text without a scope, a denial of that same text. A text
   * that is not a valid permission is denied whole, so a mistyped text never reads as "nothing
   * denied".
   */
  denied(permission: string): Denied {
    const p = scanPermission(permission);
    if (typeof p === "string") return makeDenied(WHOLE);
    const index = this.#d.index;
    switch (p.kind) {
      case ScopeKind.none:
      case ScopeKind.all:
        return makeDenied(index?.get(permission) ?? NO_DENIAL);
    }
    return makeDenied(index?.get(`${p.text.slice(0, p.scopeDot)}.all`) ?? NO_DENIAL);
  }

  /**
   * The canonical document: entries sorted by permission text and, for one text, the grant before
   * the denial; resources sorted and unique; a grant without resources as a plain string; an object's
   * keys in the order permission, resources, deny; no whitespace and no escapes. It is what
   * `JSON.stringify(set)` writes and what {@link parseSet} reads back.
   */
  toCanonicalJSON(): string {
    let out = "[";
    let first = true;
    for (const e of sortedEntries(this.#d)) {
      if (!first) out += ",";
      first = false;
      if (e.resources.length === 0 && !e.denial) {
        out += `"${e.text}"`;
        continue;
      }
      out += `{"permission":"${e.text}"`;
      if (e.resources.length > 0) out += `,"resources":["${e.resources.join('","')}"]`;
      if (e.denial) out += ',"deny":true';
      out += "}";
    }
    return `${out}]`;
  }

  /** The canonical document as a value, for `JSON.stringify`. */
  toJSON(): SetDocumentEntry[] {
    return sortedEntries(this.#d).map((e): SetDocumentEntry => {
      if (e.resources.length === 0 && !e.denial) return e.text;
      const entry: { permission: string; resources?: string[]; deny?: true } = {
        permission: e.text,
      };
      if (e.resources.length > 0) entry.resources = e.resources.slice();
      if (e.denial) entry.deny = true;
      return entry;
    });
  }

  /** How many grants the set holds and, with a denial, how many denials: never which. */
  toString(): string {
    return describeSet(this.#d);
  }

  [inspectSymbol](): string {
    return describeSet(this.#d);
  }
}

function describeSet(d: SetData): string {
  let text = `permissions.Set{grants: ${d.grants.size}`;
  if (d.denials.size > 0) text += `, denials: ${d.denials.size}`;
  return `${text}}`;
}

/** The grants and the denials in canonical order. An empty set gives an empty list. */
export function sortedEntries(d: SetData): SortedEntry[] {
  const out: SortedEntry[] = [];
  for (const e of d.grants.values()) out.push({ ...e, denial: false });
  for (const e of d.denials.values()) out.push({ ...e, denial: true });
  out.sort((a, b) => {
    if (a.text !== b.text) return a.text < b.text ? -1 : 1;
    if (a.denial === b.denial) return 0;
    return b.denial ? -1 : 1;
  });
  return out;
}

/** The set a failed or ignored load leaves behind: it allows nothing. */
export const emptySet: PermissionSet = makeSet(new Map(), undefined);

function entryOf(g: GrantData): Entry {
  return { text: g.perm.text, perm: g.perm, resources: g.resources, kind: g.perm.kind };
}

/** A set under construction by newSet or parseSet. */
export class Build {
  readonly grants = new Map<string, Entry>();
  denials: Map<string, Entry> | undefined;

  /**
   * Puts g into the build, joining its resources with those of an entry of its kind already there.
   * The cap holds after merging, so every set parseSet returns marshals to a document parseSet
   * accepts.
   */
  add(g: GrantData): Problem | undefined {
    const text = g.perm.text;
    let side = this.grants;
    if (g.deny) {
      this.denials ??= new Map();
      side = this.denials;
    }
    const have = side.get(text);
    if (have === undefined) {
      side.set(text, entryOf(g));
      return undefined;
    }
    const added = countMissing(have.resources, g.resources);
    if (added === 0) return undefined;
    if (have.resources.length + added > limits.maxResources) {
      return problem("invalid_grant", reasons.tooManyResources, -1, text);
    }
    side.set(text, { ...have, resources: Object.freeze(mergeCopy(have.resources, g.resources)) });
    return undefined;
  }

  set(): PermissionSet {
    return makeSet(this.grants, this.denials);
  }
}

/**
 * Merges entries of the same kind with the same permission text (their resources are joined):
 * grants with grants and denials with denials, and a grant and a denial of one text are both kept.
 * It refuses more than `limits.maxGrants` entries as given (invalid_set, Too many grants), a forged
 * grant (invalid_grant, Zero grant) and a merge that takes one entry over `limits.maxResources`
 * distinct resources (invalid_grant, Too many resources); the last two carry the pair `grant`, the
 * zero-based index of the entry that failed, which for a merge is the one that crossed the cap.
 */
export function newSet(grants: readonly Grant[]): Result<PermissionSet> {
  if (!Array.isArray(grants)) throw new TypeError("newSet takes a list of grants");
  if (grants.length > limits.maxGrants) {
    return fail("invalid_set", ["reason", reasons.tooManyGrants]);
  }
  const b = new Build();
  for (let i = 0; i < grants.length; i++) {
    const data = readGrant(grants[i] as Grant);
    const p = data === undefined ? problem("invalid_grant", reasons.zeroGrant) : b.add(data);
    if (p !== undefined) return { ok: false, error: problemError(p, i) };
  }
  return ok(b.set());
}
