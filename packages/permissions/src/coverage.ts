import { construct, opened, refuseConstruction } from "./brand.js";
import { validResource } from "./grant.js";
import { inspectSymbol } from "./permission.js";
import { contains } from "./sorted.js";

/**
 * How much of a permission's resources a set covers. A handler branches on it with a switch whose
 * default answers nothing: one written for the first values reaches the default on a set that has a
 * later one, and shows less than it could, never more.
 */
export const Extent = Object.freeze({
  /** Nothing: answer an empty list and run no query. */
  none: "none",
  /** Only the resources {@link Coverage.resources} lists: `id IN (resources)`. */
  some: "some",
  /** Every resource of the kind: drop the filter by resource ID, and only that one. */
  all: "all",
  /** The resources the caller owns, by the service's own rule of ownership. */
  own: "own",
  /** The listed resources and the ones the caller owns. */
  someOrOwn: "some or own",
  /** The resources the caller owns, except the IDs {@link Coverage.except} lists. */
  ownExcept: "own except",
  /** The listed resources, and the owned ones that `except` does not list. */
  someOrOwnExcept: "some or own except",
  /** Every resource of the kind except the IDs {@link Coverage.except} lists. */
  allExcept: "all except",
} as const);
export type Extent = (typeof Extent)[keyof typeof Extent];

export interface CoverageData {
  readonly extent: Extent;
  /** The IDs of a list the set grants, without the ones it denies; sorted. */
  readonly listed: readonly string[];
  /** The IDs the set denies of the permission; sorted. */
  readonly except: readonly string[];
}

/** What a set denies of one permission: the whole of it, or sorted resources. */
export interface Denial {
  readonly all: boolean;
  readonly ids: readonly string[];
}

export const NO_DENIAL: Denial = Object.freeze({ all: false, ids: Object.freeze([]) });

export function denialCovers(d: Denial, resource: string): boolean {
  return d.all || contains(d.ids, resource);
}

const EMPTY_COVERAGE: CoverageData = Object.freeze({
  extent: Extent.none,
  listed: Object.freeze([]),
  except: Object.freeze([]),
});

// Assigned by the classes' static blocks, so no other module can read or build the private state.
export let makeCoverage: (d: CoverageData) => Coverage;
export let makeDenied: (d: Denial) => Denied;

/**
 * What a set covers of one permission's resources: the answer of {@link PermissionSet.coverage}. It
 * prints how many resources it holds and never which.
 */
export class Coverage {
  readonly #d: CoverageData;

  private constructor(d: CoverageData) {
    if (!opened()) refuseConstruction();
    this.#d = d;
    Object.freeze(this);
  }

  static {
    makeCoverage = (d) => construct(() => new Coverage(d));
  }

  get extent(): Extent {
    return this.#d.extent;
  }

  /**
   * The IDs the set lists, sorted, as a new copy on every call; never one the set denies. Non-empty
   * only for the extents with "some" in their name: branch on `extent` first and never read an
   * empty list as "no filter".
   */
  resources(): string[] {
    switch (this.#d.extent) {
      case Extent.some:
      case Extent.someOrOwn:
      case Extent.someOrOwnExcept:
        return this.#d.listed.slice();
    }
    return [];
  }

  /** The IDs the set denies of the permission, sorted, as a new copy; only for "except" extents. */
  except(): string[] {
    switch (this.#d.extent) {
      case Extent.ownExcept:
      case Extent.someOrOwnExcept:
      case Extent.allExcept:
        return this.#d.except.slice();
    }
    return [];
  }

  /**
   * Whether the coverage includes one resource, given whether the caller owns it: the same answer as
   * {@link allows} for the requirement the coverage was asked with, and false for a string that is
   * no resource ID. It allocates nothing.
   */
  covers(resource: string, owned: boolean): boolean {
    const d = this.#d;
    if (d.extent === Extent.none || !validResource(resource)) return false;
    if (contains(d.except, resource)) return false;
    switch (d.extent) {
      case Extent.all:
      case Extent.allExcept:
        return true;
      case Extent.own:
      case Extent.ownExcept:
        return owned === true;
    }
    if (contains(d.listed, resource)) return true;
    return owned === true && d.extent !== Extent.some;
  }

  toString(): string {
    return describeCoverage(this.#d);
  }

  [inspectSymbol](): string {
    return describeCoverage(this.#d);
  }
}

function describeCoverage(d: CoverageData): string {
  let text = `permissions.Coverage{${d.extent}`;
  if (d.listed.length > 0) text += `, resources: ${d.listed.length}`;
  if (d.except.length > 0) text += `, except: ${d.except.length}`;
  return `${text}}`;
}

export { EMPTY_COVERAGE };

/**
 * What a set denies of one permission, whatever it grants: the answer of
 * {@link PermissionSet.denied}. It never prints a resource.
 */
export class Denied {
  readonly #d: Denial;

  private constructor(d: Denial) {
    if (!opened()) refuseConstruction();
    this.#d = d;
    Object.freeze(this);
  }

  static {
    makeDenied = (d) => construct(() => new Denied(d));
  }

  /** Whether the whole permission is denied. */
  get all(): boolean {
    return this.#d.all;
  }

  /**
   * The denied IDs, sorted, as a new copy. It is empty both when `all` is true (everything is
   * denied) and when nothing is: test `all` first, never read an empty list as "nothing denied".
   */
  resources(): string[] {
    return this.#d.ids.slice();
  }

  /**
   * Whether the resource is denied: always when `all`, otherwise when the IDs hold it. It allocates
   * nothing.
   */
  covers(resource: string): boolean {
    // Fails closed: a resource that is not a string (a number `7` for the ID "7") cannot be looked up
    // and is not shown as "not denied". It allocates nothing.
    if (typeof resource !== "string") return true;
    return denialCovers(this.#d, resource);
  }

  toString(): string {
    return describeDenied(this.#d);
  }

  [inspectSymbol](): string {
    return describeDenied(this.#d);
  }
}

function describeDenied(d: Denial): string {
  if (d.all) return "permissions.Denied{all}";
  if (d.ids.length > 0) return `permissions.Denied{resources: ${d.ids.length}}`;
  return "permissions.Denied{none}";
}
