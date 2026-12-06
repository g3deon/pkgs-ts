import { construct, opened, refuseConstruction } from "./brand.js";
import { type ErrorKind, ok, type Pair, PermissionsError, type Result, reasons } from "./errors.js";
import { detach } from "./intern.js";
import { limits } from "./limits.js";
import {
  inspectSymbol,
  makePermission,
  type Permission,
  type PermissionData,
  ScopeKind,
  scanPermission,
} from "./permission.js";
import { sortCompact } from "./sorted.js";

/** What a grant holds: its permission, its resources (sorted, no repeats) and whether it denies. */
export interface GrantData {
  readonly perm: PermissionData;
  readonly resources: readonly string[];
  readonly deny: boolean;
}

/** Why a grant (or the merge of two) is refused, before it becomes an error that names its place. */
export interface Problem {
  readonly problem: true;
  readonly kind: ErrorKind;
  /** Named in invalid_grant only once it parsed. */
  readonly permission?: string;
  readonly reason: string;
  /** The zero-based index of the resource that failed, or -1. */
  readonly resourceIndex: number;
}

export function problem(
  kind: ErrorKind,
  reason: string,
  resourceIndex = -1,
  permission?: string,
): Problem {
  return permission === undefined
    ? { problem: true, kind, reason, resourceIndex }
    : { problem: true, kind, reason, resourceIndex, permission };
}

/** Turns a problem into the error; `grant` is the grant's index inside a set, or -1 alone. */
export function problemError(p: Problem, grant: number): PermissionsError {
  const pairs: Pair[] = [];
  if (p.kind === "invalid_grant" && p.permission !== undefined) {
    pairs.push(["permission", p.permission]);
  }
  pairs.push(["reason", p.reason]);
  if (p.resourceIndex >= 0) pairs.push(["resourceIndex", p.resourceIndex]);
  if (grant >= 0) pairs.push(["grant", grant]);
  return new PermissionsError(p.kind, pairs);
}

/** 1 to 64 bytes of A-Z a-z 0-9 _ -, which leaves out URNs and emails on purpose. */
export function validResource(s: string): boolean {
  if (typeof s !== "string" || s.length === 0 || s.length > limits.maxResourceBytes) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (
      (c >= 97 && c <= 122) ||
      (c >= 65 && c <= 90) ||
      (c >= 48 && c <= 57) ||
      c === 95 ||
      c === 45
    ) {
      continue;
    }
    return false;
  }
  return true;
}

/**
 * The rule shared by newGrant, newDenial and the JSON reader. `present` says whether the resources
 * were given: here that is "any", in JSON "the key is there", so `[]` on a grant that takes none is
 * refused while an absent key is fine. The checks are in this order: the text, own on a denial,
 * then the resources.
 */
export function buildGrant(
  text: string,
  resources: readonly string[],
  present: boolean,
  deny: boolean,
): GrantData | Problem {
  const perm = scanPermission(text, true);
  if (typeof perm === "string") return problem("invalid_permission", perm);
  const kind = perm.kind;
  if (deny && kind === ScopeKind.own) {
    return problem("invalid_grant", reasons.ownCannotBeDenied, -1, text);
  }
  if (kind !== ScopeKind.list) {
    if (present) return problem("invalid_grant", reasons.resourcesNotAllowed, -1, text);
    return { perm, resources: NO_RESOURCES, deny };
  }
  // The list is read once, into a copy that is then checked and stored: a list whose reads change (a
  // getter, a Proxy) cannot pass the check with one value and be stored with another.
  const own = Array.from(resources);
  if (own.length === 0) return problem("invalid_grant", reasons.noResources, -1, text);
  if (own.length > limits.maxResources) {
    return problem("invalid_grant", reasons.tooManyResources, -1, text);
  }
  for (let i = 0; i < own.length; i++) {
    if (!validResource(own[i] as string)) {
      return problem("invalid_grant", reasons.invalidResource, i, text);
    }
  }
  // Each ID is detached from the document it was cut out of, which it would otherwise keep alive (up
  // to 1 MiB) for as long as the set lives.
  return { perm, resources: Object.freeze(sortCompact(own.map(detach))), deny };
}

/** The list of a grant that takes no resources. */
export const NO_RESOURCES: readonly string[] = Object.freeze([]);

// Assigned by the class's static block, so no other module can read or build the private state.
export let makeGrant: (d: GrantData) => Grant;
export let readGrant: (g: Grant) => GrantData | undefined;

/**
 * One permission given to a subject and, for a list, the resources it covers, or a denial of one.
 * The resources are never part of the permission's text. A Grant is immutable.
 */
export class Grant {
  readonly #d: GrantData;
  readonly #permission: Permission;

  private constructor(d: GrantData) {
    if (!opened()) refuseConstruction();
    this.#d = d;
    this.#permission = makePermission(d.perm);
    Object.freeze(this);
  }

  static {
    makeGrant = (d) => construct(() => new Grant(d));
    readGrant = (g) => (typeof g === "object" && g !== null && #d in g ? g.#d : undefined);
  }

  /** Whether the grant is a denial, a grant that takes access away. */
  get isDenial(): boolean {
    return this.#d.deny;
  }

  get permission(): Permission {
    return this.#permission;
  }

  /** The resources the grant covers, sorted and without repeats, as a copy the caller may change. */
  resources(): string[] {
    return this.#d.resources.slice();
  }

  toString(): string {
    return describeGrant(this.#d);
  }

  [inspectSymbol](): string {
    return describeGrant(this.#d);
  }
}

function describeGrant(d: GrantData): string {
  let text = "permissions.Grant{";
  if (d.deny) text += "deny ";
  text += d.perm.text;
  if (d.resources.length > 0) text += `, resources: ${d.resources.length}`;
  return `${text}}`;
}

function build(
  permission: string,
  resources: readonly string[] | undefined,
  deny: boolean,
): Result<Grant> {
  // A caller that is not typed may pass anything: a value that is not a list is one invalid resource.
  const list = Array.isArray(resources)
    ? resources
    : resources === undefined
      ? []
      : [undefined as unknown as string];
  const built = buildGrant(permission, list, list.length > 0, deny);
  if ("problem" in built) {
    const error = problemError(built, -1);
    return { ok: false, error };
  }
  return ok(makeGrant(built));
}

/**
 * Checks the permission's text and then the resources:
 *
 * - resources on a permission with no scope, scope all or scope own: Resources not allowed;
 * - a list with none: No resources;
 * - more than `limits.maxResources` as given, repeats included: Too many resources;
 * - the first resource that is not 1 to 64 bytes of A-Za-z0-9_-: Invalid resource (`resourceIndex`).
 *
 * Repeated resources are kept once, and resources are exact text: "7", "007" and "-7" are three.
 */
export function newGrant(permission: string, resources?: readonly string[]): Result<Grant> {
  return build(permission, resources, false);
}

/**
 * newGrant for a denial: a grant that takes access away and always wins over every grant of the
 * set. Scope own cannot be denied: whether the caller owns a resource is what the service says at
 * the check, so such a denial would fail open. A denial protects only a resource whose ID is
 * written exactly as the service passes it to {@link Requirement.on}.
 */
export function newDenial(permission: string, resources?: readonly string[]): Result<Grant> {
  return build(permission, resources, true);
}
