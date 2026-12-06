import { construct, opened, refuseConstruction } from "./brand.js";
import { denialCovers } from "./coverage.js";
import { fail, ok, PermissionsError, type Result, reasons } from "./errors.js";
import { validResource } from "./grant.js";
import { intern } from "./intern.js";
import { inspectSymbol, ScopeKind, scanPermission } from "./permission.js";
import { type PermissionSet, readSet } from "./set.js";
import { contains } from "./sorted.js";

/**
 * What a requirement holds. allText and ownText are service:domain.action.all and
 * service:domain.action.own for a resource scope, "" for the other shapes: a grant of the first
 * covers every resource scope of the permission, and a grant of the second covers them when the
 * caller owns the resource. They are kept so that {@link allows} only looks things up.
 */
interface RequirementData {
  readonly text: string;
  readonly allText: string;
  readonly ownText: string;
  readonly resource: string;
  readonly kind: ScopeKind;
  /** What the service said of the resource (owned); cleared whenever the resource changes. */
  readonly owned: boolean;
}

const ZERO: RequirementData = Object.freeze({
  text: "",
  allText: "",
  ownText: "",
  resource: "",
  kind: ScopeKind.none,
  owned: false,
});

// Assigned by the class's static block, so no other module can read or build the private state.
let makeRequirement: (d: RequirementData) => Requirement;
let readRequirement: (r: Requirement) => RequirementData;

/**
 * What a call needs: a permission and, for a resource scope (own or a list), the one resource the
 * call acts on and whether the caller owns it.
 *
 *     atta:jobs.retry                       no resource
 *     atta:agents.edit.all                  no resource
 *     atta:agents.edit.own + "12"           the resource is required
 *     atta:agents.edit.selected + "12"      the resource is required
 *
 * It is built once, usually as a route's constant, so the resource rules are checked there and
 * {@link allows} only looks things up. The zero requirement is never allowed, and
 * {@link denies} refuses it.
 */
export class Requirement {
  readonly #d: RequirementData;

  private constructor(d: RequirementData) {
    if (!opened()) refuseConstruction();
    this.#d = d;
    Object.freeze(this);
  }

  static {
    makeRequirement = (d) => construct(() => new Requirement(d));
    // A value that is not a Requirement (forged, or not an object) is the zero requirement.
    readRequirement = (r) => (typeof r === "object" && r !== null && #d in r ? r.#d : ZERO);
  }

  /** The requirement's permission text, "" for the zero requirement. */
  get permission(): string {
    return this.#d.text;
  }

  /** The resource the call acts on, "" when it has none. */
  get resource(): string {
    return this.#d.resource;
  }

  /** What {@link Requirement.owned} was last told; false until then, and without a resource. */
  get isOwned(): boolean {
    return this.#d.owned;
  }

  /**
   * A copy of the requirement for one resource, checked as {@link newRequirement} checks it. On the
   * zero requirement, which has no permission, it is invalid_permission with the reason Empty. The
   * copy is not owned, whatever the receiver was told: ownership is of one resource.
   */
  on(resource: string): Result<Requirement> {
    const d = this.#d;
    if (d.text === "") return fail("invalid_permission", ["reason", reasons.empty]);
    return withResource({ ...d, resource: "", owned: false }, resource);
  }

  /**
   * A copy of the requirement that says whether the caller owns the resource it is on. The package
   * believes it: the service that holds the resource is the only one that knows, by its own rule.
   * Three rules keep it from failing open: ownership is of one resource (`on` returns a requirement
   * that is not owned, and a requirement with no resource is returned as it is, so a constant cannot
   * be made owned); not saying is not owned; and `owned(true)` only adds, and only through an own
   * grant.
   */
  owned(owned: boolean): Requirement {
    const d = this.#d;
    if (d.resource === "") return this;
    return makeRequirement({ ...d, owned: owned === true });
  }

  toString(): string {
    return describeRequirement(this.#d);
  }

  [inspectSymbol](): string {
    return describeRequirement(this.#d);
  }
}

function describeRequirement(d: RequirementData): string {
  if (d.text === "") return "permissions.Requirement{}";
  if (d.resource !== "" && d.owned) {
    return `permissions.Requirement{${d.text}, on one resource, owned}`;
  }
  if (d.resource !== "") return `permissions.Requirement{${d.text}, on one resource}`;
  return `permissions.Requirement{${d.text}}`;
}

/** The requirement of no permission: nothing allows it, and {@link denies} reports it denied. */
export const zeroRequirement: Requirement = makeRequirement(ZERO);

function withResource(d: RequirementData, resource: string): Result<Requirement> {
  const refuse = (reason: string): Result<Requirement> =>
    fail("invalid_requirement", ["permission", d.text], ["reason", reason]);
  if (typeof resource !== "string") return refuse(reasons.invalidResource);
  switch (d.kind) {
    case ScopeKind.all:
      if (resource !== "") return refuse(reasons.resourceWithAll);
      return ok(makeRequirement(d));
    case ScopeKind.none:
      if (resource !== "") return refuse(reasons.resourceWithoutScope);
      return ok(makeRequirement(d));
  }
  if (resource === "") return refuse(reasons.scopeNeedsResource);
  if (!validResource(resource)) return refuse(reasons.invalidResource);
  return ok(makeRequirement({ ...d, resource }));
}

function requirementData(text: string, kind: ScopeKind, scopeDot: number): RequirementData {
  if (kind !== ScopeKind.own && kind !== ScopeKind.list) {
    return { text, allText: "", ownText: "", resource: "", kind, owned: false };
  }
  const prefix = text.slice(0, scopeDot);
  return {
    text,
    allText: intern(`${prefix}.all`),
    ownText: intern(`${prefix}.own`),
    resource: "",
    kind,
    owned: false,
  };
}

/**
 * Checks the permission's text (invalid_permission, as {@link parsePermission} does) and then the
 * resource against the scope, in this order: a resource on a permission without a scope is Resource
 * without a scope; on scope all, Resource with scope all; a resource scope (own or a list) with no
 * resource, Scope needs a resource; a resource that is not 1 to 64 bytes of A-Za-z0-9_-, Invalid
 * resource. Pass "" for no resource. The requirement is not owned.
 */
export function newRequirement(permission: string, resource = ""): Result<Requirement> {
  const p = scanPermission(permission, true);
  if (typeof p === "string") return fail("invalid_permission", ["reason", p]);
  return withResource(requirementData(p.text, p.kind, p.scopeDot), resource);
}

/**
 * newRequirement with no resource for a constant: it throws the error on an invalid text only.
 * Given a text of a resource scope such as `atta:agents.edit.selected` it returns a requirement with
 * no resource, which {@link allows} refuses and {@link denies} reports as denied; `on` gives one for
 * a resource.
 */
export function mustRequire(permission: string): Requirement {
  const p = scanPermission(permission, true);
  if (typeof p === "string") {
    throw new PermissionsError("invalid_permission", [["reason", p]]);
  }
  return makeRequirement(requirementData(p.text, p.kind, p.scopeDot));
}

/**
 * Whether the set grants what the requirement needs and nothing denies it. It refuses by default:
 * an empty set, the zero requirement, another service, another list name. Comparison is on the exact
 * text. The precedence, in the order it is applied:
 *
 * 1. denied: a denial wins over everything, all and ownership included. A denial of the permission
 *    without a scope refuses that requirement; a denial of scope all refuses the whole permission,
 *    the requirement of scope all and every requirement of a resource scope; a denial of resources
 *    refuses those IDs under every scope of the permission, and the requirement of scope all, which
 *    asks for every resource;
 * 2. all: a grant of scope all satisfies every resource scope of its permission and itself;
 * 3. listed or owned: a list satisfies a requirement under its own name when it holds the resource,
 *    and an own grant satisfies any resource scope when the requirement is owned.
 *
 * It reads no catalog, which is why an enforcer passes it only the set `Catalog.admit` returned. It
 * is a few map lookups and two binary searches, and allocates nothing.
 */
export function allows(granted: PermissionSet, required: Requirement): boolean {
  const r = readRequirement(required);
  if (r.text === "") return false;
  const s = readSet(granted);
  const index = s.index;
  switch (r.kind) {
    case ScopeKind.none: {
      if (index?.get(r.text)?.all === true) return false;
      return s.grants.has(r.text);
    }
    case ScopeKind.all:
      // Any denial of the permission, of the whole or of resources, refuses the requirement of all.
      if (index?.has(r.text) === true) return false;
      return s.grants.has(r.text);
  }
  if (r.resource === "") return false;
  if (index !== undefined) {
    const d = index.get(r.allText);
    if (d !== undefined && denialCovers(d, r.resource)) return false;
  }
  if (s.grants.has(r.allText)) return true;
  if (r.owned && s.grants.has(r.ownText)) return true;
  if (r.kind === ScopeKind.own) return false;
  const list = s.grants.get(r.text);
  return list !== undefined && contains(list.resources, r.resource);
}

/**
 * Whether the requirement is refused whatever the set grants: true exactly when no grant added to
 * the set could make {@link allows} true. It is true when a denial covers the requirement, and for
 * a requirement nothing can satisfy (the zero requirement and a resource scope with no resource), on
 * any set, so a handler that ignored the error of `on` is refused and not waved through.
 *
 * A handler that accepts either of two requirements asks `denies` of each before it asks `allows` of
 * either, because a denial wins inside one `allows` but `||` joins two answers:
 *
 *     if (denies(set, onAgent) || denies(set, onTeam)) return refused;
 *     if (!allows(set, onAgent) && !allows(set, onTeam)) return refused;
 *
 * It allocates nothing.
 */
export function denies(granted: PermissionSet, required: Requirement): boolean {
  const r = readRequirement(required);
  if (r.text === "") return true;
  const index = readSet(granted).index;
  switch (r.kind) {
    case ScopeKind.none: {
      return index?.get(r.text)?.all === true;
    }
    case ScopeKind.all:
      return index?.has(r.text) === true;
  }
  if (r.resource === "") return true;
  const d = index?.get(r.allText);
  return d !== undefined && denialCovers(d, r.resource);
}
