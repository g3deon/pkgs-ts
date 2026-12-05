import { construct, opened, refuseConstruction } from "./brand.js";
import { fail, ok, type Pair, PermissionsError, type Result, reasons } from "./errors.js";
import type { Grant } from "./grant.js";
import { readGrant } from "./grant.js";
import { documentText, type JsonDocument, Scanner } from "./json.js";
import { limits, maxNameBytes } from "./limits.js";
import { checkSegment, inspectSymbol, isReserved, type PermissionData } from "./permission.js";
import { type Entry, makeSet, type PermissionSet, readSet, sortedEntries } from "./set.js";
import { tooLong } from "./sorted.js";

/**
 * One permission a service declares: a local name (domain.action, the service is the catalog's),
 * what it is for, and the scopes a grant of it may carry. Without scopes the permission has the
 * shape with no scope; with scopes, a grant must name one of them. The scopes `all` and `own` are
 * declared like any other: `all` means every resource of the permission and `own` the resources the
 * caller owns; any other word is a list. A catalog declares no denials: what may be denied follows
 * from what may be granted.
 *
 * Every scope of one permission selects the same kind of resource, the one its domain names. A
 * different kind of resource is a different permission, never a scope. A catalog cannot check this,
 * so it is the author's rule, and {@link allows} relies on it when scope all covers every scope.
 */
export interface Definition {
  readonly name: string;
  readonly description: string;
  readonly scopes?: readonly string[];
}

/** A grant a catalog did not admit (never a denial): its permission text and the reason. */
export interface Refused {
  readonly permission: string;
  readonly reason: string;
}

export interface Admitted {
  readonly admitted: PermissionSet;
  /** The grants the catalog refused, in canonical order. */
  readonly refused: readonly Refused[];
}

interface CatalogData {
  readonly service: string;
  readonly definitions: readonly Definition[];
  /** Maps a name to its place in definitions. */
  readonly index: ReadonlyMap<string, number>;
}

const ZERO: CatalogData = Object.freeze({
  service: "",
  definitions: Object.freeze([]),
  index: new Map<string, number>(),
});

let makeCatalog: (d: CatalogData) => Catalog;

/**
 * What one service says it understands: the permissions an issuer may assign. It is immutable. The
 * {@link zeroCatalog} declares nothing and has no service, which is what a failed load that was
 * ignored leaves behind: it refuses everything, so an enforcer cannot skip the catalog by accident.
 */
export class Catalog {
  readonly #d: CatalogData;

  private constructor(d: CatalogData) {
    if (!opened()) refuseConstruction();
    this.#d = d;
    Object.freeze(this);
  }

  static {
    makeCatalog = (d) => construct(() => new Catalog(d));
  }

  /** The service the catalog declares permissions for. */
  get service(): string {
    return this.#d.service;
  }

  /** The definitions in the order they were declared, as copies the caller may change. */
  permissions(): Definition[] {
    return this.#d.definitions.map(copyDefinition);
  }

  /**
   * Whether an issuer may assign the grant, or why not, as not_in_catalog with the pairs permission
   * and reason. The first rule broken decides: Other service, Unknown permission (the name is not
   * declared), Scope not allowed (a scope on a permission declared without scopes), Scope required
   * (no scope on one declared with scopes), Scope not admitted (a scope the definition does not
   * list). A forged grant is invalid_grant, Zero grant; the zero catalog refuses every grant as
   * invalid_catalog, Zero catalog.
   *
   * A denial is held to the rules of the grant of the same text, with one exception: the denial of
   * scope all needs the permission to declare scopes, not to declare all, because it is the only way
   * to deny a whole scoped permission; and a denial of a name the catalog does not declare is
   * Unknown permission, which catches a mistyped denial before it protects nothing. The check is by
   * permission and scope only: the resources of a list are the issuer's own data.
   */
  check(grant: Grant): Result<void> {
    const d = this.#d;
    if (d.service === "") return catalogFault("", -1, reasons.zeroCatalog);
    const g = readGrant(grant);
    if (g === undefined) return fail("invalid_grant", ["reason", reasons.zeroGrant]);
    return this.#checkEntry(g.perm, g.deny);
  }

  #checkEntry(p: PermissionData, deny: boolean): Result<void> {
    const reason = this.#refusal(p, deny);
    if (reason !== "") return fail("not_in_catalog", ["permission", p.text], ["reason", reason]);
    return OK_VOID;
  }

  /**
   * Why the catalog does not admit a grant (or, when deny, a denial) of a permission that parsed, in
   * the order of {@link Catalog.check}, or "" when it does. It reads the permission only.
   */
  #refusal(p: PermissionData, deny: boolean): string {
    const d = this.#d;
    if (p.text.slice(0, p.colon) !== d.service) return reasons.otherService;
    const name = p.text.slice(p.colon + 1, p.scopeDot === 0 ? p.text.length : p.scopeDot);
    const at = d.index.get(name);
    if (at === undefined) return reasons.unknownPermission;
    // Always the definition's own list (newCatalog stores one even for none): `scopes` is never read
    // through the prototype, where a polluted Object.prototype.scopes would give every permission
    // scopes it does not declare.
    const scopes = (d.definitions[at] as Definition).scopes as readonly string[];
    const scope = p.scopeDot === 0 ? "" : p.text.slice(p.scopeDot + 1);
    if (scopes.length === 0 && scope !== "") return reasons.scopeNotAllowed;
    if (scopes.length > 0 && scope === "") return reasons.scopeRequired;
    // The only way to deny a whole scoped permission: it needs scopes, not all among them.
    if (deny && scope === "all") return "";
    if (scope !== "" && !scopes.includes(scope)) return reasons.scopeNotAdmitted;
    return "";
  }

  /**
   * Checks the grants and the denials of the catalog's own service, in canonical order, and returns
   * the first failure as {@link Catalog.check} gives it (its pair `permission` names the entry).
   * Entries of other services are not its business. The zero catalog refuses every set, the empty
   * one included, as invalid_catalog with the reason Zero catalog, so a program that ignored a
   * failed load does not pass a set unchecked.
   *
   * It refuses a whole set over one entry, which is what an issuer wants when it assigns one; an
   * enforcer, which must not refuse a caller over one stale grant, uses {@link Catalog.admit}.
   */
  checkSet(set: PermissionSet): Result<void> {
    const d = this.#d;
    if (d.service === "") return catalogFault("", -1, reasons.zeroCatalog);
    const prefix = `${d.service}:`;
    for (const e of sortedEntries(readSet(set))) {
      if (!e.text.startsWith(prefix)) continue;
      const result = this.#checkEntry(e.perm, e.denial);
      if (!result.ok) return result;
    }
    return OK_VOID;
  }

  /**
   * What an enforcer calls on a set it loaded: it keeps the grants the catalog admits and lists the
   * ones it refuses. `checkSet` refuses the whole set over one entry, so a catalog that dropped a
   * scope would lock out every subject who still holds it, and the easy way out is to skip the
   * check; `admit` drops the grant and keeps the caller.
   *
   * An entry of another service is in neither result: an enforcer that serves two services admits
   * with each catalog and joins the two sets. `admit` keeps every denial of the catalog's service,
   * declared or not, and never lists one as refused: a denial can only take access away, and dropping
   * one a catalog no longer declares would give back what it took. So `admitted` never allows what
   * the set does not, and denies, for the catalog's service, exactly what the set denies. The only
   * error is invalid_catalog, Zero catalog. An enforcer passes to `allows` only the set this
   * returned: `allows` reads no catalog, and scope all and scope own reach past their own text.
   */
  admit(set: PermissionSet): Result<Admitted> {
    const d = this.#d;
    if (d.service === "") return catalogFault("", -1, reasons.zeroCatalog);
    const prefix = `${d.service}:`;
    const kept = new Map<string, Entry>();
    let keptDenials: Map<string, Entry> | undefined;
    const refused: Refused[] = [];
    for (const e of sortedEntries(readSet(set))) {
      if (!e.text.startsWith(prefix)) continue;
      const entry: Entry = { text: e.text, perm: e.perm, resources: e.resources, kind: e.kind };
      if (e.denial) {
        keptDenials ??= new Map();
        keptDenials.set(e.text, entry);
        continue;
      }
      const reason = this.#refusal(e.perm, false);
      if (reason !== "") {
        refused.push({ permission: e.text, reason });
        continue;
      }
      kept.set(e.text, entry);
    }
    return ok({ admitted: makeSet(kept, keptDenials), refused });
  }

  toString(): string {
    return `permissions.Catalog{service: ${this.#d.service}, permissions: ${this.#d.definitions.length}}`;
  }

  [inspectSymbol](): string {
    return this.toString();
  }
}

const OK_VOID: Result<void> = Object.freeze({ ok: true, value: undefined });

/** The catalog of no service: it refuses every grant and every set as Zero catalog. */
export const zeroCatalog: Catalog = makeCatalog(ZERO);

function copyDefinition(d: Definition): Definition {
  return d.scopes === undefined || d.scopes.length === 0
    ? { name: d.name, description: d.description }
    : { name: d.name, description: d.description, scopes: d.scopes.slice() };
}

/**
 * The fault of a refused catalog. A field "" and an index -1 are left out, as is a name "": a
 * structural problem has no field, and a name is given only once it is valid.
 */
function catalogFault(field: string, index: number, reason: string, name = ""): Result<never> {
  const pairs: Pair[] = [];
  if (field !== "") pairs.push(["field", field]);
  if (index >= 0) pairs.push(["index", index]);
  pairs.push(["reason", reason]);
  if (name !== "") pairs.push(["name", name]);
  return { ok: false, error: new PermissionsError("invalid_catalog", pairs) };
}

/** The rule of a definition's name, domain.action; returns the reason, or "" when valid. */
function checkName(name: string): string {
  if (name === "") return reasons.empty;
  if (tooLong(name, maxNameBytes)) return reasons.tooLong;
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i);
    if (!((c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95 || c === 46)) {
      return reasons.invalidCharacter;
    }
  }
  const dot = name.indexOf(".");
  if (dot < 0 || name.indexOf(".", dot + 1) >= 0) return reasons.notDomainAction;
  const domain = name.slice(0, dot);
  const action = name.slice(dot + 1);
  for (const segment of [domain, action]) {
    const reason = checkSegment(segment);
    if (reason !== "") return reason;
  }
  if (isReserved(domain) || isReserved(action)) return reasons.reserved;
  return "";
}

/**
 * 1 to 256 bytes with no control character, which is Unicode category Cc: U+0000-U+001F and
 * U+007F-U+009F, the C1 block included (what Rust's char::is_control gives).
 */
function checkDescription(d: string): string {
  if (d === "") return reasons.empty;
  if (tooLong(d, limits.maxDescriptionBytes)) return reasons.tooLong;
  for (let i = 0; i < d.length; i++) {
    const c = d.charCodeAt(i);
    if (c <= 0x1f || (c >= 0x7f && c <= 0x9f)) return reasons.controlCharacter;
  }
  return "";
}

/**
 * Checks the service and the definitions, in this order, and the first failure decides. The error
 * is invalid_catalog with the pairs field (service, permissions, name, description or scopes),
 * index (the permission's, when there is one), reason, and name once the name is valid:
 *
 * - the service is a lone segment: Empty segment, Invalid character, Segment too long, Segment must
 *   start with a letter, then Reserved word for all;
 * - no definitions: No permissions; over `limits.maxCatalogPermissions`: Too many permissions;
 * - then each definition from the left: its name, its description, how many scopes it has, then its
 *   scopes left to right;
 * - a name is domain.action: Empty, Too long (over 63 bytes), Invalid character, Not domain.action,
 *   each segment's own reason, Reserved word (all as the domain or the action), Repeated name;
 * - a description is 1 to 256 bytes with no control character: Empty, Too long, Control character;
 * - more than `limits.maxScopes` scopes: Too many scopes, checked before any scope is looked at;
 * - a scope is a lone segment, as the service is (all is allowed), and a repeat is Repeated scope.
 *
 * Absent and empty scopes are the same. The catalog keeps its own copies of what it was given.
 */
export function newCatalog(service: string, definitions: readonly Definition[]): Result<Catalog> {
  if (!Array.isArray(definitions)) throw new TypeError("newCatalog takes a list of definitions");
  const serviceReason = typeof service === "string" ? checkSegment(service) : reasons.emptySegment;
  if (serviceReason !== "") return catalogFault("service", -1, serviceReason);
  if (isReserved(service)) return catalogFault("service", -1, reasons.reserved);
  if (definitions.length === 0) return catalogFault("permissions", -1, reasons.noPermissions);
  if (definitions.length > limits.maxCatalogPermissions) {
    return catalogFault("permissions", -1, reasons.tooManyPermissions);
  }

  const owned: Definition[] = [];
  const index = new Map<string, number>();
  for (let i = 0; i < definitions.length; i++) {
    const d = definitions[i] as Definition;
    const nameReason = typeof d?.name === "string" ? checkName(d.name) : reasons.empty;
    if (nameReason !== "") return catalogFault("name", i, nameReason);
    if (index.has(d.name)) return catalogFault("name", i, reasons.repeatedName, d.name);
    const descriptionReason =
      typeof d.description === "string" ? checkDescription(d.description) : reasons.empty;
    if (descriptionReason !== "") return catalogFault("description", i, descriptionReason, d.name);
    // Read once, into a copy that is checked and stored (a list whose reads change cannot be checked
    // as one thing and kept as another).
    // Only an own `scopes` counts: one inherited from a polluted Object.prototype is nobody's choice.
    const given: unknown = Object.hasOwn(d, "scopes") ? d.scopes : undefined;
    const scopes: string[] = Array.isArray(given) ? Array.from(given as string[]) : [];
    if (scopes.length > limits.maxScopes) {
      return catalogFault("scopes", i, reasons.tooManyScopes, d.name);
    }
    const seen = new Set<string>();
    for (const scope of scopes) {
      let reason = typeof scope === "string" ? checkSegment(scope) : reasons.emptySegment;
      if (reason === "" && seen.has(scope)) reason = reasons.repeatedScope;
      if (reason !== "") return catalogFault("scopes", i, reason, d.name);
      seen.add(scope);
    }
    index.set(d.name, i);
    owned.push(
      Object.freeze({ name: d.name, description: d.description, scopes: Object.freeze(scopes) }),
    );
  }
  return ok(makeCatalog({ service, definitions: Object.freeze(owned), index }));
}

interface RawDefinition {
  name: string;
  description: string;
  scopes: string[] | undefined;
}

/** Reads one permission of a catalog: name and description are required, scopes is not. */
function scanDefinition(s: Scanner): { definition: RawDefinition; ok: boolean } {
  const d: RawDefinition = { name: "", description: "", scopes: undefined };
  let seenName = false;
  let seenDescription = false;
  let seenScopes = false;
  const done = s.object((key) => {
    switch (key) {
      case "name": {
        if (seenName) return false;
        seenName = true;
        const v = s.str();
        if (v === undefined) return false;
        d.name = v;
        return true;
      }
      case "description": {
        if (seenDescription) return false;
        seenDescription = true;
        const v = s.str();
        if (v === undefined) return false;
        d.description = v;
        return true;
      }
      case "scopes": {
        if (seenScopes) return false;
        seenScopes = true;
        const v = s.strings(limits.maxScopes);
        if (v === undefined) return false;
        d.scopes = v.length === 0 ? undefined : v;
        return true;
      }
    }
    return false;
  });
  return { definition: d, ok: done && seenName && seenDescription };
}

/** Reads the structure of a catalog document, as the set reader does for a set. */
function scanCatalog(text: string): { service: string; definitions: RawDefinition[] } | undefined {
  const s = new Scanner(text);
  let service = "";
  const definitions: RawDefinition[] = [];
  let seenService = false;
  let seenPermissions = false;
  const done = s.object((key) => {
    switch (key) {
      case "service": {
        if (seenService) return false;
        seenService = true;
        const v = s.str();
        if (v === undefined) return false;
        service = v;
        return true;
      }
      case "permissions": {
        if (seenPermissions) return false;
        seenPermissions = true;
        return s.array(() => {
          const { definition, ok } = scanDefinition(s);
          // One past the cap is enough for newCatalog to see it was crossed.
          if (definitions.length <= limits.maxCatalogPermissions) definitions.push(definition);
          return ok;
        });
      }
    }
    return false;
  });
  return done && seenService && seenPermissions && s.atEnd() ? { service, definitions } : undefined;
}

/**
 * Reads a catalog from JSON:
 *
 *     {"service": "atta", "permissions": [
 *       {"name": "jobs.retry", "description": "Retry a failed job"},
 *       {"name": "agents.edit", "description": "Edit an agent", "scopes": ["all", "selected"]}
 *     ]}
 *
 * It reads like {@link parseSet}: more than `limits.maxDocumentBytes` is Too large; then the
 * structure of the whole document, all as Malformed JSON with no field (a key other than service and
 * permissions, or name, description and scopes, a repeated key, a missing service, permissions, name
 * or description, a wrong type, null, a lone surrogate, trailing data); and then
 * {@link newCatalog}'s rules, in its order.
 */
export function parseCatalog(doc: JsonDocument): Result<Catalog> {
  const read = documentText(doc);
  if ("reason" in read) return catalogFault("", -1, read.reason);
  const scanned = scanCatalog(read.text);
  if (scanned === undefined) return catalogFault("", -1, reasons.malformedJSON);
  return newCatalog(
    scanned.service,
    scanned.definitions.map((d) =>
      d.scopes === undefined
        ? { name: d.name, description: d.description }
        : { name: d.name, description: d.description, scopes: d.scopes },
    ),
  );
}
