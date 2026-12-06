/** The codes of the six faults, the numbers of module 918 of the Go twin. */
export const faultCodes = Object.freeze({
  invalid_permission: 91801,
  invalid_grant: 91802,
  invalid_set: 91803,
  invalid_requirement: 91804,
  invalid_catalog: 91805,
  not_in_catalog: 91806,
} as const);

export type ErrorKind = keyof typeof faultCodes;
export type ErrorCode = (typeof faultCodes)[ErrorKind];

const messages: Readonly<Record<ErrorKind, string>> = {
  invalid_permission: "Invalid permission",
  invalid_grant: "Invalid grant",
  invalid_set: "Invalid permission set",
  invalid_requirement: "Invalid permission requirement",
  invalid_catalog: "Invalid permission catalog",
  not_in_catalog: "The permission is not in the catalog",
};

/** A pair of a fault, in the order the Go twin writes it; the pair "name" is exposed as `definition`. */
export type Pair =
  | readonly ["reason" | "permission" | "field" | "name", string]
  | readonly ["resourceIndex" | "grant" | "index", number];

/**
 * A refusal, always the caller's to fix. The message is the text the Go twin's fault prints
 * (`91801 Invalid permission reason=Invalid character`); no field and no message ever holds a text
 * that was refused or a resource ID, so an error is safe to log. A permission is named only once it
 * parsed, and then it is a catalog word.
 */
export class PermissionsError extends Error {
  readonly code: ErrorCode;
  readonly kind: ErrorKind;
  readonly reason: string;
  readonly permission?: string;
  readonly resourceIndex?: number;
  readonly grant?: number;
  readonly field?: string;
  readonly index?: number;
  /** The pair `name` of an invalid catalog: a definition's name, given once it is valid. */
  readonly definition?: string;

  constructor(kind: ErrorKind, pairs: readonly Pair[]) {
    const code = faultCodes[kind];
    let text = `${code} ${messages[kind]}`;
    let reason = "";
    let permission: string | undefined;
    let resourceIndex: number | undefined;
    let grant: number | undefined;
    let field: string | undefined;
    let index: number | undefined;
    let definition: string | undefined;
    for (const pair of pairs) {
      text += ` ${pair[0]}=${pair[1]}`;
      switch (pair[0]) {
        case "reason":
          reason = pair[1];
          break;
        case "permission":
          permission = pair[1];
          break;
        case "field":
          field = pair[1];
          break;
        case "name":
          definition = pair[1];
          break;
        case "resourceIndex":
          resourceIndex = pair[1];
          break;
        case "grant":
          grant = pair[1];
          break;
        case "index":
          index = pair[1];
          break;
      }
    }
    super(text);
    this.name = "PermissionsError";
    this.code = code;
    this.kind = kind;
    this.reason = reason;
    if (permission !== undefined) this.permission = permission;
    if (resourceIndex !== undefined) this.resourceIndex = resourceIndex;
    if (grant !== undefined) this.grant = grant;
    if (field !== undefined) this.field = field;
    if (index !== undefined) this.index = index;
    if (definition !== undefined) this.definition = definition;
  }
}

/** What a fallible constructor or parser returns, so a refusal cannot be ignored by accident. */
export type Result<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: PermissionsError };

export function ok<T>(value: T): Result<T> {
  return { ok: true, value };
}

export function fail<T = never>(kind: ErrorKind, ...pairs: Pair[]): Result<T> {
  return { ok: false, error: new PermissionsError(kind, pairs) };
}

/** The reasons are fixed texts, shared with the other implementations through vectors.json. */
export const reasons = Object.freeze({
  empty: "Empty",
  tooLong: "Too long",
  invalidCharacter: "Invalid character",
  noService: "No service",
  tooManyColons: "Too many colons",
  tooFewSegments: "Too few segments",
  tooManySegments: "Too many segments",
  emptySegment: "Empty segment",
  segmentTooLong: "Segment too long",
  segmentStart: "Segment must start with a letter",
  reserved: "Reserved word",

  resourcesNotAllowed: "Resources not allowed",
  noResources: "No resources",
  tooManyResources: "Too many resources",
  invalidResource: "Invalid resource",
  zeroGrant: "Zero grant",
  ownCannotBeDenied: "Own cannot be denied",

  tooLarge: "Too large",
  malformedJSON: "Malformed JSON",
  tooManyGrants: "Too many grants",

  resourceWithoutScope: "Resource without a scope",
  resourceWithAll: "Resource with scope all",
  scopeNeedsResource: "Scope needs a resource",

  noPermissions: "No permissions",
  tooManyPermissions: "Too many permissions",
  notDomainAction: "Not domain.action",
  repeatedName: "Repeated name",
  repeatedScope: "Repeated scope",
  controlCharacter: "Control character",
  tooManyScopes: "Too many scopes",
  zeroCatalog: "Zero catalog",

  otherService: "Other service",
  unknownPermission: "Unknown permission",
  scopeNotAllowed: "Scope not allowed",
  scopeRequired: "Scope required",
  scopeNotAdmitted: "Scope not admitted",
});
