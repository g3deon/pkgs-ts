/**
 * The caps are constants, not settings: every implementation must refuse the same documents, so a
 * program cannot loosen one. fixtures/permissions/vectors.json pins each of them at its edge.
 */
export const limits = Object.freeze({
  /** How many grants a set document may hold, counted as written, repeats included. */
  maxGrants: 1024,
  /** How many resources one grant may list, as written and, after merging, distinct in a set. */
  maxResources: 1024,
  /** The size in UTF-8 bytes of a set or catalog document. */
  maxDocumentBytes: 1 << 20,
  /** How many permissions a catalog may declare. */
  maxCatalogPermissions: 1024,
  /** How many scopes one catalog permission may declare. */
  maxScopes: 32,
  /** The longest resource ID, in bytes. */
  maxResourceBytes: 64,
  /** The longest description of a catalog entry, in UTF-8 bytes. */
  maxDescriptionBytes: 256,
  /** The longest service, domain, action or scope. */
  maxSegmentBytes: 31,
  /** The longest valid permission: four segments of 31 bytes, a colon and two dots. */
  maxPermissionBytes: 4 * 31 + 3,
});

/** The longest catalog name, domain.action. */
export const maxNameBytes = 2 * limits.maxSegmentBytes + 1;
