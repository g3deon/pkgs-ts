// example: catalog
import { parseCatalog, parseSet } from "@g3deon/permissions";

const catalog = parseCatalog(`{"service": "atta", "permissions": [
  {"name": "jobs.retry", "description": "Retry a failed job"},
  {"name": "agents.edit", "description": "Edit an agent", "scopes": ["all", "selected"]}]}`);
if (!catalog.ok) throw catalog.error;

// A set that arrives with a scope the catalog dropped (own) and a permission it never had.
const loaded = parseSet(`["atta:jobs.retry", "atta:agents.edit.own", "atta:reports.read",
  {"permission": "atta:agents.edit.selected", "resources": ["12"]}]`);
if (!loaded.ok) throw loaded.error;

// An issuer refuses the whole set over one entry...
const check = catalog.value.checkSet(loaded.value);
export const checkReason = check.ok ? "" : `${check.error.permission}: ${check.error.reason}`;

// ...an enforcer drops what the catalog does not admit and keeps the caller.
const admit = catalog.value.admit(loaded.value);
if (!admit.ok) throw admit.error;
export const admitted = admit.value.admitted.toCanonicalJSON();
export const refused = admit.value.refused.map((r) => `${r.permission} (${r.reason})`);
