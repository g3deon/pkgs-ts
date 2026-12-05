// example: errors
import { parsePermission, parseSet } from "@g3deon/permissions";

// Every fallible function returns a Result; a refusal carries the Go twin's code and reason.
const bad = parsePermission("atta:jobs.*");
export const message = bad.ok ? "" : bad.error.message; // 91801 Invalid permission reason=Invalid character
export const kind = bad.ok ? "" : bad.error.kind; // invalid_permission

// A set that is refused says which grant and, for a resource, which one: never what it held.
const refused = parseSet(
  `["atta:jobs.retry", {"permission": "atta:agents.edit.selected", "resources": ["12", "a b"]}]`,
);
export const where = refused.ok
  ? ""
  : `${refused.error.reason}, grant ${refused.error.grant}, resource ${refused.error.resourceIndex}`;

// The strict reader refuses a document with two readings, such as a repeated key.
const twice = parseSet(`[{"permission": "atta:jobs.retry", "permission": "atta:jobs.cancel"}]`);
export const twiceReason = twice.ok ? "" : twice.error.reason; // Malformed JSON
