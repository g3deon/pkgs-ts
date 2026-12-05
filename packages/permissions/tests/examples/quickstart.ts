// example: quickstart
import { allows, mustRequire, parseSet } from "@g3deon/permissions";

// The server sends the subject's grants as JSON. The strict reader refuses anything ambiguous.
const body = `["atta:jobs.retry", "atta:agents.edit.own",
  {"permission": "atta:agents.edit.selected", "resources": ["12", "7"]},
  {"permission": "atta:agents.edit.selected", "resources": ["7"], "deny": true}]`;

const parsed = parseSet(body);
if (!parsed.ok) throw parsed.error; // never fall back to "allow" on a refusal
const granted = parsed.value;

// A permission with no resource: set.can is enough.
export const canRetry = granted.can("atta:jobs.retry"); // true

// A permission on one resource: build the requirement once, then say what it is on, per row.
const edit = mustRequire("atta:agents.edit.selected");
export const editable = ["12", "7", "8"].map((id) => {
  const onAgent = edit.on(id);
  return onAgent.ok && allows(granted, onAgent.value);
}); // [true, false, false]: a denial wins over a grant

// The service says who owns the resource it loaded; an own grant answers for the caller's own.
const eight = edit.on("8");
export const ownEight = eight.ok && allows(granted, eight.value.owned(true)); // true
