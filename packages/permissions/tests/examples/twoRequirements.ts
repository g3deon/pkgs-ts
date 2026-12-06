// example: two-requirements
import { allows, denies, mustRequire, parseSet } from "@g3deon/permissions";

const parsed = parseSet(
  `["atta:agents.edit.all", {"permission": "atta:teams.edit.all", "deny": true}]`,
);
if (!parsed.ok) throw parsed.error;
const granted = parsed.value;

// A handler that accepts either of two requirements. A denial wins inside one allows, but `||`
// joins two answers and would let the first grant through the second's denial: ask denies first.
const onAgent = mustRequire("atta:agents.edit.all");
const onTeam = mustRequire("atta:teams.edit.all");

export function mayEdit(): boolean {
  if (denies(granted, onAgent) || denies(granted, onTeam)) return false;
  return allows(granted, onAgent) || allows(granted, onTeam);
}

export const naive = allows(granted, onAgent) || allows(granted, onTeam); // true: wrong
export const careful = mayEdit(); // false
