// example: lists
import { parseSet } from "@g3deon/permissions";

const parsed = parseSet(`["atta:agents.edit.own",
  {"permission": "atta:agents.edit.selected", "resources": ["12", "7", "9"]},
  {"permission": "atta:agents.edit.selected", "resources": ["9"], "deny": true}]`);
if (!parsed.ok) throw parsed.error;

// A handler that lists what the caller may see asks for the coverage of the route's resource scope.
const coverage = parsed.value.coverage("atta:agents.edit.selected");

// Branch on the extent with a switch whose default answers nothing: it can only show less.
export function filter(): string {
  switch (coverage.extent) {
    case "some or own":
      return `(id IN (${coverage.resources().join(", ")}) OR owner = caller)`;
    case "some or own except":
      return `(id IN (${coverage.resources().join(", ")}) OR (owner = caller AND id NOT IN (${coverage.except().join(", ")})))`;
    default:
      return "no rows"; // none, and any extent a newer version adds
  }
}

export const answer = filter(); // (id IN (12, 7) OR (owner = caller AND id NOT IN (9)))

// Rows already in memory are filtered with the same answer.
export const visible = [
  coverage.covers("12", false), // true: listed
  coverage.covers("9", true), // false: denied, even though the caller owns it
  coverage.covers("5", true), // true: owned
  coverage.covers("5", false), // false
];
