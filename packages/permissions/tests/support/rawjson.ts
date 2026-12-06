/**
 * A reader of the vectors file that keeps the exact source text of every value. The vectors say
 * "the parser sees the bytes the file has": a 'json' member must reach parseSet as written (key
 * order, spacing, escapes), never decoded and re-encoded by JSON.parse.
 */
export type RawNode =
  | {
      readonly kind: "object";
      readonly raw: string;
      readonly members: ReadonlyMap<string, RawNode>;
    }
  | { readonly kind: "array"; readonly raw: string; readonly items: readonly RawNode[] }
  | { readonly kind: "scalar"; readonly raw: string };

export function readRaw(text: string): RawNode {
  let pos = 0;
  const skip = (): void => {
    while (pos < text.length && " \t\n\r".includes(text.charAt(pos))) pos++;
  };
  const string = (): void => {
    pos++;
    while (text.charAt(pos) !== '"') pos += text.charAt(pos) === "\\" ? 2 : 1;
    pos++;
  };
  const value = (): RawNode => {
    skip();
    const start = pos;
    const c = text.charAt(pos);
    if (c === "{") {
      pos++;
      const members = new Map<string, RawNode>();
      skip();
      if (text.charAt(pos) === "}") pos++;
      else {
        for (;;) {
          skip();
          const keyStart = pos;
          string();
          const key = JSON.parse(text.slice(keyStart, pos)) as string;
          skip();
          pos++; // :
          members.set(key, value());
          skip();
          if (text.charAt(pos++) === "}") break;
        }
      }
      return { kind: "object", raw: text.slice(start, pos), members };
    }
    if (c === "[") {
      pos++;
      const items: RawNode[] = [];
      skip();
      if (text.charAt(pos) === "]") pos++;
      else {
        for (;;) {
          items.push(value());
          skip();
          if (text.charAt(pos++) === "]") break;
        }
      }
      return { kind: "array", raw: text.slice(start, pos), items };
    }
    if (c === '"') string();
    else while (pos < text.length && !",]} \t\n\r".includes(text.charAt(pos))) pos++;
    return { kind: "scalar", raw: text.slice(start, pos) };
  };
  return value();
}

export function jsonOf<T = unknown>(node: RawNode): T {
  return JSON.parse(node.raw) as T;
}

export function member(node: RawNode, key: string): RawNode | undefined {
  return node.kind === "object" ? node.members.get(key) : undefined;
}
