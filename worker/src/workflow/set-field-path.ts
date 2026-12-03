import { isObject } from "./static-context.js";

/** The shared supported Set path subset, without evaluating a field name. */
export function setFieldPath(
  name: string,
  dotNotation?: unknown,
): string[] | undefined {
  if (
    !name ||
    name.startsWith("=") ||
    name.length > 65536 ||
    (dotNotation !== undefined && typeof dotNotation !== "boolean")
  )
    return;
  const safe = (parts: string[]) =>
    parts.length <= 32 &&
    parts.every(
      (part) =>
        part.length <= 256 &&
        !["__proto__", "prototype", "constructor"].includes(part),
    );
  if (dotNotation === false || !/[.[\]]/.test(name))
    return safe([name]) ? [name] : undefined;
  // n8n uses Lodash. In bracket segments the key is text, and quoted
  // escapes remove the backslash without interpreting JS escape sequences.
  const segment =
    /\["((?:\\.|[^"\\])*)"\]|\['((?:\\.|[^'\\])*)'\]|\[(-?\d+(?:\.\d+)?|[^.[\]'"]+)\]|(?:^|\.)([^.[\]]+)/y;
  const parts: string[] = [];
  let cursor = 0;
  while (cursor < name.length) {
    segment.lastIndex = cursor;
    const match = segment.exec(name);
    if (!match) return;
    const quoted = match[1] ?? match[2];
    const part =
      quoted === undefined
        ? (match[3] ?? match[4])!
        : quoted.replace(/\\(.)/g, "$1");
    parts.push(part);
    if (!safe(parts)) return;
    cursor = segment.lastIndex;
  }
  return parts;
}

/** Object.fromEntries retains the last value of each raw name. Set applies
 * those fields in Object.keys order, then handles binary assignments. */
export function setAssignmentOrder(
  assignments: readonly unknown[],
): number[] | undefined {
  const json: [string, number][] = [];
  const binary: number[] = [];
  for (const [index, entry] of assignments.entries()) {
    if (
      !isObject(entry) ||
      typeof entry.name !== "string" ||
      entry.name.startsWith("=")
    )
      return;
    if (entry.type === "binary") binary.push(index);
    else json.push([entry.name, index]);
  }
  return [...Object.values(Object.fromEntries(json)), ...binary];
}

export function pathPrefix(
  left: readonly string[],
  right: readonly string[],
): boolean {
  return (
    left.length <= right.length &&
    left.every((part, index) => part === right[index])
  );
}

export function fieldPathPointer(parts: readonly string[]): string {
  return (
    "/" +
    parts.map((part) => part.replace(/~/g, "~0").replace(/\//g, "~1")).join("/")
  );
}
