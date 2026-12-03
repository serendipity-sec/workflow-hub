import { parseExpressionAt } from "acorn";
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
  try {
    const source = name.startsWith("[") ? "$json" + name : "$json." + name;
    let ast: unknown = parseExpressionAt(source, 0, { ecmaVersion: "latest" });
    if (!isObject(ast) || ast.end !== source.length) return;
    const parts: string[] = [];
    while (isObject(ast) && ast.type === "MemberExpression" && !ast.optional) {
      const property = ast.property;
      if (!isObject(property)) return;
      const key =
        !ast.computed && property.type === "Identifier"
          ? property.name
          : ast.computed && property.type === "Literal"
            ? property.value
            : undefined;
      if (
        typeof key !== "string" &&
        !(typeof key === "number" && Number.isFinite(key))
      )
        return;
      parts.unshift(String(key));
      if (!safe(parts)) return;
      ast = ast.object;
    }
    if (isObject(ast) && ast.type === "Identifier" && ast.name === "$json")
      return parts;
  } catch {
    /* Unsupported path spelling remains unbound. */
  }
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
