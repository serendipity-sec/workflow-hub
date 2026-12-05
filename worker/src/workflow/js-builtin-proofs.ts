import { isObject } from "./static-context.js";

type Kind =
  | "unknown"
  | "nullish"
  | "object"
  | "item"
  | "array"
  | "string"
  | "number"
  | "boolean"
  | "regexp"
  | "date";
type Fact = { kind: Kind; element?: Fact; splitElement?: Fact };
const unknown: Fact = { kind: "unknown" };

/** Small parse-only proofs. Ambiguous bindings, writes and excess syntax fail closed. */
export function builtinProofs(ast: unknown) {
  const bindings = new Map<string, Record<string, unknown>>();
  const ambiguous = new Set<string>();
  const written = new Set<string>();
  const callbacks = new Map<
    Record<string, unknown>,
    {
      call: Record<string, unknown>;
      body: Record<string, unknown>;
      index: number;
    }
  >();
  const topLevelDeclarations = new Set(
    isObject(ast) && Array.isArray(ast.body)
      ? ast.body.flatMap((statement) =>
          isObject(statement) &&
          statement.type === "VariableDeclaration" &&
          Array.isArray(statement.declarations)
            ? statement.declarations
            : [],
        )
      : [],
  );
  let hasMemberWrites = false;
  const pending = [ast];
  let remaining = 10000;
  const bind = (pattern: unknown, initializer?: Record<string, unknown>) => {
    const parts = [pattern];
    while (parts.length && --remaining > 0) {
      const part = parts.pop();
      if (!isObject(part)) continue;
      if (part.type === "Identifier" && typeof part.name === "string") {
        if (bindings.has(part.name)) ambiguous.add(part.name);
        bindings.set(
          part.name,
          part === pattern ? (initializer ?? part) : part,
        );
      } else parts.push(...Object.values(part).flat());
    }
  };
  while (pending.length && --remaining > 0) {
    const node = pending.pop();
    if (!isObject(node)) continue;
    if (node.type === "VariableDeclarator")
      bind(
        node.id,
        topLevelDeclarations.has(node) && isObject(node.init)
          ? node.init
          : undefined,
      );
    if (node.type === "ClassDeclaration" || node.type === "ClassExpression")
      bind(node.id);
    if (
      [
        "FunctionExpression",
        "FunctionDeclaration",
        "ArrowFunctionExpression",
      ].includes(String(node.type))
    ) {
      if (node.id) bind(node.id);
      if (Array.isArray(node.params))
        node.params.forEach((param) => bind(param));
    }
    if (node.type === "CatchClause") bind(node.param);
    if (
      node.type === "AssignmentExpression" ||
      node.type === "UpdateExpression"
    ) {
      let target = node.left ?? node.argument;
      if (isObject(target) && target.type === "MemberExpression")
        hasMemberWrites = true;
      while (isObject(target) && target.type === "MemberExpression")
        target = target.object;
      if (isObject(target) && typeof target.name === "string")
        written.add(target.name);
    }
    if (node.type === "CallExpression" && Array.isArray(node.arguments)) {
      const fn = node.arguments[0];
      if (
        isObject(fn) &&
        ["ArrowFunctionExpression", "FunctionExpression"].includes(
          String(fn.type),
        ) &&
        Array.isArray(fn.params) &&
        isObject(fn.body)
      ) {
        const body = fn.body;
        fn.params.forEach((param, index) => {
          if (isObject(param))
            callbacks.set(param, { call: node, body, index });
        });
      }
    }
    for (const child of Object.values(node)) {
      if (Array.isArray(child)) pending.push(...child);
      else if (isObject(child)) pending.push(child);
    }
  }
  const isGlobal = (name: string) =>
    remaining > 0 && !bindings.has(name) && !written.has(name);
  const property = (node: Record<string, unknown>): string | undefined => {
    if (!isObject(node.property)) return;
    return node.computed === true
      ? node.property.type === "Literal"
        ? String(node.property.value)
        : undefined
      : typeof node.property.name === "string"
        ? node.property.name
        : undefined;
  };
  let proofBudget = 10000;
  const mergeFacts = (values: Fact[], depth: number): Fact => {
    if (--proofBudget <= 0 || depth > 32 || values.length === 0) return unknown;
    const kind = values[0]!.kind;
    if (values.some((value) => value.kind !== kind)) return unknown;
    return kind === "array"
      ? {
          kind,
          element: mergeFacts(
            values.map((value) => value.element ?? unknown),
            depth + 1,
          ),
        }
      : { kind };
  };
  const fact = (node: unknown, depth = 0): Fact => {
    if (--proofBudget <= 0 || remaining <= 0 || depth > 32 || !isObject(node))
      return unknown;
    if (node.type === "Literal") {
      if (isObject(node.regex))
        return {
          kind: "regexp",
          // With no opening parenthesis, the pattern has no capturing group.
          ...(typeof node.regex.pattern === "string" &&
          !node.regex.pattern.includes("(")
            ? { splitElement: { kind: "string" as const } }
            : {}),
        };
      if (node.value === null) return { kind: "nullish" };
      const kind = typeof node.value;
      return kind === "string" || kind === "number" || kind === "boolean"
        ? { kind }
        : unknown;
    }
    if (node.type === "TemplateLiteral") return { kind: "string" };
    if (node.type === "ObjectExpression") return { kind: "object" };
    if (node.type === "ArrayExpression" && Array.isArray(node.elements)) {
      const elements = node.elements.map((element) => fact(element, depth + 1));
      return {
        kind: "array",
        element: mergeFacts(elements, depth + 1),
      };
    }
    if (node.type === "Identifier" && typeof node.name === "string") {
      const name = node.name;
      if (written.has(name) || ambiguous.has(name)) return unknown;
      const binding = bindings.get(name);
      if (binding) {
        const callback = callbacks.get(binding);
        if (
          callback &&
          typeof node.start === "number" &&
          typeof callback.body.start === "number" &&
          typeof callback.body.end === "number" &&
          node.start >= callback.body.start &&
          node.start < callback.body.end &&
          isObject(callback.call.callee)
        ) {
          const receiver = fact(callback.call.callee.object, depth + 1);
          if (receiver.kind === "array") {
            if (callback.index === 0) return receiver.element ?? unknown;
            if (callback.index === 1) return { kind: "number" };
            if (callback.index === 2) return receiver;
          }
        }
        // Do not infer values before their initializer has executed (TDZ/hoisting).
        if (
          typeof binding.end === "number" &&
          typeof node.start === "number" &&
          binding.end > node.start
        )
          return unknown;
        return binding === node ? unknown : fact(binding, depth + 1);
      }
      if (["$json", "$input", "$env", "$credentials"].includes(name))
        return { kind: "object" };
      if (name === "undefined") return { kind: "nullish" };
      return unknown;
    }
    if (
      node.type === "NewExpression" &&
      isObject(node.callee) &&
      node.callee.type === "Identifier" &&
      node.callee.name === "Date" &&
      isGlobal("Date")
    )
      return { kind: "date" };
    if (node.type === "MemberExpression" && isObject(node.object)) {
      const prop = property(node);
      if (
        node.object.type === "Identifier" &&
        node.object.name === "$input" &&
        prop === "item" &&
        isGlobal("$input")
      )
        return { kind: "item" };
      const receiver = fact(node.object, depth + 1);
      if (receiver.kind === "item" && prop === "json")
        return { kind: "object" };
      if (["array", "string"].includes(receiver.kind) && prop === "length")
        return { kind: "number" };
      if (
        node.object.type === "ObjectExpression" &&
        Array.isArray(node.object.properties)
      ) {
        const field = node.object.properties.findLast(
          (field) =>
            isObject(field) &&
            isObject(field.key) &&
            (field.key.name ?? field.key.value) !== undefined &&
            String(field.key.name ?? field.key.value) === prop,
        );
        if (isObject(field) && field.kind === "init" && field.method !== true)
          return fact(field.value, depth + 1);
      }
      return unknown;
    }
    if (node.type === "CallExpression" && isObject(node.callee)) {
      const callee = node.callee;
      if (
        callee.type === "Identifier" &&
        typeof callee.name === "string" &&
        isGlobal(callee.name)
      ) {
        if (["String", "encodeURIComponent"].includes(callee.name))
          return { kind: "string" };
        if (["Number", "parseInt", "parseFloat"].includes(callee.name))
          return { kind: "number" };
        if (callee.name === "Boolean") return { kind: "boolean" };
      }
      if (callee.type !== "MemberExpression" || !isObject(callee.object))
        return unknown;
      const prop = property(callee);
      const owner = callee.object;
      if (
        owner.type === "Identifier" &&
        owner.name === "$input" &&
        isGlobal("$input")
      ) {
        if (prop === "all") return { kind: "array", element: { kind: "item" } };
        if (["first", "last"].includes(prop ?? "")) return { kind: "item" };
      }
      const receiver = fact(owner, depth + 1);
      if (receiver.kind === "array") {
        if (prop === "filter" || prop === "slice") return receiver;
        if (prop === "concat" && Array.isArray(node.arguments))
          return {
            kind: "array",
            element: mergeFacts(
              [
                receiver.element ?? unknown,
                ...node.arguments.map((arg) => {
                  const value = fact(arg, depth + 1);
                  return value.kind === "array"
                    ? (value.element ?? unknown)
                    : value;
                }),
              ],
              depth + 1,
            ),
          };
        if (["map", "flat", "flatMap"].includes(prop ?? ""))
          return { kind: "array" };
        if (prop === "join") return { kind: "string" };
      }
      if (receiver.kind === "string")
        if (prop === "split" && Array.isArray(node.arguments)) {
          const separator = node.arguments[0];
          const separatorFact =
            separator === undefined
              ? { kind: "nullish" as const }
              : fact(separator, depth + 1);
          // RegExp captures may contribute undefined; an unknown separator
          // may implement Symbol.split and return a value of any kind.
          return ["string", "number", "boolean", "nullish"].includes(
            separatorFact.kind,
          )
            ? { kind: "array", element: { kind: "string" } }
            : separatorFact.kind === "regexp"
              ? {
                  kind: "array",
                  element: separatorFact.splitElement ?? unknown,
                }
              : unknown;
        } else if (
          [
            "trim",
            "trimStart",
            "trimEnd",
            "toLowerCase",
            "toUpperCase",
            "replace",
            "replaceAll",
            "slice",
            "substring",
            "concat",
            "padStart",
            "padEnd",
            "repeat",
          ].includes(prop ?? "")
        )
          return { kind: "string" };
      if (receiver.kind === "date") {
        if (
          [
            "toDateString",
            "toISOString",
            "toUTCString",
            "toLocaleDateString",
            "toLocaleString",
            "toLocaleTimeString",
          ].includes(prop ?? "")
        )
          return { kind: "string" };
      }
      if (receiver.kind === "number" && prop === "toLocaleString")
        return { kind: "string" };
    }
    return unknown;
  };
  return { isGlobal, fact, hasMemberWrites };
}
