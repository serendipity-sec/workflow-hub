import { isObject } from "./static-context.js";

type Kind =
  | "unknown"
  | "nullish"
  | "object"
  | "item"
  | "array"
  | "string"
  | "string_or_nullish"
  | "match_result"
  | "number"
  | "boolean"
  | "regexp"
  | "date";
type Fact = { kind: Kind; element?: Fact; splitElement?: Fact };
type ScopeBounds = { start: number; end: number };
type Frame = { node: unknown; scope: ScopeBounds | undefined };
const unknown: Fact = { kind: "unknown" };
const scopeNodeTypes = new Set([
  "Program",
  "BlockStatement",
  "FunctionDeclaration",
  "FunctionExpression",
  "ArrowFunctionExpression",
  "CatchClause",
  "SwitchStatement",
  "ForStatement",
  "ForInStatement",
  "ForOfStatement",
]);

/** Small parse-only proofs. Ambiguous bindings, writes and excess syntax fail closed. */
export function builtinProofs(ast: unknown) {
  const bindings = new Map<string, Record<string, unknown>>();
  const bindingScopes = new Map<string, ScopeBounds | undefined>();
  const ambiguous = new Set<string>();
  const written = new Set<string>();
  const mutable = new Set<string>();
  const writes = new Map<string, Record<string, unknown>[]>();
  const unsupportedWrites = new Set<string>();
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
  const constDeclarators = new Set<Record<string, unknown>>();
  let hasMemberWrites = false;
  const rootScope: ScopeBounds | undefined =
    isObject(ast) &&
    typeof ast.start === "number" &&
    typeof ast.end === "number"
      ? { start: ast.start, end: ast.end }
      : undefined;
  const pending: Frame[] = [{ node: ast, scope: rootScope }];
  let remaining = 10000;
  const bind = (
    pattern: unknown,
    scope: ScopeBounds | undefined,
    initializer?: Record<string, unknown>,
    canWrite = false,
  ) => {
    const parts = [pattern];
    while (parts.length && --remaining > 0) {
      const part = parts.pop();
      if (!isObject(part)) continue;
      if (part.type === "Identifier" && typeof part.name === "string") {
        if (bindings.has(part.name)) ambiguous.add(part.name);
        if (canWrite) mutable.add(part.name);
        bindings.set(
          part.name,
          part === pattern ? (initializer ?? part) : part,
        );
        bindingScopes.set(part.name, scope);
      } else if (part.type === "ArrayPattern" && Array.isArray(part.elements)) {
        parts.push(...part.elements);
      } else if (
        part.type === "ObjectPattern" &&
        Array.isArray(part.properties)
      ) {
        for (const property of part.properties)
          if (isObject(property))
            parts.push(property.value ?? property.argument);
      } else if (part.type === "RestElement") {
        parts.push(part.argument);
      } else if (part.type === "AssignmentPattern") {
        parts.push(part.left);
      }
    }
  };
  const uncertainWrite = (target: unknown): void => {
    const targets = [target];
    while (targets.length && --remaining > 0) {
      const part = targets.pop();
      if (!isObject(part)) continue;
      if (part.type === "Identifier" && typeof part.name === "string") {
        written.add(part.name);
        unsupportedWrites.add(part.name);
      } else if (part.type === "MemberExpression") {
        hasMemberWrites = true;
        targets.push(part.object);
      } else if (part.type === "ArrayPattern" && Array.isArray(part.elements))
        targets.push(...part.elements);
      else if (
        part.type === "ObjectPattern" &&
        Array.isArray(part.properties)
      ) {
        for (const property of part.properties)
          if (isObject(property))
            targets.push(property.value ?? property.argument);
      } else if (part.type === "RestElement") targets.push(part.argument);
      else if (part.type === "AssignmentPattern") targets.push(part.left);
    }
  };
  while (pending.length && --remaining > 0) {
    const frame = pending.pop()!;
    const node = frame.node;
    if (!isObject(node)) continue;
    const nodeScope: ScopeBounds | undefined =
      typeof node.type === "string" &&
      scopeNodeTypes.has(node.type) &&
      typeof node.start === "number" &&
      typeof node.end === "number"
        ? { start: node.start, end: node.end }
        : frame.scope;
    if (
      node.type === "VariableDeclaration" &&
      node.kind === "let" &&
      Array.isArray(node.declarations)
    )
      for (const declaration of node.declarations)
        if (isObject(declaration) && isObject(declaration.id)) {
          const id = declaration.id;
          if (id.type === "Identifier" && typeof id.name === "string")
            mutable.add(id.name);
        }
    if (
      node.type === "VariableDeclaration" &&
      node.kind === "const" &&
      Array.isArray(node.declarations)
    )
      for (const declaration of node.declarations)
        if (
          isObject(declaration) &&
          isObject(declaration.id) &&
          declaration.id.type === "Identifier"
        )
          constDeclarators.add(declaration);
    if (node.type === "VariableDeclarator")
      bind(
        node.id,
        // `var` hoists to function/program scope, handled conservatively via
        // top-level vs block scope: only block/program bindings get block scope.
        nodeScope,
        (topLevelDeclarations.has(node) || constDeclarators.has(node)) &&
          isObject(node.init)
          ? node.init
          : undefined,
      );
    if (node.type === "ClassDeclaration" || node.type === "ClassExpression")
      bind(node.id, nodeScope);
    if (
      [
        "FunctionExpression",
        "FunctionDeclaration",
        "ArrowFunctionExpression",
      ].includes(String(node.type))
    ) {
      if (node.id)
        bind(
          node.id,
          node.type === "FunctionDeclaration" ? frame.scope : nodeScope,
        );
      if (Array.isArray(node.params))
        node.params.forEach((param) => bind(param, nodeScope, undefined, true));
    }
    if (node.type === "CatchClause")
      bind(node.param, nodeScope, undefined, true);
    if (
      (node.type === "ForInStatement" || node.type === "ForOfStatement") &&
      isObject(node.left) &&
      node.left.type !== "VariableDeclaration"
    )
      uncertainWrite(node.left);
    if (
      node.type === "AssignmentExpression" ||
      node.type === "UpdateExpression"
    ) {
      const target = node.left ?? node.argument;
      if (
        isObject(target) &&
        target.type === "Identifier" &&
        typeof target.name === "string"
      ) {
        written.add(target.name);
        const values = writes.get(target.name) ?? [];
        values.push(node);
        writes.set(target.name, values);
      } else uncertainWrite(target);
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
    for (const [key, child] of Object.entries(node)) {
      const childScope =
        key === "id" && node.type === "FunctionDeclaration"
          ? frame.scope
          : nodeScope;
      if (Array.isArray(child)) {
        for (const item of child)
          if (isObject(item)) pending.push({ node: item, scope: childScope });
      } else if (isObject(child))
        pending.push({ node: child, scope: childScope });
    }
  }
  const inLexicalScope = (
    name: string,
    node: Record<string, unknown>,
  ): boolean => {
    const scope = bindingScopes.get(name);
    return (
      scope !== undefined &&
      typeof node.start === "number" &&
      typeof node.end === "number" &&
      node.start >= scope.start &&
      node.end <= scope.end
    );
  };
  const isGlobal = (name: string) =>
    remaining > 0 && !bindings.has(name) && !written.has(name);
  const initializedReference = (node: Record<string, unknown>): boolean => {
    if (remaining <= 0 || typeof node.name !== "string") return false;
    const binding = bindings.get(node.name);
    return (
      binding !== undefined &&
      !ambiguous.has(node.name) &&
      inLexicalScope(node.name, node) &&
      typeof binding.end === "number" &&
      typeof node.start === "number" &&
      binding.end <= node.start
    );
  };
  const writableReference = (node: Record<string, unknown>): boolean =>
    initializedReference(node) && mutable.has(String(node.name));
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
  const provingStrings = new Set<string>();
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
    if (node.type === "ConditionalExpression") {
      const isTypeofStringGuard = (test: unknown, target: unknown): boolean => {
        if (
          !isObject(test) ||
          test.type !== "BinaryExpression" ||
          (test.operator !== "===" && test.operator !== "==") ||
          !isObject(target) ||
          target.type !== "Identifier" ||
          typeof target.name !== "string" ||
          written.has(target.name) ||
          !initializedReference(target)
        )
          return false;
        const matches = (a: unknown, b: unknown): boolean =>
          isObject(a) &&
          a.type === "UnaryExpression" &&
          a.operator === "typeof" &&
          isObject(a.argument) &&
          a.argument.type === "Identifier" &&
          a.argument.name === target.name &&
          isObject(b) &&
          b.type === "Literal" &&
          b.value === "string";
        return matches(test.left, test.right) || matches(test.right, test.left);
      };
      const consequent: Fact = isTypeofStringGuard(node.test, node.consequent)
        ? { kind: "string" }
        : fact(node.consequent, depth + 1);
      const alternate = fact(node.alternate, depth + 1);
      return mergeFacts([consequent, alternate], depth + 1);
    }
    if (node.type === "BinaryExpression" && node.operator === "+") {
      const left = fact(node.left, depth + 1);
      const right = fact(node.right, depth + 1);
      if (left.kind === "string" || right.kind === "string")
        return { kind: "string" };
      return unknown;
    }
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
      if (ambiguous.has(name)) return unknown;
      const binding = bindings.get(name);
      if (binding) {
        const callback = callbacks.get(binding);
        if (
          callback &&
          !written.has(name) &&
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
        // Do not infer values before their initializer has executed or outside
        // the binding's owning lexical block/scope (TDZ/hoisting/block exit).
        if (
          !inLexicalScope(name, node) ||
          typeof binding.end !== "number" ||
          typeof node.start !== "number" ||
          binding.end > node.start
        )
          return unknown;
        if (written.has(name)) {
          if (!mutable.has(name) || unsupportedWrites.has(name)) return unknown;
          if (provingStrings.has(name)) return { kind: "string" };
          if (fact(binding, depth + 1).kind !== "string") return unknown;
          provingStrings.add(name);
          try {
            // Prove a type invariant, not a concrete value or execution order.
            // Every write must preserve the initialized primitive string.
            const preservesString = (writes.get(name) ?? []).every(
              (write) =>
                write.type === "AssignmentExpression" &&
                typeof write.start === "number" &&
                typeof binding.end === "number" &&
                write.start >= binding.end &&
                (write.operator === "+=" ||
                  (write.operator === "=" &&
                    fact(write.right, depth + 1).kind === "string")),
            );
            return preservesString ? { kind: "string" } : unknown;
          } finally {
            provingStrings.delete(name);
          }
        }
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
      if (node.optional === true) return unknown;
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
        receiver.kind === "match_result" &&
        node.computed === true &&
        isObject(node.property) &&
        node.property.type === "Literal" &&
        typeof node.property.value === "number" &&
        Number.isInteger(node.property.value) &&
        node.property.value >= 0
      )
        return { kind: "string_or_nullish" };
      if (
        node.object.type === "ObjectExpression" &&
        Array.isArray(node.object.properties)
      ) {
        const index = node.object.properties.findLastIndex(
          (field) =>
            isObject(field) &&
            isObject(field.key) &&
            (field.computed !== true || field.key.type === "Literal") &&
            (field.key.name ?? field.key.value) !== undefined &&
            String(field.key.name ?? field.key.value) === prop,
        );
        // A later spread or computed key may overwrite the matching property.
        // The proof must follow JavaScript's last-write-wins semantics.
        if (
          node.object.properties
            .slice(index + 1)
            .some(
              (field) =>
                !isObject(field) ||
                field.type === "SpreadElement" ||
                field.computed === true,
            )
        )
          return unknown;
        const field = node.object.properties[index];
        if (isObject(field) && field.kind === "init" && field.method !== true)
          return fact(field.value, depth + 1);
      }
      return unknown;
    }
    if (node.type === "CallExpression" && isObject(node.callee)) {
      if (node.optional === true || node.callee.optional === true)
        return unknown;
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
      if (
        owner.type === "CallExpression" &&
        isObject(owner.callee) &&
        owner.callee.type === "Identifier" &&
        owner.callee.name === "$" &&
        isGlobal("$") &&
        Array.isArray(owner.arguments) &&
        owner.arguments.length === 1 &&
        isObject(owner.arguments[0]) &&
        owner.arguments[0].type === "Literal" &&
        typeof owner.arguments[0].value === "string"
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
      if (
        receiver.kind === "regexp" &&
        prop === "test" &&
        (!hasMemberWrites ||
          (owner.type === "Literal" && isObject(owner.regex)))
      )
        return { kind: "boolean" };
      if (receiver.kind === "string" || receiver.kind === "string_or_nullish") {
        if (
          prop === "match" &&
          Array.isArray(node.arguments) &&
          node.arguments.length === 1 &&
          isObject(node.arguments[0]) &&
          node.arguments[0].type === "Literal" &&
          isObject(node.arguments[0].regex)
        )
          return { kind: "match_result" };
        if (prop === "charCodeAt") return { kind: "number" };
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
        }
        if (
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
            "charAt",
          ].includes(prop ?? "")
        )
          return { kind: "string" };
      }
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
      if (
        receiver.kind === "number" &&
        (prop === "toLocaleString" || prop === "toFixed")
      )
        return { kind: "string" };
    }
    return unknown;
  };
  return {
    isGlobal,
    fact,
    hasMemberWrites,
    initializedReference,
    writableReference,
  };
}
