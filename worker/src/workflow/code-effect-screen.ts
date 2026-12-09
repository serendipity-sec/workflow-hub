import { isObject } from "./static-context.js";
import { builtinProofs } from "./js-builtin-proofs.js";

const maxAstNodes = 2048;
const maxDepth = 48;

const allowedStatements = new Set([
  "Program",
  "BlockStatement",
  "VariableDeclaration",
  "VariableDeclarator",
  "IfStatement",
  "ReturnStatement",
  "ExpressionStatement",
  "EmptyStatement",
]);

const bannedIdentifiers = new Set([
  "console",
  "eval",
  "Function",
  "require",
  "fetch",
  "globalThis",
  "global",
  "window",
  "self",
  "process",
  "Buffer",
  "Proxy",
  "Reflect",
  "Object",
  "WebAssembly",
  "XMLHttpRequest",
  "WebSocket",
  "setTimeout",
  "setInterval",
  "setImmediate",
  "queueMicrotask",
  "Deno",
  "Bun",
  "module",
  "exports",
  "arguments",
  "Error",
  "child_process",
  "fs",
  "http",
  "https",
  "net",
  "tls",
  "dns",
  "os",
  "vm",
  "worker_threads",
]);

const reservedGlobals = new Set([
  "Date",
  "JSON",
  "Math",
  "Number",
  "String",
  "Boolean",
  "Array",
  "$input",
  "$json",
  "$node",
  "$env",
  "$credentials",
  "$",
  "$now",
  "$today",
  "undefined",
  "parseInt",
  "parseFloat",
  "encodeURIComponent",
]);

const bannedPropertyNames = new Set([
  "constructor",
  "__proto__",
  "prototype",
  "apply",
  "call",
  "bind",
  "eval",
  "Function",
  "require",
  "fetch",
  "helpers",
]);

const pureMethods = new Set([
  "map",
  "filter",
  "slice",
  "join",
  "concat",
  "includes",
  "indexOf",
  "startsWith",
  "endsWith",
  "trim",
  "trimStart",
  "trimEnd",
  "toLowerCase",
  "toUpperCase",
  "replace",
  "replaceAll",
  "split",
  "substring",
  "padStart",
  "padEnd",
  "repeat",
  "flat",
  "flatMap",
  "find",
  "some",
  "every",
  "toDateString",
  "toISOString",
  "toUTCString",
  "toJSON",
  "toLocaleDateString",
  "toLocaleString",
  "toLocaleTimeString",
  "toFormat",
  "toISO",
  "toISODate",
  "getFullYear",
  "getMonth",
  "getDate",
  "getHours",
  "getMinutes",
  "getSeconds",
  "getTime",
  "test",
]);

const higherOrderMethods = new Set([
  "map",
  "filter",
  "flatMap",
  "find",
  "some",
  "every",
]);

const allowedUnaryOperators = new Set(["!", "-", "+", "~", "typeof", "void"]);
const allowedAssignOperators = new Set([
  "=",
  "+=",
  "-=",
  "*=",
  "/=",
  "%=",
  "??=",
]);

/**
 * Conservatively identifies pure data-transformation JS ASTs with no loops,
 * throws/try, getters/setters, computed calls, dynamic property indexing,
 * closure mutation helpers, or host/IO bindings.
 */
export function screenCodeEffects(ast: unknown): { pureDataOnly: boolean } {
  if (!isObject(ast) || ast.type !== "Program" || !Array.isArray(ast.body))
    return { pureDataOnly: false };
  let visited = 0;
  const proofs = builtinProofs(ast);
  const budget = (depth: number): boolean =>
    depth <= maxDepth && ++visited <= maxAstNodes;

  const isDollarCall = (node: unknown): boolean =>
    isObject(node) &&
    node.type === "CallExpression" &&
    isObject(node.callee) &&
    node.callee.type === "Identifier" &&
    node.callee.name === "$" &&
    Array.isArray(node.arguments) &&
    node.arguments.length === 1 &&
    isObject(node.arguments[0]) &&
    node.arguments[0].type === "Literal" &&
    typeof node.arguments[0].value === "string";

  const checkBindingPattern = (pattern: unknown, depth: number): boolean => {
    if (!budget(depth) || !isObject(pattern)) return false;
    // Destructuring can throw while binding a nullable/non-iterable source,
    // including callback arguments. Let the general interpreter check it.
    return (
      pattern.type === "Identifier" &&
      typeof pattern.name === "string" &&
      !bannedIdentifiers.has(pattern.name) &&
      !reservedGlobals.has(pattern.name)
    );
  };

  const checkCallback = (fn: unknown, depth: number): boolean => {
    if (!budget(depth) || !isObject(fn)) return false;
    if (
      !["ArrowFunctionExpression", "FunctionExpression"].includes(
        String(fn.type),
      ) ||
      fn.async === true ||
      fn.generator === true ||
      !Array.isArray(fn.params)
    )
      return false;
    if (
      fn.id !== null &&
      fn.id !== undefined &&
      !checkBindingPattern(fn.id, depth + 1)
    )
      return false;
    if (!fn.params.every((param) => checkBindingPattern(param, depth + 1)))
      return false;
    if (!isObject(fn.body)) return false;
    return fn.body.type === "BlockStatement"
      ? checkNode(fn.body, depth + 1)
      : checkExpression(fn.body, depth + 1);
  };

  const checkCall = (node: Record<string, unknown>, depth: number): boolean => {
    if (
      !isObject(node.callee) ||
      !Array.isArray(node.arguments) ||
      node.arguments.some(
        (arg) => isObject(arg) && arg.type === "SpreadElement",
      )
    )
      return false;
    const callee = node.callee;
    if (callee.type === "Identifier") {
      if (
        typeof callee.name !== "string" ||
        !proofs.isGlobal(callee.name) ||
        ![
          "String",
          "Number",
          "Boolean",
          "parseInt",
          "parseFloat",
          "encodeURIComponent",
          "$",
        ].includes(callee.name)
      )
        return false;
      if (callee.name === "$" && !isDollarCall(node)) return false;
      return node.arguments.every((arg) => checkExpression(arg, depth + 1));
    }
    if (
      callee.type === "MemberExpression" &&
      callee.computed !== true &&
      isObject(callee.object) &&
      isObject(callee.property) &&
      callee.property.type === "Identifier" &&
      typeof callee.property.name === "string" &&
      !bannedPropertyNames.has(callee.property.name)
    ) {
      const obj = callee.object;
      const prop = callee.property.name;
      if (obj.type === "Identifier" && obj.name === "$input")
        return (
          ["all", "first", "last"].includes(prop) && node.arguments.length === 0
        );
      if (isDollarCall(obj))
        return (
          ["all", "first", "last"].includes(prop) &&
          node.arguments.length === 0 &&
          checkExpression(obj, depth + 1)
        );
      if (obj.type === "Identifier" && obj.name === "JSON")
        return (
          ["stringify", "parse"].includes(prop) &&
          node.arguments.length === 1 &&
          checkExpression(node.arguments[0], depth + 1)
        );
      if (obj.type === "Identifier" && obj.name === "Math")
        return (
          ["floor", "ceil", "round", "trunc", "abs", "min", "max"].includes(
            prop,
          ) && node.arguments.every((arg) => checkExpression(arg, depth + 1))
        );
      if (obj.type === "Identifier" && obj.name === "Date")
        return (
          ["now", "parse"].includes(prop) &&
          node.arguments.every((arg) => checkExpression(arg, depth + 1))
        );
      if (obj.type === "Identifier" && obj.name === "Number")
        return (
          ["isFinite", "isInteger", "isNaN", "isSafeInteger"].includes(prop) &&
          node.arguments.every((arg) => checkExpression(arg, depth + 1))
        );
      if (obj.type === "Identifier" && obj.name === "Array")
        return (
          prop === "isArray" &&
          node.arguments.every((arg) => checkExpression(arg, depth + 1))
        );
      if (pureMethods.has(prop)) {
        if (!checkExpression(obj, depth + 1)) return false;
        const kind = proofs.fact(obj).kind;
        const arrayMethods = new Set([
          "map",
          "filter",
          "slice",
          "join",
          "concat",
          "includes",
          "indexOf",
          "flat",
          "flatMap",
          "find",
          "some",
          "every",
        ]);
        const dateMethods = new Set([
          "toDateString",
          "toISOString",
          "toUTCString",
          "toJSON",
          "toLocaleDateString",
          "toLocaleString",
          "toLocaleTimeString",
          "getFullYear",
          "getMonth",
          "getDate",
          "getHours",
          "getMinutes",
          "getSeconds",
          "getTime",
        ]);
        if (prop === "test") {
          return (
            kind === "regexp" &&
            obj.type === "Literal" &&
            isObject(obj.regex) &&
            typeof obj.regex.flags === "string" &&
            !/[gy]/.test(obj.regex.flags) &&
            node.arguments.length === 1 &&
            checkExpression(node.arguments[0], depth + 1) &&
            ["string", "number", "boolean", "nullish"].includes(
              proofs.fact(node.arguments[0]).kind,
            )
          );
        }
        if (!(
          (kind === "array" && arrayMethods.has(prop)) ||
          (kind === "date" && dateMethods.has(prop)) ||
          (kind === "number" && prop === "toLocaleString") ||
          (kind === "string" &&
            !higherOrderMethods.has(prop) &&
            !dateMethods.has(prop) &&
            !["flat", "join", "toFormat", "toISO", "toISODate"].includes(prop))
        ))
          return false;
        if (higherOrderMethods.has(prop)) {
          if (node.arguments.length !== 1) return false;
          const arg = node.arguments[0];
          if (
            prop === "filter" &&
            isObject(arg) &&
            arg.type === "Identifier" &&
            arg.name === "Boolean"
          )
            return true;
          return checkCallback(arg, depth + 1);
        }
        return node.arguments.every((arg) => checkExpression(arg, depth + 1));
      }
    }
    return false;
  };

  const checkExpression = (node: unknown, depth: number): boolean => {
    if (!budget(depth) || !isObject(node)) return false;
    switch (node.type) {
      case "Identifier":
        return (
          typeof node.name === "string" &&
          !bannedIdentifiers.has(node.name) &&
          (proofs.initializedReference(node) ||
            (reservedGlobals.has(node.name) && proofs.isGlobal(node.name)))
        );
      case "Literal":
      case "TemplateElement":
        return true;
      case "TemplateLiteral":
        return (
          Array.isArray(node.expressions) &&
          node.expressions.every((expr) => checkExpression(expr, depth + 1))
        );
      case "ArrayExpression":
        return (
          Array.isArray(node.elements) &&
          node.elements.every(
            (elem) => elem === null || checkExpression(elem, depth + 1),
          )
        );
      case "ObjectExpression":
        return (
          Array.isArray(node.properties) &&
          node.properties.every((prop) => {
            if (
              !isObject(prop) ||
              prop.type !== "Property" ||
              prop.kind !== "init" ||
              prop.method === true ||
              !isObject(prop.key)
            )
              return false;
            const keyName =
              prop.computed === true
                ? prop.key.type === "Literal" &&
                  (typeof prop.key.value === "string" ||
                    typeof prop.key.value === "number")
                  ? String(prop.key.value)
                  : undefined
                : prop.key.type === "Identifier" &&
                    typeof prop.key.name === "string"
                  ? prop.key.name
                  : prop.key.type === "Literal" &&
                      (typeof prop.key.value === "string" ||
                        typeof prop.key.value === "number")
                    ? String(prop.key.value)
                    : undefined;
            if (keyName === undefined || bannedPropertyNames.has(keyName))
              return false;
            return checkExpression(prop.value, depth + 1);
          })
        );
      case "MemberExpression": {
        if (!checkExpression(node.object, depth + 1)) return false;
        if (
          ![
            "object",
            "item",
            "array",
            "string",
            "number",
            "boolean",
            "regexp",
            "date",
          ].includes(proofs.fact(node.object).kind)
        )
          return false;
        if (!isObject(node.property)) return false;
        if (node.computed === true) {
          return (
            node.property.type === "Literal" &&
            (typeof node.property.value === "string" ||
              typeof node.property.value === "number") &&
            !bannedPropertyNames.has(String(node.property.value))
          );
        }
        return (
          node.property.type === "Identifier" &&
          typeof node.property.name === "string" &&
          !bannedPropertyNames.has(node.property.name)
        );
      }
      case "ChainExpression":
      case "ParenthesizedExpression":
        return checkExpression(node.expression, depth + 1);
      case "BinaryExpression":
      case "LogicalExpression":
        return (
          checkExpression(node.left, depth + 1) &&
          checkExpression(node.right, depth + 1)
        );
      case "UnaryExpression":
        return (
          typeof node.operator === "string" &&
          allowedUnaryOperators.has(node.operator) &&
          checkExpression(node.argument, depth + 1)
        );
      case "ConditionalExpression":
        return (
          checkExpression(node.test, depth + 1) &&
          checkExpression(node.consequent, depth + 1) &&
          checkExpression(node.alternate, depth + 1)
        );
      case "AssignmentExpression":
        return (
          typeof node.operator === "string" &&
          allowedAssignOperators.has(node.operator) &&
          isObject(node.left) &&
          node.left.type === "Identifier" &&
          proofs.writableReference(node.left) &&
          checkBindingPattern(node.left, depth + 1) &&
          checkExpression(node.right, depth + 1)
        );
      case "UpdateExpression":
        return (
          isObject(node.argument) &&
          node.argument.type === "Identifier" &&
          proofs.writableReference(node.argument) &&
          checkBindingPattern(node.argument, depth + 1)
        );
      case "NewExpression":
        return (
          isObject(node.callee) &&
          node.callee.type === "Identifier" &&
          node.callee.name === "Date" &&
          Array.isArray(node.arguments) &&
          node.arguments.length <= 1 &&
          node.arguments.every(
            (arg) =>
              (!isObject(arg) || arg.type !== "SpreadElement") &&
              checkExpression(arg, depth + 1),
          )
        );
      case "CallExpression":
        return checkCall(node, depth + 1);
      default:
        return false;
    }
  };

  const checkNode = (node: unknown, depth: number): boolean => {
    if (!budget(depth) || !isObject(node) || typeof node.type !== "string")
      return false;
    if (!allowedStatements.has(node.type)) return false;
    switch (node.type) {
      case "Program":
      case "BlockStatement":
        return (
          Array.isArray(node.body) &&
          node.body.every((stmt) => checkNode(stmt, depth + 1))
        );
      case "EmptyStatement":
        return true;
      case "VariableDeclaration":
        return (
          (node.kind === "const" || node.kind === "let") &&
          Array.isArray(node.declarations) &&
          node.declarations.every((decl) => checkNode(decl, depth + 1))
        );
      case "VariableDeclarator":
        return (
          checkBindingPattern(node.id, depth + 1) &&
          (node.init == null || checkExpression(node.init, depth + 1))
        );
      case "IfStatement":
        return (
          checkExpression(node.test, depth + 1) &&
          checkNode(node.consequent, depth + 1) &&
          (node.alternate == null || checkNode(node.alternate, depth + 1))
        );
      case "ReturnStatement":
        return (
          node.argument == null || checkExpression(node.argument, depth + 1)
        );
      case "ExpressionStatement":
        return checkExpression(node.expression, depth + 1);
      default:
        return false;
    }
  };

  return { pureDataOnly: checkNode(ast, 0) };
}

const loggingSurfaceBlockedIds = new Set([...bannedIdentifiers, "Promise"]);

const loggingSurfaceBannedProps = new Set([
  ...bannedPropertyNames,
  "__defineGetter__",
  "__defineSetter__",
  "__lookupGetter__",
  "__lookupSetter__",
  "console",
]);

const loggingSurfacePureGlobals = new Set([
  "String",
  "Number",
  "Boolean",
  "parseInt",
  "parseFloat",
  "encodeURIComponent",
  "$",
]);

const loggingSurfaceArrayMethods = new Set([
  "map",
  "filter",
  "slice",
  "join",
  "concat",
  "includes",
  "indexOf",
  "flat",
  "flatMap",
  "find",
  "some",
  "every",
]);

const loggingSurfaceDateMethods = new Set([
  "toDateString",
  "toISOString",
  "toUTCString",
  "toJSON",
  "toLocaleDateString",
  "toLocaleString",
  "toLocaleTimeString",
  "getFullYear",
  "getMonth",
  "getDate",
  "getHours",
  "getMinutes",
  "getSeconds",
  "getTime",
]);

const loggingSurfaceStringMethods = new Set([
  "slice",
  "concat",
  "includes",
  "indexOf",
  "startsWith",
  "endsWith",
  "trim",
  "trimStart",
  "trimEnd",
  "toLowerCase",
  "toUpperCase",
  "replace",
  "replaceAll",
  "split",
  "substring",
  "padStart",
  "padEnd",
  "repeat",
  "match",
  "charAt",
  "charCodeAt",
]);

const loggingSurfaceNumberMethods = new Set(["toLocaleString", "toFixed"]);

const loggingSurfacePureMethods = new Set([
  ...loggingSurfaceArrayMethods,
  ...loggingSurfaceDateMethods,
  ...loggingSurfaceStringMethods,
  ...loggingSurfaceNumberMethods,
]);

/**
 * Conservatively proves an AST (via an explicit allowlist) has no syntactic
 * path to console logging, custom throws, dynamic evaluation, unbound/shadowed
 * globals, recursion, host globals, getters/setters, arbitrary method calls,
 * or dynamic string property lookups. Fails closed on any unrecognized syntax
 * or AST budget/depth limit.
 */
export function hasNoLoggingSurface(ast: unknown): boolean {
  if (!isObject(ast) || ast.type !== "Program" || !Array.isArray(ast.body))
    return false;
  let visited = 0;
  const proofs = builtinProofs(ast);

  const isDollarCall = (node: unknown): boolean =>
    isObject(node) &&
    node.type === "CallExpression" &&
    isObject(node.callee) &&
    node.callee.type === "Identifier" &&
    node.callee.name === "$" &&
    Array.isArray(node.arguments) &&
    node.arguments.length === 1 &&
    isObject(node.arguments[0]) &&
    node.arguments[0].type === "Literal" &&
    typeof node.arguments[0].value === "string";

  const collectPatternNames = (
    pattern: unknown,
    target: Set<string>,
    depth: number,
  ): boolean => {
    if (depth > maxDepth || ++visited > maxAstNodes || !isObject(pattern))
      return false;
    switch (pattern.type) {
      case "Identifier":
        if (
          typeof pattern.name !== "string" ||
          loggingSurfaceBlockedIds.has(pattern.name) ||
          reservedGlobals.has(pattern.name)
        )
          return false;
        target.add(pattern.name);
        return true;
      case "ArrayPattern":
        return (
          Array.isArray(pattern.elements) &&
          pattern.elements.every(
            (elem) =>
              elem === null || collectPatternNames(elem, target, depth + 1),
          )
        );
      case "ObjectPattern":
        return (
          Array.isArray(pattern.properties) &&
          pattern.properties.every((prop) => {
            if (
              !isObject(prop) ||
              prop.type !== "Property" ||
              prop.computed === true ||
              !isObject(prop.key)
            )
              return false;
            const keyName =
              prop.key.type === "Identifier" &&
              typeof prop.key.name === "string"
                ? prop.key.name
                : prop.key.type === "Literal" &&
                    (typeof prop.key.value === "string" ||
                      typeof prop.key.value === "number")
                  ? String(prop.key.value)
                  : undefined;
            if (keyName === undefined || loggingSurfaceBannedProps.has(keyName))
              return false;
            return collectPatternNames(prop.value, target, depth + 1);
          })
        );
      default:
        // Fail closed on AssignmentPattern defaults, RestElement, etc.
        return false;
    }
  };

  type ScopeState = {
    names: Set<string>;
    mutable: Set<string>;
    helpers: Set<string>;
  };

  const cloneScope = (s: ScopeState): ScopeState => ({
    names: new Set(s.names),
    mutable: new Set(s.mutable),
    helpers: new Set(s.helpers),
  });

  const checkCallback = (
    fn: unknown,
    depth: number,
    scope: ScopeState,
    insideHelper: boolean,
  ): boolean => {
    if (depth > maxDepth || ++visited > maxAstNodes || !isObject(fn))
      return false;
    if (
      (fn.type !== "ArrowFunctionExpression" &&
        fn.type !== "FunctionExpression") ||
      fn.async === true ||
      fn.generator === true ||
      !Array.isArray(fn.params)
    )
      return false;
    if (fn.id !== null && fn.id !== undefined) return false;
    const fnScope = cloneScope(scope);
    const paramNames = new Set<string>();
    for (const param of fn.params) {
      if (!collectPatternNames(param, paramNames, depth + 1)) return false;
    }
    for (const name of paramNames) {
      fnScope.names.add(name);
      fnScope.mutable.delete(name);
      fnScope.helpers.delete(name);
    }
    if (!isObject(fn.body)) return false;
    return fn.body.type === "BlockStatement"
      ? checkStmt(fn.body, depth + 1, fnScope, insideHelper)
      : checkExpr(fn.body, depth + 1, fnScope, insideHelper);
  };

  const checkCall = (
    node: Record<string, unknown>,
    depth: number,
    scope: ScopeState,
    insideHelper: boolean,
  ): boolean => {
    if (
      !isObject(node.callee) ||
      !Array.isArray(node.arguments) ||
      node.arguments.some(
        (arg) => isObject(arg) && arg.type === "SpreadElement",
      )
    )
      return false;
    const callee = node.callee;
    if (callee.type === "Identifier" && typeof callee.name === "string") {
      if (scope.helpers.has(callee.name)) {
        // Leaf local helpers only: cannot call themselves or other local helpers.
        if (insideHelper) return false;
        return node.arguments.every((arg) =>
          checkExpr(arg, depth + 1, scope, insideHelper),
        );
      }
      if (
        !scope.names.has(callee.name) &&
        loggingSurfacePureGlobals.has(callee.name)
      ) {
        if (callee.name === "$" && !isDollarCall(node)) return false;
        return node.arguments.every((arg) =>
          checkExpr(arg, depth + 1, scope, insideHelper),
        );
      }
      return false;
    }
    if (
      callee.type === "MemberExpression" &&
      callee.computed !== true &&
      isObject(callee.object) &&
      isObject(callee.property) &&
      callee.property.type === "Identifier" &&
      typeof callee.property.name === "string" &&
      !loggingSurfaceBannedProps.has(callee.property.name)
    ) {
      const obj = callee.object;
      const prop = callee.property.name;
      if (
        obj.type === "Identifier" &&
        obj.name === "$input" &&
        !scope.names.has("$input")
      )
        return (
          ["all", "first", "last"].includes(prop) && node.arguments.length === 0
        );
      if (isDollarCall(obj) && !scope.names.has("$"))
        return (
          ["all", "first", "last"].includes(prop) &&
          node.arguments.length === 0 &&
          checkExpr(obj, depth + 1, scope, insideHelper)
        );
      const isSafePrimitiveArg = (arg: unknown): boolean => {
        const argKind = proofs.fact(arg).kind;
        return (
          argKind === "string" ||
          argKind === "string_or_nullish" ||
          argKind === "number" ||
          argKind === "boolean" ||
          argKind === "nullish"
        );
      };
      const isSafePrimitiveOrRegexArg = (arg: unknown): boolean =>
        (isObject(arg) && arg.type === "Literal" && isObject(arg.regex)) ||
        isSafePrimitiveArg(arg);
      if (
        obj.type === "Identifier" &&
        obj.name === "JSON" &&
        !scope.names.has("JSON")
      ) {
        if (
          prop !== "stringify" ||
          node.arguments.length < 1 ||
          node.arguments.length > 3 ||
          !node.arguments.every((arg) =>
            checkExpr(arg, depth + 1, scope, insideHelper),
          )
        )
          return false;
        if (
          node.arguments.length >= 2 &&
          proofs.fact(node.arguments[1]).kind !== "nullish"
        )
          return false;
        if (
          node.arguments.length === 3 &&
          !isSafePrimitiveArg(node.arguments[2])
        )
          return false;
        return true;
      }
      if (
        obj.type === "Identifier" &&
        obj.name === "Math" &&
        !scope.names.has("Math")
      )
        return (
          ["floor", "ceil", "round", "trunc", "abs", "min", "max"].includes(
            prop,
          ) &&
          node.arguments.every((arg) =>
            checkExpr(arg, depth + 1, scope, insideHelper),
          )
        );
      if (
        obj.type === "Identifier" &&
        obj.name === "Date" &&
        !scope.names.has("Date")
      )
        return (
          ["now", "parse"].includes(prop) &&
          node.arguments.every((arg) =>
            checkExpr(arg, depth + 1, scope, insideHelper),
          )
        );
      if (
        obj.type === "Identifier" &&
        obj.name === "Number" &&
        !scope.names.has("Number")
      )
        return (
          ["isFinite", "isInteger", "isNaN", "isSafeInteger"].includes(prop) &&
          node.arguments.every((arg) =>
            checkExpr(arg, depth + 1, scope, insideHelper),
          )
        );
      if (
        obj.type === "Identifier" &&
        obj.name === "Array" &&
        !scope.names.has("Array")
      )
        return (
          prop === "isArray" &&
          node.arguments.length === 1 &&
          checkExpr(node.arguments[0], depth + 1, scope, insideHelper)
        );
      if (prop === "test") {
        return (
          obj.type === "Literal" &&
          isObject(obj.regex) &&
          typeof obj.regex.flags === "string" &&
          !/[gy]/.test(obj.regex.flags) &&
          node.arguments.length === 1 &&
          checkExpr(node.arguments[0], depth + 1, scope, insideHelper) &&
          isSafePrimitiveArg(node.arguments[0])
        );
      }
      if (loggingSurfacePureMethods.has(prop)) {
        if (!checkExpr(obj, depth + 1, scope, insideHelper)) return false;
        const kind = proofs.fact(obj).kind;
        const methodMatchesReceiver =
          (kind === "array" && loggingSurfaceArrayMethods.has(prop)) ||
          (kind === "date" && loggingSurfaceDateMethods.has(prop)) ||
          (kind === "number" && loggingSurfaceNumberMethods.has(prop)) ||
          ((kind === "string" || kind === "string_or_nullish") &&
            loggingSurfaceStringMethods.has(prop));
        if (!methodMatchesReceiver) return false;
        if (prop === "match") {
          return (
            node.arguments.length === 1 &&
            checkExpr(node.arguments[0], depth + 1, scope, insideHelper) &&
            isSafePrimitiveOrRegexArg(node.arguments[0])
          );
        }
        if (prop === "split") {
          return (
            node.arguments.length <= 2 &&
            node.arguments.every((arg) =>
              checkExpr(arg, depth + 1, scope, insideHelper),
            ) &&
            (node.arguments.length === 0 ||
              isSafePrimitiveOrRegexArg(node.arguments[0])) &&
            (node.arguments.length < 2 || isSafePrimitiveArg(node.arguments[1]))
          );
        }
        if (prop === "replace" || prop === "replaceAll") {
          return (
            node.arguments.length === 2 &&
            node.arguments.every((arg) =>
              checkExpr(arg, depth + 1, scope, insideHelper),
            ) &&
            isSafePrimitiveOrRegexArg(node.arguments[0]) &&
            isSafePrimitiveArg(node.arguments[1])
          );
        }
        if (
          (kind === "string" || kind === "string_or_nullish") &&
          (prop === "includes" ||
            prop === "startsWith" ||
            prop === "endsWith" ||
            prop === "indexOf")
        ) {
          return node.arguments.every(
            (arg) =>
              checkExpr(arg, depth + 1, scope, insideHelper) &&
              isSafePrimitiveArg(arg),
          );
        }
        if (higherOrderMethods.has(prop)) {
          if (node.arguments.length !== 1) return false;
          const arg = node.arguments[0];
          if (
            prop === "filter" &&
            isObject(arg) &&
            arg.type === "Identifier" &&
            arg.name === "Boolean" &&
            !scope.names.has("Boolean")
          )
            return true;
          return checkCallback(arg, depth + 1, scope, insideHelper);
        }
        return node.arguments.every((arg) =>
          checkExpr(arg, depth + 1, scope, insideHelper),
        );
      }
    }
    return false;
  };

  const checkExpr = (
    node: unknown,
    depth: number,
    scope: ScopeState,
    insideHelper: boolean,
  ): boolean => {
    if (depth > maxDepth || ++visited > maxAstNodes || !isObject(node))
      return false;
    switch (node.type) {
      case "Identifier":
        if (typeof node.name !== "string") return false;
        if (loggingSurfaceBlockedIds.has(node.name)) return false;
        // Local helpers may only be called directly, never passed as values.
        if (scope.helpers.has(node.name)) return false;
        return scope.names.has(node.name) || reservedGlobals.has(node.name);
      case "Literal":
      case "TemplateElement":
        return true;
      case "TemplateLiteral":
        return (
          Array.isArray(node.expressions) &&
          node.expressions.every((expr) =>
            checkExpr(expr, depth + 1, scope, insideHelper),
          )
        );
      case "ArrayExpression":
        return (
          Array.isArray(node.elements) &&
          node.elements.every(
            (elem) =>
              elem === null ||
              (isObject(elem) &&
                elem.type !== "SpreadElement" &&
                checkExpr(elem, depth + 1, scope, insideHelper)),
          )
        );
      case "ObjectExpression":
        return (
          Array.isArray(node.properties) &&
          node.properties.every((prop) => {
            if (
              !isObject(prop) ||
              prop.type !== "Property" ||
              prop.kind !== "init" ||
              prop.method === true ||
              prop.computed === true ||
              !isObject(prop.key)
            )
              return false;
            const keyName =
              prop.key.type === "Identifier" &&
              typeof prop.key.name === "string"
                ? prop.key.name
                : prop.key.type === "Literal" &&
                    (typeof prop.key.value === "string" ||
                      typeof prop.key.value === "number")
                  ? String(prop.key.value)
                  : undefined;
            if (keyName === undefined || loggingSurfaceBannedProps.has(keyName))
              return false;
            return checkExpr(prop.value, depth + 1, scope, insideHelper);
          })
        );
      case "MemberExpression":
        if (!checkExpr(node.object, depth + 1, scope, insideHelper))
          return false;
        if (!isObject(node.property)) return false;
        if (node.computed === true) {
          return (
            node.property.type === "Literal" &&
            typeof node.property.value === "number" &&
            Number.isInteger(node.property.value) &&
            node.property.value >= 0
          );
        }
        return (
          node.property.type === "Identifier" &&
          typeof node.property.name === "string" &&
          !loggingSurfaceBannedProps.has(node.property.name)
        );
      case "ChainExpression":
      case "ParenthesizedExpression":
        return checkExpr(node.expression, depth + 1, scope, insideHelper);
      case "BinaryExpression":
      case "LogicalExpression":
        return (
          checkExpr(node.left, depth + 1, scope, insideHelper) &&
          checkExpr(node.right, depth + 1, scope, insideHelper)
        );
      case "UnaryExpression":
        return (
          typeof node.operator === "string" &&
          allowedUnaryOperators.has(node.operator) &&
          checkExpr(node.argument, depth + 1, scope, insideHelper)
        );
      case "ConditionalExpression":
        return (
          checkExpr(node.test, depth + 1, scope, insideHelper) &&
          checkExpr(node.consequent, depth + 1, scope, insideHelper) &&
          checkExpr(node.alternate, depth + 1, scope, insideHelper)
        );
      case "AssignmentExpression":
        return (
          typeof node.operator === "string" &&
          allowedAssignOperators.has(node.operator) &&
          isObject(node.left) &&
          node.left.type === "Identifier" &&
          typeof node.left.name === "string" &&
          scope.mutable.has(node.left.name) &&
          checkExpr(node.right, depth + 1, scope, insideHelper)
        );
      case "UpdateExpression":
        return (
          isObject(node.argument) &&
          node.argument.type === "Identifier" &&
          typeof node.argument.name === "string" &&
          scope.mutable.has(node.argument.name)
        );
      case "NewExpression":
        return (
          isObject(node.callee) &&
          node.callee.type === "Identifier" &&
          node.callee.name === "Date" &&
          !scope.names.has("Date") &&
          Array.isArray(node.arguments) &&
          node.arguments.length === 0
        );
      case "CallExpression":
        return checkCall(node, depth + 1, scope, insideHelper);
      default:
        return false;
    }
  };

  const checkStmt = (
    node: unknown,
    depth: number,
    scope: ScopeState,
    insideHelper: boolean,
  ): boolean => {
    if (
      depth > maxDepth ||
      ++visited > maxAstNodes ||
      !isObject(node) ||
      typeof node.type !== "string"
    )
      return false;
    if (!allowedStatements.has(node.type)) return false;
    switch (node.type) {
      case "Program":
      case "BlockStatement": {
        if (!Array.isArray(node.body)) return false;
        const blockScope = cloneScope(scope);
        for (const stmt of node.body) {
          if (!checkStmt(stmt, depth + 1, blockScope, insideHelper))
            return false;
        }
        return true;
      }
      case "EmptyStatement":
        return true;
      case "VariableDeclaration": {
        if (
          (node.kind !== "const" && node.kind !== "let") ||
          !Array.isArray(node.declarations)
        )
          return false;
        for (const decl of node.declarations) {
          if (!isObject(decl) || decl.type !== "VariableDeclarator")
            return false;
          const boundNames = new Set<string>();
          if (!collectPatternNames(decl.id, boundNames, depth + 1))
            return false;
          const helperName =
            node.kind === "const" &&
            !insideHelper &&
            isObject(decl.id) &&
            decl.id.type === "Identifier" &&
            typeof decl.id.name === "string" &&
            isObject(decl.init) &&
            (decl.init.type === "ArrowFunctionExpression" ||
              decl.init.type === "FunctionExpression")
              ? decl.id.name
              : undefined;
          if (helperName !== undefined) {
            if (!checkCallback(decl.init, depth + 1, scope, true)) return false;
            scope.names.add(helperName);
            scope.mutable.delete(helperName);
            scope.helpers.add(helperName);
          } else {
            if (
              decl.init != null &&
              !checkExpr(decl.init, depth + 1, scope, insideHelper)
            )
              return false;
            for (const name of boundNames) {
              scope.names.add(name);
              scope.helpers.delete(name);
              if (node.kind === "let") scope.mutable.add(name);
              else scope.mutable.delete(name);
            }
          }
        }
        return true;
      }
      case "IfStatement":
        return (
          checkExpr(node.test, depth + 1, scope, insideHelper) &&
          checkStmt(node.consequent, depth + 1, scope, insideHelper) &&
          (node.alternate == null ||
            checkStmt(node.alternate, depth + 1, scope, insideHelper))
        );
      case "ReturnStatement":
        return (
          node.argument == null ||
          checkExpr(node.argument, depth + 1, scope, insideHelper)
        );
      case "ExpressionStatement":
        return checkExpr(node.expression, depth + 1, scope, insideHelper);
      default:
        return false;
    }
  };

  return checkStmt(
    ast,
    0,
    { names: new Set(), mutable: new Set(), helpers: new Set() },
    false,
  );
}
