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

  const checkBindingPattern = (
    pattern: unknown,
    depth: number,
    allowObjectAndArray: boolean,
  ): boolean => {
    if (!budget(depth) || !isObject(pattern)) return false;
    if (pattern.type === "Identifier") {
      return (
        typeof pattern.name === "string" &&
        !bannedIdentifiers.has(pattern.name) &&
        !reservedGlobals.has(pattern.name)
      );
    }
    if (!allowObjectAndArray) return false;
    if (pattern.type === "ObjectPattern" && Array.isArray(pattern.properties)) {
      return pattern.properties.every(
        (prop) =>
          isObject(prop) &&
          prop.type === "Property" &&
          prop.kind === "init" &&
          prop.computed !== true &&
          isObject(prop.key) &&
          ((prop.key.type === "Identifier" &&
            typeof prop.key.name === "string" &&
            !bannedPropertyNames.has(prop.key.name)) ||
            (prop.key.type === "Literal" &&
              (typeof prop.key.value === "string" ||
                typeof prop.key.value === "number") &&
              !bannedPropertyNames.has(String(prop.key.value)))) &&
          checkBindingPattern(prop.value, depth + 1, true),
      );
    }
    if (pattern.type === "ArrayPattern" && Array.isArray(pattern.elements)) {
      return pattern.elements.every(
        (element) =>
          element === null || checkBindingPattern(element, depth + 1, true),
      );
    }
    return false;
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
      !checkBindingPattern(fn.id, depth + 1, false)
    )
      return false;
    if (
      !fn.params.every((param) => checkBindingPattern(param, depth + 1, true))
    )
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
          typeof node.name === "string" && !bannedIdentifiers.has(node.name)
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
        if (["unknown", "nullish"].includes(proofs.fact(node.object).kind))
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
          checkBindingPattern(node.left, depth + 1, false) &&
          checkExpression(node.right, depth + 1)
        );
      case "UpdateExpression":
        return (
          isObject(node.argument) &&
          node.argument.type === "Identifier" &&
          checkBindingPattern(node.argument, depth + 1, false)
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
          checkBindingPattern(node.id, depth + 1, true) &&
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
