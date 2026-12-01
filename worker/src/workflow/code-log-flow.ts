import type { AbstractValue } from "./value-flow.js";
import type { BoundedCodeHost } from "./bounded-code.js";

type Ast = Record<string, unknown>;
const object = (value: unknown): value is Ast =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const methods = new Set([
  "log",
  "info",
  "warn",
  "error",
  "debug",
  "table",
  "dir",
]);
const marker = (value: AbstractValue): Ast => ({ type: "BoundedValue", value });
const keyOf = (ast: Ast): string | undefined => {
  if (!object(ast.property)) return;
  const key = ast.computed ? ast.property.value : ast.property.name;
  return typeof key === "string" || typeof key === "number"
    ? String(key)
    : undefined;
};

interface Callable {
  fn: Ast;
  closure: Env;
}
interface Value {
  data: AbstractValue;
  console?: "object" | "method" | "both";
  functions?: Callable[];
  properties?: Map<string, Value>;
  unresolvedCallable?: true;
  receiverData?: AbstractValue;
}
type Env = Map<string, Value>[];
export interface CodeLogResult {
  arguments: AbstractValue[];
  diagnostics: string[];
}

/** Bounded static effect analysis. It never executes code or certifies its output. */
export function analyzeCodeLogs(
  program: Ast,
  host: BoundedCodeHost,
): CodeLogResult {
  const result: CodeLogResult = { arguments: [], diagnostics: [] };
  const note = (code: string): void => {
    if (!result.diagnostics.includes(code)) result.diagnostics.push(code);
  };
  // Values can share subtrees, but the common evaluator clones markers. Bound
  // the expanded shape before feeding another constructed value into it.
  const baseHost = host;
  let shapeWork = 0;
  const boundedShape = (value: AbstractValue): AbstractValue => {
    let nodes = 0;
    const fits = (current: AbstractValue, depth: number): boolean => {
      if (++nodes > 512 || ++shapeWork > 16384 || depth > 32) return false;
      return [
        ...Object.values(current.fields ?? {}),
        ...(current.projectionAlternatives ?? []),
        ...(current.projectionDependencies ?? []),
        ...(current.representativeElement
          ? [current.representativeElement]
          : []),
      ].every((child) => fits(child, depth + 1));
    };
    if (fits(value, 0)) return value;
    note("code_log_value_shape_limit");
    return baseHost.unknown("code_log_value_shape_limit", [value]);
  };
  host = {
    ...baseHost,
    evaluate: (ast) => boundedShape(baseHost.evaluate(ast)),
    union: (values) => boundedShape(baseHost.union(values)),
    project: (value, path) => boundedShape(baseHost.project(value, path)),
  };
  const unknown = (values: Value[] = []): Value => ({
    unresolvedCallable: true,
    data: host.unknown(
      "code_logging_scope_unresolved",
      values.map((v) => v.data),
    ),
  });
  const literal = (value: unknown): Value => ({ data: host.literal(value) });
  let steps = 0;
  const budget = (): boolean => {
    if (++steps <= 4096) return true;
    note("code_log_transfer_limit");
    return false;
  };
  const lookup = (env: Env, name: string): Value | undefined => {
    for (let i = env.length - 1; i >= 0; i--) {
      const value = env[i]!.get(name);
      if (value) return value;
    }
    return;
  };
  const bindNames = (
    pattern: unknown,
    target: Map<string, Value>,
    overwrite = true,
  ): void => {
    if (!object(pattern)) return;
    if (pattern.type === "Identifier" && typeof pattern.name === "string") {
      if (overwrite || !target.has(pattern.name))
        target.set(pattern.name, unknown());
    } else if (
      pattern.type === "ObjectPattern" &&
      Array.isArray(pattern.properties)
    ) {
      for (const p of pattern.properties)
        if (object(p))
          bindNames(
            p.type === "RestElement" ? p.argument : p.value,
            target,
            overwrite,
          );
    } else if (
      pattern.type === "ArrayPattern" &&
      Array.isArray(pattern.elements)
    ) {
      for (const p of pattern.elements) bindNames(p, target, overwrite);
    } else if (pattern.type === "AssignmentPattern")
      bindNames(pattern.left, target, overwrite);
    else if (pattern.type === "RestElement")
      bindNames(pattern.argument, target, overwrite);
  };
  // Block lexicals shadow from block entry; var is hoisted into the function.
  const declarations = (
    body: unknown[],
    scope: Map<string, Value>,
    vars?: Map<string, Value>,
    closure: Env = [scope],
  ): void => {
    const pending = [...body];
    let count = 0;
    while (pending.length && count++ < 2048) {
      const item = pending.shift();
      if (!object(item)) continue;
      if (item.type === "VariableDeclaration") {
        if (Array.isArray(item.declarations) && (vars || body.includes(item)))
          for (const d of item.declarations)
            if (object(d)) {
              if (item.kind === "var" && vars) bindNames(d.id, vars, false);
              else if (item.kind !== "var" && body.includes(item))
                bindNames(d.id, scope);
            }
      }
      if (
        ["FunctionDeclaration", "ClassDeclaration"].includes(String(item.type))
      ) {
        if (body.includes(item)) {
          bindNames(item.id, scope);
          if (item.type === "FunctionDeclaration" && object(item.id))
            scope.set(String(item.id.name), {
              ...unknown(),
              unresolvedCallable: undefined,
              functions: [{ fn: item, closure }],
            });
        }
        continue;
      }
      if (
        [
          "FunctionExpression",
          "ArrowFunctionExpression",
          "ClassExpression",
        ].includes(String(item.type))
      )
        continue;
      if (vars)
        for (const child of Object.values(item)) {
          if (Array.isArray(child)) pending.push(...child);
          else if (object(child)) pending.push(child);
        }
    }
    if (pending.length) note("code_log_ast_limit");
  };
  const assign = (name: string, value: Value, env: Env): void => {
    for (let i = env.length - 1; i >= 0; i--)
      if (env[i]!.has(name)) {
        env[i]!.set(name, value);
        return;
      }
    env[0]!.set(name, value);
  };
  const origins = new WeakMap<Map<string, Value>, Map<string, Value>>();
  const origin = (scope: Map<string, Value>): Map<string, Value> =>
    origins.get(scope) ?? scope;
  const clone = (env: Env): Env =>
    env.map((scope) => {
      const copy = new Map(scope);
      origins.set(copy, origin(scope));
      return copy;
    });
  const identities = new WeakMap<Value, number>();
  let nextIdentity = 0;
  const identity = (value: Value): number => {
    let id = identities.get(value);
    if (id === undefined) identities.set(value, (id = nextIdentity++));
    return id;
  };
  const joinValue = (
    values: Value[],
    depth = 0,
    memo = new Map<string, Value>(),
  ): Value => {
    const first = values[0]!;
    if (values.every((v) => v === first)) return first;
    const key = depth + ":" + values.map(identity).join(",");
    const cached = memo.get(key);
    if (cached) return cached;
    if (!budget()) return unknown(values);
    const functions = [...new Set(values.flatMap((v) => v.functions ?? []))];
    if (functions.length > 8) note("code_log_call_unresolved");
    const consoleMethod = values.some(
      (v) => v.console === "method" || v.console === "both",
    );
    const consoleObject = values.some(
      (v) => v.console === "object" || v.console === "both",
    );
    const joined: Value = {
      data: host.union(values.map((v) => v.data)),
      console:
        consoleMethod && consoleObject
          ? "both"
          : consoleMethod
            ? "method"
            : consoleObject
              ? "object"
              : undefined,
      functions: functions.slice(0, 8),
      unresolvedCallable: values.some((v) => v.unresolvedCallable)
        ? true
        : undefined,
    };
    memo.set(key, joined);
    if (depth < 8 && values.some((v) => v.properties)) {
      const keys = [
        ...new Set(values.flatMap((v) => [...(v.properties?.keys() ?? [])])),
      ];
      if (keys.length <= 128)
        joined.properties = new Map(
          keys.map((key) => [
            key,
            joinValue(
              values.map((v) => v.properties?.get(key) ?? unknown()),
              depth + 1,
              memo,
            ),
          ]),
        );
      else note("code_logging_scope_unresolved");
    } else if (values.some((v) => v.properties))
      note("code_logging_scope_unresolved");
    return joined;
  };
  const merge = (env: Env, branches: Env[]): void => {
    for (let i = 0; i < env.length; i++)
      for (const name of env[i]!.keys()) {
        const values = branches.map(
          (branch) => branch[i]?.get(name) ?? unknown(),
        );
        env[i]!.set(name, joinValue(values));
      }
  };
  const propertyValue = (value: Value, key: string): Value => {
    const selected = value.properties?.get(key);
    if (
      (value.console === "object" || value.console === "both") &&
      methods.has(key)
    ) {
      const global: Value = { ...literal(undefined), console: "method" };
      return selected ? joinValue([selected, global]) : global;
    }
    const projected = host.project(value.data, [key]);
    return selected
      ? { ...selected, data: host.union([selected.data, projected]) }
      : { data: projected, unresolvedCallable: true };
  };
  const declarePattern = (
    pattern: unknown,
    value: Value,
    env: Env,
    scope: Map<string, Value>,
  ): void => {
    if (!object(pattern)) return;
    if (pattern.type === "Identifier" && typeof pattern.name === "string")
      scope.set(pattern.name, value);
    else if (
      pattern.type === "ObjectPattern" &&
      Array.isArray(pattern.properties)
    ) {
      for (const p of pattern.properties) {
        if (!object(p)) continue;
        if (p.type === "RestElement") {
          declarePattern(p.argument, unknown([value]), env, scope);
          continue;
        }
        if (p.computed) expr(p.key, env);
        const key = object(p.key)
          ? p.computed
            ? p.key.value
            : (p.key.name ?? p.key.value)
          : undefined;
        if (typeof key === "string")
          declarePattern(p.value, propertyValue(value, key), env, scope);
        else {
          note("code_logging_scope_unresolved");
          declarePattern(p.value, unknown([value]), env, scope);
        }
      }
    } else if (
      pattern.type === "ArrayPattern" &&
      Array.isArray(pattern.elements)
    ) {
      pattern.elements.forEach((p, i) =>
        declarePattern(
          p,
          {
            data: host.project(value.data, [String(i)]),
            unresolvedCallable: true,
          },
          env,
          scope,
        ),
      );
    } else if (pattern.type === "AssignmentPattern") {
      const fallback = clone(env);
      const defaultValue = expr(pattern.right, fallback);
      merge(env, [env, fallback]);
      declarePattern(
        pattern.left,
        joinValue([value, defaultValue]),
        env,
        scope,
      );
    } else {
      note("code_logging_scope_unresolved");
      bindNames(pattern, scope);
    }
  };
  const assignPattern = (pattern: unknown, value: Value, env: Env): void => {
    const bindings = new Map<string, Value>();
    declarePattern(pattern, value, env, bindings);
    for (const [name, binding] of bindings) assign(name, binding, env);
  };
  const callFunction = (
    callable: Callable,
    args: Value[],
    env: Env,
    depth: number,
  ): Value => {
    const fn = callable.fn;
    if (
      activeFunctions.size >= 6 ||
      activeFunctions.has(fn) ||
      depth > 6 ||
      !Array.isArray(fn.params) ||
      !object(fn.body)
    ) {
      note("code_log_call_unresolved");
      return unknown(args);
    }
    // Captured mutable environments are conservatively read at this call. No
    // runtime closure identity, callback scheduling or recursion is certified.
    const captured = callable.closure.map(
      (scope) =>
        env.find((current) => origin(current) === origin(scope)) ?? scope,
    );
    const child = clone(captured);
    const local = new Map<string, Value>();
    child.push(local);
    if (object(fn.id)) bindNames(fn.id, local);
    const body =
      fn.body.type === "BlockStatement" && Array.isArray(fn.body.body)
        ? fn.body.body
        : [{ type: "ReturnStatement", argument: fn.body }];
    const returns: Value[] = [];
    activeFunctions.add(fn);
    try {
      fn.params.forEach((p, i) =>
        declarePattern(p, args[i] ?? literal(undefined), child, local),
      );
      declarations(body, local, local, child);
      walk(body, child, depth + 1, returns);
    } finally {
      activeFunctions.delete(fn);
    }
    // A helper can mutate captured values. Preserve those possible effects in
    // the caller, never treat the body as a pure/side-effect-free function.
    for (let i = 0; i < captured.length; i++) {
      const caller = env.findIndex(
        (scope) => origin(scope) === origin(captured[i]!),
      );
      if (caller < 0) continue;
      for (const [name, before] of env[caller]!) {
        const after = child[i]?.get(name);
        if (after && after !== before)
          env[caller]!.set(name, joinValue([before, after]));
      }
    }
    return returns.length ? joinValue(returns) : literal(undefined);
  };
  const activeFunctions = new Set<Ast>();
  const expr = (ast: unknown, env: Env, depth = 0): Value => {
    if (!object(ast) || !budget() || depth > 32) {
      note("code_logging_scope_unresolved");
      return unknown();
    }
    if (ast.type === "Identifier" && typeof ast.name === "string") {
      const local = lookup(env, ast.name);
      if (local) return local;
      if (ast.name === "console")
        return { ...literal(undefined), console: "object" };
      return { data: host.evaluate(ast), unresolvedCallable: true };
    }
    if (
      ["FunctionExpression", "ArrowFunctionExpression"].includes(
        String(ast.type),
      )
    )
      return {
        ...unknown(),
        unresolvedCallable: undefined,
        functions: [{ fn: ast, closure: [...env] }],
      };
    if (ast.type === "ChainExpression")
      return expr(ast.expression, env, depth + 1);
    if (ast.type === "MemberExpression" && object(ast.object)) {
      let root = ast;
      let direct = true;
      while (object(root.object) || object(root.callee)) {
        if (
          root.type === "CallExpression" &&
          Array.isArray(root.arguments) &&
          root.arguments.some((arg) => !object(arg) || arg.type !== "Literal")
        )
          direct = false;
        if (
          root.type === "MemberExpression" &&
          root.computed &&
          (!object(root.property) || root.property.type !== "Literal")
        )
          direct = false;
        root = (object(root.object) ? root.object : root.callee) as Ast;
      }
      if (
        direct &&
        root.type === "Identifier" &&
        ["$json", "$input", "$node", "$", "$env", "$credentials"].includes(
          String(root.name),
        ) &&
        !lookup(env, String(root.name))
      )
        return { data: host.evaluate(ast) };
      const receiver = expr(ast.object, env, depth + 1);
      const key = keyOf(ast);
      if (key !== undefined) {
        if (
          ((receiver.console === "object" || receiver.console === "both") &&
            methods.has(key)) ||
          receiver.properties?.has(key)
        )
          return {
            ...propertyValue(receiver, key),
            receiverData: receiver.data,
          };
        if (
          ast.object.type === "Identifier" &&
          ast.object.name === "globalThis" &&
          !lookup(env, "globalThis") &&
          key === "console"
        )
          return { ...literal(undefined), console: "object" };
      }
      const property =
        ast.computed && key === undefined
          ? marker(expr(ast.property, env, depth + 1).data)
          : ast.property;
      return {
        receiverData: receiver.data,
        unresolvedCallable: true,
        data: host.evaluate({
          ...ast,
          object: marker(receiver.data),
          property,
        }),
      };
    }
    if (ast.type === "ObjectExpression" && Array.isArray(ast.properties)) {
      const properties = new Map<string, Value>();
      const rebuilt = ast.properties.map((p) => {
        if (!object(p)) return p;
        if (p.type === "SpreadElement") {
          properties.clear();
          return {
            ...p,
            argument: marker(expr(p.argument, env, depth + 1).data),
          };
        }
        if (p.computed) expr(p.key, env, depth + 1);
        const value = expr(p.value, env, depth + 1);
        const key = object(p.key)
          ? p.computed
            ? p.key.value
            : (p.key.name ?? p.key.value)
          : undefined;
        if (typeof key === "string") properties.set(key, value);
        else properties.clear();
        return { ...p, value: marker(value.data) };
      });
      return {
        data: host.evaluate({ ...ast, properties: rebuilt }),
        properties,
      };
    }
    if (ast.type === "AssignmentExpression" && object(ast.left)) {
      // Evaluating a computed reference can itself log or assign locals. The
      // write remains conservative, but those effects precede the RHS.
      const receiver = object(ast.left.object)
        ? expr(ast.left.object, env, depth + 1)
        : undefined;
      const keyValue = ast.left.computed
        ? expr(ast.left.property, env, depth + 1)
        : undefined;
      const key = keyOf(ast.left);
      const before = receiver
        ? key !== undefined
          ? propertyValue(receiver, key)
          : unknown([receiver, ...(keyValue ? [keyValue] : [])])
        : ast.left.type === "Identifier"
          ? (lookup(env, String(ast.left.name)) ?? unknown())
          : unknown();
      let value = expr(ast.right, env, depth + 1);
      if (ast.operator !== "=")
        value = {
          data: host.union([before.data, value.data]),
        };
      if (ast.left.type === "Identifier" && typeof ast.left.name === "string")
        assign(ast.left.name, value, env);
      else {
        note("code_log_alias_mutation_unresolved");
        if (receiver?.properties && keyOf(ast.left) !== undefined)
          receiver.properties.set(
            keyOf(ast.left)!,
            joinValue([
              receiver.properties.get(keyOf(ast.left)!) ?? unknown(),
              { ...value, properties: undefined },
            ]),
          );
      }
      return value;
    }
    if (
      (ast.type === "CallExpression" || ast.type === "NewExpression") &&
      Array.isArray(ast.arguments)
    ) {
      if (ast.type === "NewExpression") note("code_log_call_unresolved");
      const callee = expr(ast.callee, env, depth + 1);
      const args = ast.arguments.map((a) =>
        expr(
          object(a) && a.type === "SpreadElement" ? a.argument : a,
          env,
          depth + 1,
        ),
      );
      const returns: Value[] = [];
      if (callee.console === "method" || callee.console === "both") {
        for (const arg of args) {
          if (result.arguments.length < 128) result.arguments.push(arg.data);
          else note("log_argument_limit");
        }
        returns.push(literal(undefined));
      }
      if (callee.functions?.length) {
        const branches = callee.functions.map((fn) => {
          const branch = clone(env);
          returns.push(callFunction(fn, args, branch, depth + 1));
          return branch;
        });
        merge(env, [env, ...branches]);
      }
      if (returns.length) {
        // A modeled callable can share a branch with an unresolved one. Keep
        // that gap even though the modeled alternative produced an effect.
        if (callee.unresolvedCallable) {
          note("code_log_call_unresolved");
        }
        return joinValue(returns);
      }
      // Preserve n8n/JSON/string built-in semantics using the common evaluator.
      const original = object(ast.callee) ? ast.callee : {};
      let rebuilt = original;
      if (original.type === "MemberExpression" && object(original.object)) {
        const owner = original.object;
        if (!(
          owner.type === "Identifier" &&
          ["$input", "JSON", "Math", "Date", "Number"].includes(
            String(owner.name),
          ) &&
          !lookup(env, String(owner.name))
        ))
          rebuilt = {
            ...original,
            object: marker(callee.receiverData ?? host.evaluate(owner)),
          };
      } else if (
        original.type === "Identifier" &&
        lookup(env, String(original.name))
      )
        rebuilt = marker(callee.data);
      const data = host.evaluate({
        ...ast,
        callee: rebuilt,
        arguments: args.map((v) => marker(v.data)),
      });
      for (const code of data.diagnosticCodes) note(code);
      if (data.diagnosticCodes.includes("expression_semantics_unsupported"))
        note("code_log_call_unresolved");
      // Unknown callback scheduling retains possible log effects with unknown
      // callback arguments. It is a static candidate, not an observed call.
      for (const arg of args)
        for (const fn of arg.functions ?? []) {
          note("code_log_call_unresolved");
          callFunction(fn, [unknown(args)], env, depth + 1);
        }
      if (
        object(original.object) &&
        keyOf(original) &&
        methods.has(keyOf(original)!)
      )
        note("code_log_call_unresolved");
      return { data, unresolvedCallable: true };
    }
    if (ast.type === "ConditionalExpression") {
      const condition = expr(ast.test, env, depth + 1);
      const yes = clone(env),
        no = clone(env);
      const values = [
        expr(ast.consequent, yes, depth + 1),
        expr(ast.alternate, no, depth + 1),
      ];
      merge(env, [yes, no]);
      return {
        ...joinValue(values),
        data: host.evaluate({
          ...ast,
          test: marker(condition.data),
          consequent: marker(values[0]!.data),
          alternate: marker(values[1]!.data),
        }),
      };
    }
    if (ast.type === "LogicalExpression") {
      const left = expr(ast.left, env, depth + 1),
        branch = clone(env);
      const right = expr(ast.right, branch, depth + 1);
      merge(env, [env, branch]);
      return joinValue([left, right]);
    }
    if (ast.type === "SequenceExpression" && Array.isArray(ast.expressions)) {
      let value = literal(undefined);
      for (const expression of ast.expressions)
        value = expr(expression, env, depth + 1);
      return value;
    }
    const rebuilt = { ...ast };
    for (const field of [
      "left",
      "right",
      "argument",
      "tag",
      "quasi",
      "expressions",
      "elements",
    ]) {
      const value = ast[field];
      if (Array.isArray(value))
        rebuilt[field] = value.map((v) =>
          object(v) ? marker(expr(v, env, depth + 1).data) : v,
        );
      else if (object(value))
        rebuilt[field] = marker(expr(value, env, depth + 1).data);
    }
    return { data: host.evaluate(rebuilt), unresolvedCallable: true };
  };
  const walk = (
    body: unknown[],
    env: Env,
    depth = 0,
    returns: Value[] = [],
  ): boolean => {
    if (depth > 16) {
      note("code_log_scope_limit");
      return false;
    }
    for (const item of body) {
      if (!object(item) || !budget()) return false;
      if (item.type === "BlockStatement" && Array.isArray(item.body)) {
        const local = new Map<string, Value>();
        declarations(item.body, local, undefined, [...env, local]);
        env.push(local);
        const stop = walk(item.body, env, depth + 1, returns);
        env.pop();
        if (stop) return true;
      } else if (
        item.type === "VariableDeclaration" &&
        Array.isArray(item.declarations)
      ) {
        for (const d of item.declarations)
          if (object(d)) {
            if (item.kind === "var" && !object(d.init)) continue;
            const value = object(d.init)
              ? expr(d.init, env)
              : literal(undefined);
            if (item.kind === "var") assignPattern(d.id, value, env);
            else declarePattern(d.id, value, env, env.at(-1)!);
          }
      } else if (item.type === "ExpressionStatement")
        expr(item.expression, env);
      else if (item.type === "LabeledStatement") {
        note("code_logging_scope_unresolved");
        walk([item.body], env, depth + 1, returns);
      } else if (
        item.type === "ReturnStatement" ||
        item.type === "ThrowStatement"
      ) {
        returns.push(
          object(item.argument) ? expr(item.argument, env) : literal(undefined),
        );
        return true;
      } else if (item.type === "IfStatement") {
        expr(item.test, env);
        const yes = clone(env),
          no = clone(env);
        const yesStop = walk([item.consequent], yes, depth + 1, returns);
        const noStop = object(item.alternate)
          ? walk([item.alternate], no, depth + 1, returns)
          : false;
        merge(env, [yes, no]);
        if (yesStop && noStop) return true;
      } else if (
        [
          "ForStatement",
          "ForOfStatement",
          "ForInStatement",
          "WhileStatement",
          "DoWhileStatement",
        ].includes(String(item.type))
      ) {
        note("code_log_loop_summary");
        const local = new Map<string, Value>();
        env.push(local);
        if (object(item.init)) {
          if (item.init.type === "VariableDeclaration") {
            declarations([item.init], local);
            walk([item.init], env, depth + 1);
          } else expr(item.init, env);
        }
        const before = clone(env);
        if (
          object(item.left) &&
          item.left.type === "VariableDeclaration" &&
          Array.isArray(item.left.declarations)
        )
          for (const d of item.left.declarations)
            if (object(d))
              if (item.left.kind === "var")
                assignPattern(d.id, unknown([expr(item.right, env)]), env);
              else
                declarePattern(
                  d.id,
                  unknown([expr(item.right, env)]),
                  env,
                  local,
                );
        // Iterate information flow, then widen written values. No iteration
        // count or termination claim is made; the zero-iteration path remains.
        const changed = new Set<string>();
        for (let iteration = 0; iteration < 4 && steps <= 4096; iteration++) {
          expr(item.test, env);
          const prior = clone(env);
          walk([item.body], env, depth + 1, returns);
          if (object(item.update)) expr(item.update, env);
          for (let i = 0; i < env.length; i++)
            for (const [name, value] of env[i]!)
              if (value.data.valueId !== prior[i]?.get(name)?.data.valueId)
                changed.add(i + ":" + name);
          merge(env, [before, env]);
        }
        const carried = env.flatMap((scope) => [...scope.values()]);
        for (const key of changed) {
          const colon = key.indexOf(":"),
            i = Number(key.slice(0, colon)),
            name = key.slice(colon + 1);
          const value = env[i]?.get(name);
          if (value)
            env[i]?.set(name, { ...value, data: unknown(carried).data });
        }
        env.pop();
      } else if (item.type === "TryStatement") {
        const normal = clone(env),
          failed = clone(env);
        walk([item.block], normal, depth + 1, returns);
        if (object(item.handler)) {
          const local = new Map<string, Value>();
          bindNames(item.handler.param, local);
          failed.push(local);
          walk([item.handler.body], failed, depth + 1, returns);
          failed.pop();
        }
        merge(env, [normal, failed]);
        if (object(item.finalizer))
          walk([item.finalizer], env, depth + 1, returns);
        note("code_log_call_unresolved");
      } else if (item.type === "SwitchStatement" && Array.isArray(item.cases)) {
        expr(item.discriminant, env);
        const local = new Map<string, Value>();
        const cases = item.cases.filter(object);
        declarations(
          cases.flatMap((c) =>
            Array.isArray(c.consequent) ? c.consequent : [],
          ),
          local,
          undefined,
          [...env, local],
        );
        env.push(local);
        const paths = [clone(env)];
        for (let start = 0; start < cases.length && steps <= 4096; start++) {
          const path = clone(env);
          for (const branch of cases.slice(start)) {
            expr(branch.test, path);
            if (
              Array.isArray(branch.consequent) &&
              walk(branch.consequent, path, depth + 1, returns)
            )
              break;
          }
          paths.push(path);
        }
        merge(env, paths);
        env.pop();
        note("code_log_call_unresolved");
      } else if (
        item.type === "BreakStatement" ||
        item.type === "ContinueStatement"
      )
        return true;
      else if (
        !["FunctionDeclaration", "EmptyStatement"].includes(String(item.type))
      ) {
        note("code_logging_scope_unresolved");
      }
    }
    return false;
  };
  const top = new Map<string, Value>();
  if (!Array.isArray(program.body))
    return { arguments: [], diagnostics: ["code_logging_scope_unresolved"] };
  declarations(program.body, top, top);
  walk(program.body, [top]);
  return result;
}
