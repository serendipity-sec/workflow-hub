import type { AbstractValue } from "./value-flow.js";
import type { BoundedCodeHost } from "./bounded-code.js";
import {
  hasNoLoggingSurface,
  screenCodeEffects,
} from "./code-effect-screen.js";
import {
  candidateWrite,
  candidateWritesAt,
  mapCandidateWrites,
  maskCandidateWrites,
  remapArrayWriteKeys,
  type CandidateWrite,
} from "./code-write-partitions.js";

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
interface Accessor {
  get?: Callable[];
  set?: Callable[];
  // A joined branch can have no own descriptor at this key. Unlike a
  // getter-only descriptor, that branch permits an ordinary assignment.
  mayBeAbsent?: boolean;
  // A present setter-only descriptor reads undefined; this differs from an
  // absent descriptor, which additionally permits ordinary writes.
  mayReadUndefined?: boolean;
  mayHaveData?: boolean;
}
interface Value {
  data: AbstractValue;
  console?: "object" | "method" | "both";
  functions?: Callable[];
  possibleNoncallable?: boolean;
  propertyOrder?: string[];
  properties?: Map<string, Value>;
  unresolvedCallable?: true;
  receiverData?: AbstractValue;
  receiver?: Value;
  elements?: Value[];
  arrayExtentUncertain?: true;
  argumentTail?: true;
  argumentMaybe?: true;
  definedness?: "defined" | "undefined" | "unknown";
  // Runtime truthiness is independent of placeholder AbstractValue data used
  // for modeled functions, console objects, iterators and async values.
  truthiness?: boolean;
  accessors?: Map<string, Accessor>;
  unknownWrites?: CandidateWrite<Value>[];
  excludedUnknownKeys?: Set<string>;
  // Enumerable property names are output by aggregate serialization but are
  // not property values (and cannot make an existing value undefined).
  keyData?: AbstractValue;
  completeProperties?: boolean;
  descriptorsUnresolved?: true;
  heapIds?: number[];
  heapRevision?: number;
  nonHeapAlternatives?: Value[];
  generatorInputs?: Value[];
  generatorResume?: Value[];
  // Known evaluated rejection values, separate from synchronous completions.
  asyncRejections?: Value[];
  // A shape cutoff retains the bounded candidate graph so later writes can
  // refresh its summary without expanding the deferred shape.
  candidateInputs?: Value[];
}
type Env = Map<string, Value>[];
type AbruptKind = "return" | "throw" | "break" | "continue";
type AbruptCompletion = { kind: AbruptKind; value: Value; env: Env };
export interface CodeLogResult {
  arguments: AbstractValue[];
  throws?: AbstractValue[];
  diagnostics: string[];
}

/** Bounded static effect analysis. It never executes code or certifies its output. */
export function analyzeCodeLogs(
  program: Ast,
  host: BoundedCodeHost,
): CodeLogResult {
  const result: CodeLogResult = { arguments: [], throws: [], diagnostics: [] };
  const note = (code: string): void => {
    if (!result.diagnostics.includes(code)) result.diagnostics.push(code);
  };
  // Values can share subtrees, but the common evaluator clones markers. Bound
  // the expanded shape before feeding another constructed value into it.
  const baseHost = host;
  const metadata = (value: AbstractValue): AbstractValue => ({
    ...value,
    fields: undefined,
    representativeElement: undefined,
    projectionAlternatives: undefined,
    projectionDependencies: undefined,
  });
  // A bounded, shape-free summary of facts already observed in this Code node.
  // It is never used on a precise path, only when candidate reachability ends
  // with pending nodes. Such widening cannot prove exact transfer/Guard scope.
  const observedFacts = new Map<string, AbstractValue>();
  const rememberFacts = (value: AbstractValue): AbstractValue => {
    if (
      value.origins.length &&
      (value.origins.some((origin) => origin.kind !== "literal") ||
        value.sensitivityClasses.some(
          (kind) => kind === "secret_candidate" || kind === "pii_candidate",
        ))
    ) {
      const key = value.sensitivityClasses.includes("secret_candidate")
        ? "secret_candidate"
        : value.sensitivityClasses.includes("pii_candidate")
          ? "pii_candidate"
          : "unknown";
      const previous = observedFacts.get(key);
      const next = metadata(value);
      observedFacts.set(
        key,
        metadata(previous ? baseHost.union([next, previous]) : next),
      );
    }
    return value;
  };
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
    evaluate: (ast) => boundedShape(rememberFacts(baseHost.evaluate(ast))),
    union: (values) => boundedShape(baseHost.union(values)),
    project: (value, path) =>
      boundedShape(rememberFacts(baseHost.project(value, path))),
  };
  const unknown = (values: Value[] = [], env?: Env): Value => ({
    unresolvedCallable: true,
    data: host.unknown(
      "code_logging_scope_unresolved",
      candidateData(
        values,
        env ? (value) => currentRoot(value, env) : undefined,
      ),
    ),
  });
  const candidateData = (
    values: Value[],
    resolve: (value: Value) => Value = (value) => value,
  ): AbstractValue[] => {
    // Complete local maps describe current contents. Their construction-time
    // aggregate may still describe an overwritten credential; follow the
    // children instead, just as materialize does. Incomplete maps still need
    // their aggregate because not all fields are represented.
    const seed = (value: Value): AbstractValue[] => [
      ...(value.candidateInputs ||
      (value.completeProperties && value.properties)
        ? []
        : [value.data]),
      ...(value.keyData ? [value.keyData] : []),
    ];
    const pending = values.map(resolve),
      seen = new Set<Value>(),
      data = new Set<AbstractValue>(pending.flatMap(seed));
    while (pending.length && seen.size < 512) {
      const value = resolve(pending.pop()!);
      if (seen.has(value)) continue;
      seen.add(value);
      for (const fact of seed(value)) data.add(fact);
      const children = [
        ...(value.properties?.values() ?? []),
        ...(value.elements ?? []),
        ...(value.unknownWrites ?? []).map((write) => write.value),
        ...(value.generatorInputs ?? []),
        ...(value.generatorResume ?? []),
        ...(value.asyncRejections ?? []),
        ...(value.candidateInputs ?? []),
        ...(value.nonHeapAlternatives ?? []),
      ];
      if (value.generatorInputs || value.generatorResume)
        note("code_log_generator_resumption_unresolved");
      // Collect known seed/frontier metadata before limiting structural work.
      for (const child of children)
        for (const fact of seed(resolve(child))) data.add(fact);
      pending.push(...children);
    }
    if (pending.length) {
      note("code_log_heap_candidate_limit");
      note("code_log_candidate_metadata_widened");
      return [
        ...["secret_candidate", "pii_candidate", "unknown"].flatMap((key) => {
          const facts = observedFacts.get(key);
          return facts
            ? [
                {
                  ...facts,
                  guards: [],
                  fullObject: false,
                  transferExtent: undefined,
                  constant: undefined,
                  diagnosticCodes: [
                    ...facts.diagnosticCodes,
                    "code_log_candidate_metadata_widened",
                  ],
                },
              ]
            : [];
        }),
        ...[...data].map(metadata),
      ];
    }
    return [...data].map(metadata);
  };
  const literal = (value: unknown): Value => ({
    data: host.literal(value),
    definedness: value === undefined ? "undefined" : "defined",
    truthiness: Boolean(value),
  });
  const definedness = (value: Value): "defined" | "undefined" | "unknown" =>
    value.definedness ??
    (value.data.constant !== undefined ? "defined" : "unknown");
  const truthiness = (value: Value): boolean | undefined =>
    value.truthiness ??
    (value.data.constant !== undefined
      ? Boolean(value.data.constant)
      : value.definedness === "undefined"
        ? false
        : undefined);
  const logicalRight = (
    value: Value,
    operator: string,
  ): boolean | undefined => {
    if (operator === "??") {
      if (definitelyNullish(value)) return true;
      if (truthiness(value) === true || value.data.constant !== undefined)
        return false;
      return undefined;
    }
    const truth = truthiness(value);
    return truth === undefined ? undefined : operator === "&&" ? truth : !truth;
  };
  const propertyReadMayThrow = (value: Value): boolean =>
    truthiness(value) !== true &&
    (value.data.constant === null ||
      value.definedness === "undefined" ||
      (!value.completeProperties && value.data.constant === undefined));
  const definitelyNullish = (value: Value): boolean =>
    !value.console &&
    !value.functions?.length &&
    !value.heapIds?.length &&
    !value.generatorInputs &&
    !value.generatorResume &&
    !value.asyncRejections &&
    (value.data.constant === null || value.definedness === "undefined");
  // These are analyzer control signals, never executions of the input AST.
  // Keep certain failures separate from possible exceptional snapshots so a
  // handler cannot leave an impossible normal continuation behind.
  class StaticAbrupt {
    constructor(readonly completions: AbruptCompletion[]) {}
  }
  const optionalShortCircuit = Symbol("optional-chain-short-circuit");
  const optionalChainPaths: Env[][] = [];
  const optionalChainCheck = (value: Value, env: Env): void => {
    if (definitelyNullish(value)) throw optionalShortCircuit;
    const skipped = optionalChainPaths.at(-1);
    if (skipped && propertyReadMayThrow(value)) {
      if (skipped.length < 64) skipped.push(clone(env));
      else {
        merge(skipped[63]!, [skipped[63]!, env]);
        note("code_log_exception_state_limit");
      }
    }
  };
  const observeFailure = (value: Value, env: Env): void => {
    if (definitelyNullish(value))
      throw new StaticAbrupt([captureCompletion(unknown(), env, "throw")]);
    recordExceptionSnapshot(env, true);
  };
  let steps = 0;
  let heapIdentity = 0;
  let mutationEpoch = 0;
  const allocationMutation = new Map<number, number>();
  type HeapState = { value: Value; epoch: number };
  // One current state per allocation per environment. Forks clone the table and
  // joins merge it, so rebinding cannot erase writes or revive superseded ones.
  const heapStates = new WeakMap<Env, Map<number, HeapState>>();
  const statesFor = (env: Env): Map<number, HeapState> => {
    let states = heapStates.get(env);
    if (!states) {
      states = new Map();
      heapStates.set(env, states);
    }
    return states;
  };
  const markHeapWrite = (value: Value, env: Env): void => {
    const epoch = ++mutationEpoch;
    for (const id of value.heapIds ?? []) {
      allocationMutation.set(id, epoch);
      statesFor(env).set(id, { value, epoch });
    }
  };
  const addUnknownWrites = (
    target: Value,
    values: Value[],
    arrayIndex?: number,
  ): void => {
    target.unknownWrites = [
      ...maskCandidateWrites(
        target.unknownWrites ?? [],
        target.excludedUnknownKeys ?? [],
      ),
      ...values.map((value) => candidateWrite(value, undefined, arrayIndex)),
    ];
    target.excludedUnknownKeys = undefined;
  };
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
              definedness: "defined",
              truthiness: true,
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
  const cloneLineages = new WeakMap<Value, number>();
  let nextCloneLineage = 0;
  const cloneLineage = (value: Value): number => {
    let id = cloneLineages.get(value);
    if (id === undefined) cloneLineages.set(value, (id = nextCloneLineage++));
    return id;
  };
  const deferredChildren = (value: Value): Value[] => [
    ...(value.generatorInputs ?? []),
    ...(value.generatorResume ?? []),
    ...(value.asyncRejections ?? []),
    ...(value.candidateInputs ?? []),
    ...(value.nonHeapAlternatives ?? []).filter(
      // Joined generator inputs already contain these alternatives' inputs.
      // Traversing their historical wrappers again makes every fork retain
      // the same deferred graph through two different edges.
      (alternative) => !(value.generatorInputs && alternative.generatorInputs),
    ),
  ];
  const boundedDeferredInputs = (
    inputs: Value[],
    force = false,
    resolve: (value: Value) => Value = (value) => value,
  ): Value[] => {
    const pending = [...inputs],
      seen = new Set<Value>();
    while (pending.length && seen.size < 512) {
      const value = resolve(pending.pop()!);
      if (seen.has(value)) continue;
      seen.add(value);
      pending.push(...deferredChildren(value));
    }
    if (!pending.length && !force) return inputs;
    const exceeded = pending.length > 0;
    if (exceeded) {
      note("code_log_deferred_candidate_limit");
      note("code_log_candidate_metadata_widened");
    }
    // Deferred inputs are reachability candidates, not executable closures.
    // Do not keep the overflowing graph behind another summary node: forks
    // would still clone all of its historical generator inputs. Keep flat
    // scalar facts and allocation references whose contents refresh on use.
    const facts = new Set<AbstractValue>();
    const allocations = new Map<number, AbstractValue>();
    const frontier = [...inputs],
      visited = new Set<Value>();
    while (frontier.length && visited.size < 512) {
      const value = resolve(frontier.pop()!);
      if (visited.has(value)) continue;
      visited.add(value);
      if (value.heapIds?.length) {
        for (const id of value.heapIds)
          if (!allocations.has(id))
            // The owning invocation may end before this deferred input is
            // consumed. Retain its finalized contents as a fallback; a live
            // allocation in the consuming environment still supersedes it.
            allocations.set(id, metadata(materialize(value)));
        // The current allocation table owns property contents. Recording its
        // old children as scalar facts would revive a later public overwrite.
        frontier.push(...deferredChildren(value));
      } else {
        if (
          !value.candidateInputs &&
          !value.generatorInputs &&
          !value.generatorResume &&
          !value.asyncRejections
        )
          facts.add(metadata(value.data));
        if (value.keyData) facts.add(metadata(value.keyData));
        frontier.push(...deferredChildren(value));
      }
    }
    if (frontier.length)
      for (const fact of candidateData(frontier)) facts.add(metadata(fact));
    const scalar = {
      data: host.unknown(
        exceeded
          ? "code_log_deferred_candidate_limit"
          : "code_log_deferred_candidate_summary",
        [...facts],
      ),
    };
    const references = [...allocations].map(([id, data]) => ({
      data,
      heapIds: [id],
    }));
    return [
      {
        ...scalar,
        candidateInputs: [scalar, ...references],
      },
    ];
  };
  const origin = (scope: Map<string, Value>): Map<string, Value> =>
    origins.get(scope) ?? scope;
  const clone = (
    env: Env,
    seen = new Map<Value, Value>(),
    stateSource = env,
  ): Env => {
    const copyValue = (value: Value): Value => {
      const prior = seen.get(value);
      if (prior) return prior;
      const copy = { ...value };
      seen.set(value, copy);
      cloneLineages.set(copy, cloneLineage(value));
      if (value.properties)
        copy.properties = new Map(
          [...value.properties].map(([key, child]) => [key, copyValue(child)]),
        );
      if (value.elements) copy.elements = value.elements.map(copyValue);
      if (value.unknownWrites)
        copy.unknownWrites = mapCandidateWrites(value.unknownWrites, copyValue);
      if (value.generatorInputs)
        copy.generatorInputs = boundedDeferredInputs(value.generatorInputs).map(
          copyValue,
        );
      if (value.generatorResume)
        copy.generatorResume = boundedDeferredInputs(value.generatorResume).map(
          copyValue,
        );
      if (value.asyncRejections)
        copy.asyncRejections = boundedDeferredInputs(value.asyncRejections).map(
          copyValue,
        );
      if (value.candidateInputs)
        copy.candidateInputs = boundedDeferredInputs(value.candidateInputs).map(
          copyValue,
        );
      if (value.nonHeapAlternatives)
        copy.nonHeapAlternatives = value.nonHeapAlternatives.map(copyValue);
      return copy;
    };
    const scopes = env.map((scope) => {
      const copy = new Map(
        [...scope].map(([key, value]) => [key, copyValue(value)]),
      );
      origins.set(copy, origin(scope));
      return copy;
    });
    // A fork needs the unchanged allocation state as well as prior writes.
    // Otherwise a later join can mistake a write on one branch for a write on
    // every branch. Reuse this bounded invocation graph's existing clone map.
    const sourceStates = statesFor(stateSource);
    for (const value of seen.keys())
      for (const id of value.heapIds ?? [])
        if (!sourceStates.has(id)) sourceStates.set(id, { value, epoch: 0 });
    heapStates.set(
      scopes,
      new Map(
        [...statesFor(stateSource)].map(([id, state]) => [
          id,
          { ...state, value: copyValue(state.value) },
        ]),
      ),
    );
    return scopes;
  };
  const materialize = (
    value: Value,
    seen = new Set<Value>(),
    memo = new Map<Value, AbstractValue>(),
  ): AbstractValue => {
    const cached = memo.get(value);
    if (cached) return cached;
    if (seen.has(value)) {
      note("code_log_heap_cycle");
      return host.unknown("code_log_heap_cycle", candidateData([value]));
    }
    if (!value.properties && !value.unknownWrites?.length)
      return value.keyData
        ? host.union([value.data, value.keyData])
        : value.data;
    if (seen.size >= 32) {
      note("code_log_heap_depth_limit");
      return host.unknown("code_log_heap_depth_limit", candidateData([value]));
    }
    seen.add(value);
    const fields = [...(value.properties ?? [])].map(([key, child]) => ({
      type: "Property",
      kind: "init",
      computed: false,
      key: { type: "Literal", value: key },
      value: marker(materialize(child, seen, memo)),
    }));
    let mapped = host.evaluate(
      value.elements
        ? {
            type: "ArrayExpression",
            elements: value.elements.map((child) =>
              marker(materialize(child, seen, memo)),
            ),
          }
        : { type: "ObjectExpression", properties: fields },
    );
    // Direct inspection includes enumerable named array properties. Array
    // iteration consumes elements only; serializationValue separately builds
    // the index-only property map required by JSON serialization.
    if (value.elements) {
      const named = fields.filter(
        ({ key }) =>
          key.value !== "length" &&
          !value.elements!.some((_, index) => String(index) === key.value),
      );
      if (named.length)
        mapped = host.union([
          mapped,
          host.evaluate({ type: "ObjectExpression", properties: named }),
        ]);
    }
    if (mapped.diagnosticCodes.includes("flow_budget_exceeded")) {
      note("code_log_candidate_metadata_widened");
      mapped = host.unknown("flow_budget_exceeded", candidateData([value]));
    }
    const result = value.unknownWrites?.length
      ? host.unknown("code_log_alias_mutation_unresolved", [
          // Complete local maps plus explicit unknown writes contain current
          // values. Construction-time metadata could revive overwritten data.
          ...(value.completeProperties && value.properties ? [] : [value.data]),
          mapped,
          ...value.unknownWrites.map(({ value }) =>
            materialize(value, seen, memo),
          ),
        ])
      : mapped;
    seen.delete(value);
    const contents = value.completeProperties
      ? result
      : host.union([value.data, result]);
    const aggregate = value.keyData
      ? host.union([contents, value.keyData])
      : contents;
    memo.set(value, aggregate);
    return aggregate;
  };
  const arrayValue = (elements: Value[]): Value => {
    const tracked = Array.from(
      { length: Math.min(128, elements.length) },
      (_, index) => elements[index] ?? literal(undefined),
    );
    const overflow = elements.slice(128);
    if (overflow.length) note("code_log_array_element_limit");
    return {
      data: host.evaluate({
        type: "ArrayExpression",
        elements: tracked.map((value) => marker(materialize(value))),
      }),
      elements: tracked,
      definedness: "defined",
      truthiness: true,
      arrayExtentUncertain: overflow.length ? true : undefined,
      unknownWrites: overflow.length
        ? [
            candidateWrite({
              ...unknown(overflow),
              candidateInputs: boundedDeferredInputs(overflow),
            }),
          ]
        : undefined,
      completeProperties: true,
      heapIds: [heapIdentity++],
      properties: new Map<string, Value>([
        ...tracked.map((value, index): [string, Value] => [
          String(index),
          value,
        ]),
        ["length", literal(elements.length)],
      ]),
    };
  };
  // Iteration consumes the current scalar values, not the source allocation.
  // Keep child object identities so subsequent argument effects can still
  // update those objects, without rereading overwritten array slots.
  const uncertainSpreadValues = (value: Value): Value[] =>
    value.elements
      ? [
          ...value.elements,
          ...(value.unknownWrites ?? []).map((write) => write.value),
        ]
      : [value];
  // A call's optional final lane is an uncertain suffix, never one exact item.
  const restArguments = (args: Value[], start: number): Value => {
    const tailIndex = args.findIndex(
      (value) => value.argumentTail || value.argumentMaybe,
    );
    const fixedEnd = tailIndex < 0 ? args.length : tailIndex;
    const rest = arrayValue(args.slice(Math.min(start, fixedEnd), fixedEnd));
    if (tailIndex >= 0) {
      rest.arrayExtentUncertain = true;
      rest.unknownWrites = [
        ...(rest.unknownWrites ?? []),
        candidateWrite(unknown(args.slice(tailIndex))),
      ];
      note("code_log_array_rest_extent_unresolved");
    }
    return rest;
  };
  const appendResult = (
    values: AbstractValue[],
    value: Value,
    code: string,
  ): void => {
    const data = materialize(value);
    if (values.length < 128) values.push(data);
    else {
      note(code);
      values[127] = host.unknown(code, [values[127]!, data]);
    }
  };
  const orderedKeys = (value: Value): string[] =>
    [
      ...new Set([
        ...(value.propertyOrder ?? []),
        ...(value.properties?.keys() ?? []),
        ...(value.accessors?.keys() ?? []),
      ]),
    ]
      .filter((key) => !value.elements || key !== "length")
      .sort((a, b) => {
        const index = (key: string): boolean =>
          /^(?:0|[1-9]\d*)$/.test(key) && Number(key) < 4294967295;
        return index(a) && index(b)
          ? Number(a) - Number(b)
          : index(a)
            ? -1
            : index(b)
              ? 1
              : 0;
      });
  const ordinaryWritePossible = (value: Value, key: string): boolean =>
    !value.accessors?.has(key) ||
    value.properties?.has(key) === true ||
    value.accessors?.get(key)?.mayHaveData === true ||
    value.accessors.get(key)?.mayBeAbsent === true;
  const identities = new WeakMap<Value, number>();
  let nextIdentity = 0;
  const identity = (value: Value): number => {
    let id = identities.get(value);
    if (id === undefined) identities.set(value, (id = nextIdentity++));
    return id;
  };
  const factIds = new WeakMap<object, number>();
  let nextFactId = 0;
  const factId = (value: object): number => {
    let id = factIds.get(value);
    if (id === undefined) factIds.set(value, (id = nextFactId++));
    return id;
  };
  // A fork changes wrapper identity, not immutable facts or allocation identity.
  // Compare the bounded graph before retaining another non-allocation branch;
  // an empty conditional must not double the previous alternatives.
  const alternativeKey = (root: Value): string | undefined => {
    const pending = [root],
      seen = new Set<Value>(),
      records: unknown[] = [];
    while (pending.length && seen.size < 512) {
      const value = pending.pop()!;
      if (seen.has(value)) continue;
      seen.add(value);
      const children = [
        ...(value.properties?.values() ?? []),
        ...(value.elements ?? []),
        ...(value.unknownWrites ?? []).map((write) => write.value),
        ...(value.generatorInputs ?? []),
        ...(value.generatorResume ?? []),
        ...(value.asyncRejections ?? []),
        ...(value.candidateInputs ?? []),
        ...(value.nonHeapAlternatives ?? []),
        ...(value.receiver ? [value.receiver] : []),
      ];
      records.push([
        cloneLineage(value),
        factId(value.data),
        value.keyData && factId(value.keyData),
        value.receiverData && factId(value.receiverData),
        value.heapIds,
        value.heapRevision,
        value.console,
        value.definedness,
        value.truthiness,
        value.unresolvedCallable,
        value.possibleNoncallable,
        value.completeProperties,
        value.descriptorsUnresolved,
        value.arrayExtentUncertain,
        value.argumentTail,
        value.argumentMaybe,
        [
          value.properties?.size,
          value.elements?.length,
          value.unknownWrites?.length,
          value.unknownWrites?.map((write) => [
            write.arrayIndex,
            [...(write.excludedKeys ?? [])].sort(),
          ]),
          value.generatorInputs?.length,
          value.generatorResume?.length,
          value.asyncRejections?.length,
          value.candidateInputs?.length,
          value.nonHeapAlternatives?.length,
          Boolean(value.receiver),
        ],
        value.propertyOrder,
        [...(value.properties?.keys() ?? [])],
        [...(value.excludedUnknownKeys ?? [])],
        value.functions?.map(factId),
        [...(value.accessors ?? [])].map(([key, descriptor]) => [
          key,
          descriptor.get?.map(factId),
          descriptor.set?.map(factId),
          descriptor.mayBeAbsent,
          descriptor.mayReadUndefined,
          descriptor.mayHaveData,
        ]),
        children.map(cloneLineage),
      ]);
      pending.push(...children);
    }
    return pending.length ? undefined : JSON.stringify(records);
  };
  const compactAlternatives = (values: Value[]): Value[] => {
    const keys = new Set<string>(),
      retained: Value[] = [];
    for (const value of values) {
      const key = alternativeKey(value);
      if (key !== undefined && keys.has(key)) continue;
      if (key !== undefined) keys.add(key);
      retained.push(value);
    }
    if (retained.length <= 128) return retained;
    note("code_log_alias_set_limit");
    note("code_log_candidate_metadata_widened");
    const tail = retained.slice(127);
    return [
      ...retained.slice(0, 127),
      {
        ...unknown(tail),
        candidateInputs: boundedDeferredInputs(tail),
      },
    ];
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
    if (values.every((value) => cloneLineage(value) === cloneLineage(first))) {
      // A completion can copy different revisions in the same mutation epoch.
      // Lineage narrows the comparison; only the complete graph proves equality.
      const equivalent = alternativeKey(first);
      if (
        equivalent !== undefined &&
        values.every((value) => alternativeKey(value) === equivalent)
      )
        return first;
    }
    const functions = [...new Set(values.flatMap((v) => v.functions ?? []))];
    if (functions.length > 8) note("code_log_call_unresolved");
    const consoleMethod = values.some(
      (v) => v.console === "method" || v.console === "both",
    );
    const consoleObject = values.some(
      (v) => v.console === "object" || v.console === "both",
    );
    const joined: Value = {
      data: host.union(
        values.map((v) => materialize({ ...v, keyData: undefined })),
      ),
      keyData: values.some((v) => v.keyData)
        ? host.union(values.flatMap((v) => (v.keyData ? [v.keyData] : [])))
        : undefined,
      console:
        consoleMethod && consoleObject
          ? "both"
          : consoleMethod
            ? "method"
            : consoleObject
              ? "object"
              : undefined,
      functions: functions.slice(0, 8),
      definedness: values.every(
        (value) => definedness(value) === definedness(first),
      )
        ? definedness(first)
        : "unknown",
      truthiness: values.every(
        (value) => truthiness(value) === truthiness(first),
      )
        ? truthiness(first)
        : undefined,
      possibleNoncallable: values.some(
        (v) => v.possibleNoncallable || !v.functions?.length,
      ),
      propertyOrder: [...new Set(values.flatMap((v) => v.propertyOrder ?? []))],
      unresolvedCallable:
        functions.length > 8 || values.some((v) => v.unresolvedCallable)
          ? true
          : undefined,
      completeProperties: values.every((v) => v.completeProperties),
      descriptorsUnresolved: values.some((v) => v.descriptorsUnresolved)
        ? true
        : undefined,
      excludedUnknownKeys: new Set(
        [...(first.excludedUnknownKeys ?? [])].filter((key) =>
          values.every((v) => v.excludedUnknownKeys?.has(key)),
        ),
      ),
      heapIds: [...new Set(values.flatMap((value) => value.heapIds ?? []))],
      heapRevision: Math.max(...values.map((value) => value.heapRevision ?? 0)),
      nonHeapAlternatives: values.some((value) => value.heapIds?.length)
        ? compactAlternatives(
            values.flatMap((value) =>
              value.heapIds?.length
                ? (value.nonHeapAlternatives ?? [])
                : [value],
            ),
          )
        : undefined,
      generatorInputs: values.some((value) => value.generatorInputs)
        ? boundedDeferredInputs(
            compactAlternatives(
              values.flatMap((value) => value.generatorInputs ?? []),
            ),
            true,
          )
        : undefined,
      generatorResume: values.some((value) => value.generatorResume)
        ? compactAlternatives(
            values.flatMap((value) => value.generatorResume ?? []),
          )
        : undefined,
      asyncRejections: values.some((value) => value.asyncRejections)
        ? boundedDeferredInputs(
            compactAlternatives(
              values.flatMap((value) => value.asyncRejections ?? []),
            ),
            true,
          )
        : undefined,
      candidateInputs: values.some((value) => value.candidateInputs)
        ? compactAlternatives(
            values.flatMap((value) => value.candidateInputs ?? [value]),
          )
        : undefined,
      arrayExtentUncertain:
        values.some((value) => value.arrayExtentUncertain) ||
        (values.every((value) => value.elements) &&
          new Set(values.map((value) => value.elements!.length)).size > 1)
          ? true
          : undefined,
      accessors: new Map(
        [
          ...new Set(
            values.flatMap((value) => [...(value.accessors?.keys() ?? [])]),
          ),
        ].map((name) => [
          name,
          {
            mayBeAbsent: values.some(
              (value) =>
                value.accessors?.get(name)?.mayBeAbsent ||
                (!value.accessors?.has(name) && !value.properties?.has(name)),
            ),
            mayReadUndefined: values.some((value) => {
              const descriptor = value.accessors?.get(name);
              return (
                descriptor &&
                (descriptor.mayReadUndefined || !descriptor.get?.length)
              );
            }),
            mayHaveData: values.some(
              (value) => value.accessors?.get(name)?.mayHaveData,
            ),
            get: [
              ...new Set(
                values.flatMap(
                  (value) => value.accessors?.get(name)?.get ?? [],
                ),
              ),
            ],
            set: [
              ...new Set(
                values.flatMap(
                  (value) => value.accessors?.get(name)?.set ?? [],
                ),
              ),
            ],
          },
        ]),
      ),
    };
    memo.set(key, joined);
    // Retain allocation references: a later write through another alias must
    // update values stored under an unknown key, including across branch joins.
    const writes = [
      ...new Set(
        values.flatMap((value) =>
          maskCandidateWrites(
            value.unknownWrites ?? [],
            value.excludedUnknownKeys ?? [],
          ),
        ),
      ),
    ];
    if (writes.length) {
      joined.unknownWrites = writes.slice(0, 128);
      if (writes.length > 128) {
        note("code_log_alias_set_limit");
        const overflow = writes.slice(128);
        const candidates = overflow.map((write) => write.value);
        const excluded = [...(overflow[0]!.excludedKeys ?? [])].filter((key) =>
          overflow.every((write) => write.excludedKeys?.has(key)),
        );
        joined.unknownWrites.push(
          candidateWrite(
            {
              ...unknown(candidates),
              candidateInputs: boundedDeferredInputs(candidates),
            },
            excluded,
          ),
        );
      }
    }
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
    if (values.every((value) => value.elements) && joined.properties) {
      const length = Math.max(...values.map((value) => value.elements!.length));
      if (length <= 128)
        joined.elements = Array.from(
          { length },
          (_, index) =>
            joined.properties!.get(String(index)) ?? literal(undefined),
        );
      else note("code_log_alias_set_limit");
    }
    return joined;
  };
  const merge = (env: Env, branches: Env[]): void => {
    const memo = new Map<string, Value>();
    for (let i = 0; i < env.length; i++)
      for (const name of env[i]!.keys()) {
        const values = branches.map(
          (branch) => branch[i]?.get(name) ?? unknown(),
        );
        env[i]!.set(name, joinValue(values, 0, memo));
      }
    const ids = new Set(
      branches.flatMap((branch) => [...statesFor(branch).keys()]),
    );
    const joinedStates = new Map<number, HeapState>();
    for (const id of ids) {
      const alternatives = branches.flatMap((branch) => {
        const state = statesFor(branch).get(id);
        return state ? [state] : [];
      });
      joinedStates.set(id, {
        value: joinValue(
          alternatives.map((state) => state.value),
          0,
          memo,
        ),
        epoch: Math.max(...alternatives.map((state) => state.epoch)),
      });
    }
    heapStates.set(env, joinedStates);
  };
  const currentRoot = (value: Value, env: Env): Value => {
    if (!value.heapIds?.length) return value;
    // Modified allocations outlive their last lexical binding. Their current
    // environment-local state supersedes stale retained argument/initializer
    // references, including after a branch rebinds every alias to null.
    const states = value.heapIds.flatMap((id) => {
      const state = statesFor(env).get(id);
      return state ? [state.value] : [];
    });
    if (states.length === value.heapIds.length)
      return joinValue([
        ...new Set(states),
        ...(value.nonHeapAlternatives ?? []),
      ]);
    const pending = env.flatMap((scope) => [...scope.values()]),
      seen = new Set<Value>(),
      matches: Value[] = [...states];
    while (pending.length && seen.size < 512) {
      const candidate = pending.pop()!;
      if (seen.has(candidate)) continue;
      seen.add(candidate);
      if (candidate.heapIds?.some((id) => value.heapIds!.includes(id)))
        matches.push(candidate);
      pending.push(
        ...(candidate.properties?.values() ?? []),
        ...(candidate.unknownWrites ?? []).map((write) => write.value),
      );
    }
    if (pending.length) note("code_log_alias_set_limit");
    return matches.length
      ? joinValue([...matches, ...(value.nonHeapAlternatives ?? [])])
      : value;
  };
  const currentHeap = (
    value: Value,
    env: Env,
    onIncomplete?: () => void,
  ): Value => {
    const memo = new Map<Value, Value>();
    let work = 0;
    let overflow: Value | undefined;
    const summarize = (
      inputs: Value[],
      code: "code_log_heap_refresh_limit" | "code_log_heap_candidate_summary",
    ): Value => ({
      unresolvedCallable: true,
      definedness: inputs.length === 1 ? definedness(inputs[0]!) : "unknown",
      truthiness: inputs.length === 1 ? truthiness(inputs[0]!) : undefined,
      candidateInputs: boundedDeferredInputs(
        inputs,
        // Seal fallback facts for already-flat deferred references while the
        // owning heap is available. Ordinary depth-frontier graphs retain
        // their references so later writes to nested allocations can refresh.
        inputs.every(
          (value) =>
            !value.properties &&
            !value.elements &&
            !value.unknownWrites &&
            !value.candidateInputs &&
            !value.generatorInputs &&
            !value.generatorResume &&
            !value.asyncRejections &&
            !value.nonHeapAlternatives,
        ),
        (candidate) => currentRoot(candidate, env),
      ),
      data: host.unknown(
        code,
        candidateData(inputs, (candidate) => currentRoot(candidate, env)),
      ),
    });
    const refresh = (input: Value, depth: number): Value => {
      const cached = memo.get(input);
      if (cached) return cached;
      if (++work > 512 || depth > 32) {
        onIncomplete?.();
        note("code_log_heap_refresh_limit");
        note("code_log_candidate_metadata_widened");
        // Summarize the whole requested graph once, resolving allocations as
        // the bounded candidate walker visits them. Unrelated historical facts
        // must not revive a credential overwritten in the current heap. The
        // candidate walk itself widens to observed facts only at its own cap.
        overflow ??= summarize([value], "code_log_heap_refresh_limit");
        memo.set(input, overflow);
        return overflow;
      }
      const current = currentRoot(input, env);
      if (current.candidateInputs) {
        onIncomplete?.();
        const summary = summarize(
          current.candidateInputs,
          "code_log_heap_candidate_summary",
        );
        summary.definedness = definedness(current);
        summary.truthiness = truthiness(current);
        memo.set(input, summary);
        memo.set(current, summary);
        if (current.asyncRejections)
          summary.asyncRejections = current.asyncRejections.map((value) =>
            refresh(value, depth + 1),
          );
        return summary;
      }
      const existing = memo.get(current);
      if (existing) {
        memo.set(input, existing);
        return existing;
      }
      const copy = { ...current };
      memo.set(input, copy);
      memo.set(current, copy);
      let changed = false;
      const child = (value: Value): Value => {
        const next = refresh(value, depth + 1);
        changed ||= next !== value;
        return next;
      };
      if (current.properties)
        copy.properties = new Map(
          [...current.properties].map(([key, value]) => [key, child(value)]),
        );
      if (current.elements) copy.elements = current.elements.map(child);
      if (current.unknownWrites)
        copy.unknownWrites = mapCandidateWrites(current.unknownWrites, child);
      if (current.generatorInputs)
        copy.generatorInputs = current.generatorInputs.map(child);
      if (current.generatorResume)
        copy.generatorResume = current.generatorResume.map(child);
      if (current.asyncRejections)
        copy.asyncRejections = current.asyncRejections.map(child);
      const result = changed ? copy : current;
      memo.set(input, result);
      memo.set(current, result);
      return result;
    };
    return refresh(value, 0);
  };
  const captureCompletion = (
    value: Value,
    env: Env,
    kind: AbruptKind = "return",
  ): AbruptCompletion => {
    const carrier = new Map([["return", value]]);
    const saved = clone([...env, carrier], new Map(), env);
    const returned = saved.pop()!.get("return")!;
    return { kind, value: returned, env: saved };
  };
  // 한 allocation의 확정 변경만 강하게 반영한다. 여러 대상 중 하나를
  // 바꿀 수 있으면 이전 상태를 보존하고, alias는 환경의 최신 heap을 읽는다.
  let unknownDescriptorTraversal = false;
  const uncertainDescriptors = (value: Value): boolean =>
    unknownDescriptorTraversal || value.descriptorsUnresolved === true;
  const mutateOwnProperties = (
    receiver: Value,
    env: Env,
    update: (value: Value) => void,
  ): Value => {
    const before = currentHeap(receiver, env);
    const after: Value = {
      ...before,
      properties: before.properties && new Map(before.properties),
      accessors: before.accessors && new Map(before.accessors),
      elements: before.elements && [...before.elements],
      propertyOrder: before.propertyOrder && [...before.propertyOrder],
      heapRevision: (before.heapRevision ?? 0) + 1,
    };
    update(after);
    const definite =
      before.heapIds?.length === 1 &&
      !before.nonHeapAlternatives?.length &&
      !uncertainDescriptors(before);
    if (!definite) note("code_log_alias_mutation_unresolved");
    const next = definite ? after : joinValue([before, after]);
    markHeapWrite(next, env);
    return next;
  };
  const unknownCallEffects = (
    receiver: Value | undefined,
    args: Value[],
    env: Env,
  ): void => {
    const targets = [...(receiver ? [receiver] : []), ...args];
    const directIds = new Set(targets.flatMap((value) => value.heapIds ?? []));
    // Snapshot argument provenance once, without keeping root graph edges.
    const indirectWrites = args.length ? [unknown(args, env)] : [];
    const visited = new Set<number>();
    const seen = new Set<Value>();
    while (targets.length && seen.size < 512) {
      const target = targets.pop()!;
      if (seen.has(target)) continue;
      seen.add(target);
      if (
        target.heapIds?.length &&
        target.heapIds.every((id) => visited.has(id))
      )
        continue;
      const reachable = currentHeap(target, env, () => {
        unknownDescriptorTraversal = true;
      });
      targets.push(
        ...(reachable.properties?.values() ?? []),
        ...(reachable.elements ?? []),
        ...(reachable.unknownWrites ?? []).map((write) => write.value),
        ...(reachable.candidateInputs ?? []),
        ...(reachable.nonHeapAlternatives ?? []),
      );
      if (
        !target.heapIds?.length ||
        target.heapIds.every((id) => visited.has(id))
      )
        continue;
      const mutated = reachable;
      if (!mutated.properties && !mutated.elements) continue;
      for (const id of target.heapIds) visited.add(id);
      // An unresolved call may alter descriptors as well as values. Unique
      // allocation identity alone does not prove a later delete can succeed.
      mutated.descriptorsUnresolved = true;
      // Descendants must not receive copies of the root argument graph.
      // Arrays still need unknown length/position facts after a possible
      // mutation; use a flat candidate summary rather than new cyclic edges.
      const direct = target.heapIds.some((id) => directIds.has(id));
      if (mutated.elements) {
        // Scalar elements are snapshots; object elements retain only allocation
        // IDs so later writes refresh without retaining the container graph.
        const movedElements: Value | undefined = direct
          ? undefined
          : {
              ...unknown(),
              candidateInputs: mutated.elements.map((element) => {
                const current = currentRoot(element, env);
                return current.heapIds?.length
                  ? {
                      data: metadata(materialize(current)),
                      heapIds: [...current.heapIds],
                    }
                  : { data: metadata(materialize(current)) };
              }),
            };
        addUnknownWrites(
          mutated,
          direct
            ? [...args, ...mutated.elements]
            : [
                ...indirectWrites,
                ...(mutated.elements.length && movedElements
                  ? [movedElements]
                  : []),
              ],
        );
        mutated.properties?.set("length", unknown());
        mutated.arrayExtentUncertain = true;
      } else addUnknownWrites(mutated, direct ? args : indirectWrites);
      mutated.heapRevision = (mutated.heapRevision ?? 0) + 1;
      markHeapWrite(mutated, env);
      note("code_log_alias_mutation_unresolved");
    }
    if (targets.length) {
      unknownDescriptorTraversal = true;
      note("code_log_alias_set_limit");
    }
  };
  const generatorCandidates = (inputs: Value[], env: Env): Value[] =>
    boundedDeferredInputs(
      [
        ...inputs.map((value) => currentHeap(value, env)),
        ...env.flatMap((scope) => [...scope.values()]),
      ],
      true,
    );
  const appendCompletion = (
    returns: AbruptCompletion[],
    completion: AbruptCompletion,
  ): void => {
    const sameKind = returns.filter((value) => value.kind === completion.kind);
    if (sameKind.length < 64) {
      returns.push(completion);
      return;
    }
    note(
      completion.kind === "return"
        ? "code_log_return_completion_limit"
        : "code_log_abrupt_completion_limit",
    );
    const prior = sameKind[63]!;
    const values = [
      currentHeap(prior.value, prior.env),
      currentHeap(completion.value, completion.env),
    ];
    merge(prior.env, [prior.env, completion.env]);
    prior.value = joinValue(values);
  };
  const completionTargets: AbruptCompletion[][] = [];
  const attemptValue = (
    evaluate: () => Value,
  ): { value: Value } | { abrupt: StaticAbrupt } => {
    try {
      return { value: evaluate() };
    } catch (failure) {
      if (!(failure instanceof StaticAbrupt)) throw failure;
      return { abrupt: failure };
    }
  };
  const retainAbrupt = (failure: StaticAbrupt): void => {
    const target = completionTargets.at(-1);
    if (!target) throw failure;
    for (const completion of failure.completions)
      appendCompletion(target, completion);
  };
  const invokeAlternatives = (
    functions: Callable[],
    args: Value[],
    env: Env,
    depth: number,
    receiver?: Value,
    ordinary: Value[] = [],
  ): Value[] => {
    const values = [...ordinary],
      normal: Env[] = ordinary.length ? [env] : [];
    const abrupt: AbruptCompletion[] = [];
    for (const callable of functions) {
      const copies = new Map<Value, Value>();
      const branch = clone(env, copies);
      const evaluated = attemptValue(() =>
        callFunction(
          callable,
          args,
          branch,
          depth,
          receiver && (copies.get(receiver) ?? receiver),
        ),
      );
      if ("abrupt" in evaluated) abrupt.push(...evaluated.abrupt.completions);
      else {
        values.push(evaluated.value);
        normal.push(branch);
      }
    }
    if (!normal.length) throw new StaticAbrupt(abrupt);
    retainAbrupt(new StaticAbrupt(abrupt));
    merge(env, normal);
    return values;
  };
  const propertyValue = (
    value: Value,
    key: string,
    env?: Env,
    depth = 0,
  ): Value => {
    const descriptor = value.accessors?.get(key);
    const getter = descriptor?.get;
    const selected = value.properties?.get(key);
    const writePartitions = candidateWritesAt(
      value.unknownWrites ?? [],
      key,
      value.excludedUnknownKeys,
    );
    const writes = writePartitions.map((write) => write.value);
    if (getter?.length && env)
      return joinValue(
        invokeAlternatives(getter, [], env, depth + 1, value, [
          ...(selected ? [selected] : []),
          ...(descriptor?.mayBeAbsent || descriptor?.mayReadUndefined
            ? [literal(undefined)]
            : []),
          ...(ordinaryWritePossible(value, key) ? writes : []),
        ]),
      );
    if (descriptor && !getter?.length && !selected)
      return joinValue([
        literal(undefined),
        ...(ordinaryWritePossible(value, key) ? writes : []),
      ]);
    if (
      (value.console === "object" || value.console === "both") &&
      methods.has(key)
    ) {
      const global: Value = {
        ...literal(undefined),
        console: "method",
        definedness: "defined",
        truthiness: true,
      };
      return selected ? joinValue([selected, global]) : global;
    }
    // Exact local own properties already contain their current value. Avoid
    // repeatedly expanding the entire container for each serialized element.
    if (
      (value.completeProperties || value.excludedUnknownKeys?.has(key)) &&
      !writes.length
    ) {
      if (selected) {
        const field = host.evaluate({
          type: "ObjectExpression",
          properties: [
            {
              type: "Property",
              kind: "init",
              computed: false,
              key: { type: "Literal", value: key },
              value: marker(materialize(selected)),
            },
          ],
        });
        return {
          ...selected,
          // Projection adds provenance for this exact own value; it does not
          // change a known scalar constant used by subsequent updates.
          data: {
            ...host.union([selected.data, host.project(field, [key])]),
            constant: selected.data.constant,
          },
        };
      }
      if (
        value.elements &&
        /^(?:0|[1-9]\d*)$/.test(key) &&
        Number(key) < value.elements.length
      )
        return value.elements[Number(key)] ?? literal(undefined);
      if (!value.accessors?.has(key) && !value.arrayExtentUncertain)
        return literal(undefined);
    }
    const projected = host.project(
      materialize({
        ...value,
        keyData: undefined,
        unknownWrites: writePartitions,
      }),
      [key],
    );
    // A dynamic write is a replacement alternative, not extra metadata on the
    // old property's allocation. Preserve scalar and object alternatives alike.
    const alternatives = [
      ...(selected ? [selected] : []),
      ...writes,
      ...(!selected || !value.completeProperties
        ? [
            {
              data: projected,
              unresolvedCallable: true as const,
              definedness:
                selected &&
                writes.every(
                  (write) => definedness(write) === definedness(selected),
                )
                  ? definedness(selected)
                  : ("unknown" as const),
            },
          ]
        : []),
    ];
    return joinValue(alternatives);
  };
  const copyOwnProperties = (
    value: Value,
    env: Env,
    depth: number,
    excluded = new Set<string>(),
  ): Value => {
    const keys = orderedKeys(value).filter((key) => !excluded.has(key));
    const properties = new Map<string, Value>();
    for (const key of keys.slice(0, 128))
      properties.set(
        key,
        propertyValue(currentHeap(value, env), key, env, depth + 1),
      );
    const overflow = keys.slice(128).flatMap((key) => {
      const selected = value.properties?.get(key);
      return selected ? [selected] : [];
    });
    if (keys.length > 128) note("code_log_spread_property_limit");
    if (!value.completeProperties || value.unknownWrites?.length)
      note("code_log_object_copy_unresolved");
    const data = host.evaluate({
      type: "ObjectExpression",
      properties: [...properties].map(([key, child]) => ({
        type: "Property",
        kind: "init",
        computed: false,
        key: { type: "Literal", value: key },
        value: marker(materialize(child)),
      })),
    });
    return {
      data: value.completeProperties
        ? data
        : host.union([materialize({ ...value, keyData: undefined }), data]),
      properties,
      propertyOrder: [...properties.keys()],
      completeProperties:
        value.completeProperties === true && keys.length <= 128,
      heapIds: [heapIdentity++],
      unknownWrites: [
        ...(value.unknownWrites ?? []),
        ...overflow.map((value) => candidateWrite(value)),
      ],
      excludedUnknownKeys: new Set([
        ...(value.excludedUnknownKeys ?? []),
        ...excluded,
      ]),
      keyData: value.keyData,
      definedness: "defined",
      truthiness: true,
    };
  };
  const dynamicPropertyValue = (value: Value, env: Env, depth = 0): Value => {
    if (value.accessors?.size) note("code_log_dynamic_accessor_unresolved");
    const receiver = currentHeap(value, env);
    // An unknown key selects one property, not every getter in sequence.
    // Keep ordinary/missing-key reads separate from each getter's effects.
    const possible: Value[] = [
      literal(undefined),
      ...[...(receiver.properties ?? [])].flatMap(([key, child]) =>
        receiver.accessors?.has(key) ? [] : [child],
      ),
      ...(receiver.unknownWrites ?? []).map((write) => write.value),
      ...(!receiver.completeProperties
        ? [unknown([{ ...receiver, keyData: undefined }])]
        : []),
    ];
    const paths: Env[] = [env];
    for (const key of receiver.accessors?.keys() ?? []) {
      const copies = new Map<Value, Value>();
      const branch = clone(env, copies);
      const selected = attemptValue(() =>
        propertyValue(
          currentHeap(copies.get(receiver) ?? receiver, branch),
          key,
          branch,
          depth + 1,
        ),
      );
      if ("abrupt" in selected) retainAbrupt(selected.abrupt);
      else {
        possible.push(selected.value);
        paths.push(branch);
      }
    }
    merge(env, paths);
    return joinValue(possible);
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
      if (propertyReadMayThrow(currentRoot(value, env)))
        observeFailure(currentRoot(value, env), env);
      const excluded = new Set<string>();
      let unknownExclusion = false;
      for (const p of pattern.properties) {
        if (!object(p)) continue;
        if (p.type === "RestElement") {
          const rest = copyOwnProperties(
            currentHeap(value, env),
            env,
            0,
            excluded,
          );
          if (unknownExclusion) {
            note("code_log_object_rest_key_unresolved");
            rest.completeProperties = false;
          }
          declarePattern(p.argument, rest, env, scope);
          continue;
        }
        if (p.computed) expr(p.key, env);
        const key = object(p.key)
          ? p.computed
            ? p.key.value
            : (p.key.name ?? p.key.value)
          : undefined;
        if (typeof key === "string" || typeof key === "number") {
          excluded.add(String(key));
          declarePattern(
            p.value,
            propertyValue(currentHeap(value, env), String(key), env),
            env,
            scope,
          );
        } else {
          unknownExclusion = true;
          note("code_logging_scope_unresolved");
          declarePattern(
            p.value,
            dynamicPropertyValue(currentHeap(value, env), env),
            env,
            scope,
          );
        }
      }
    } else if (
      pattern.type === "ArrayPattern" &&
      Array.isArray(pattern.elements)
    ) {
      value = currentHeap(value, env);
      if (!value.elements) observeFailure(value, env);
      if (value.generatorInputs) {
        note("code_log_generator_resumption_unresolved");
        value = unknown(
          [value, ...generatorCandidates(value.generatorInputs, env)],
          env,
        );
      }
      if (!value.elements) {
        note("code_log_iterator_effect_unresolved");
        value = { ...unknown([value]), candidateInputs: [value] };
      }
      pattern.elements.forEach((p, i) => {
        const current = currentHeap(value, env);
        let selected: Value;
        if (object(p) && p.type === "RestElement") {
          if (current.elements) {
            selected = arrayValue(current.elements.slice(i));
            selected.arrayExtentUncertain = current.arrayExtentUncertain;
            // The tracked vector is only a prefix when an index/extent is
            // unknown. Preserve those candidates in the new rest array.
            if (current.unknownWrites?.length || current.arrayExtentUncertain) {
              selected.unknownWrites = remapArrayWriteKeys(
                maskCandidateWrites(
                  current.unknownWrites ?? [],
                  current.excludedUnknownKeys ?? [],
                ),
                i,
              );
              note("code_log_array_rest_extent_unresolved");
            }
          } else {
            selected = unknown([current]);
            note("code_log_array_rest_extent_unresolved");
          }
        } else selected = propertyValue(current, String(i), env);
        declarePattern(p, selected, env, scope);
      });
    } else if (pattern.type === "AssignmentPattern") {
      const state = definedness(value);
      if (state === "defined") {
        declarePattern(pattern.left, value, env, scope);
        return;
      }
      if (state === "undefined") {
        declarePattern(pattern.left, expr(pattern.right, env), env, scope);
        return;
      }
      const fallback = clone(env);
      const defaultResult = attemptValue(() => expr(pattern.right, fallback));
      if ("abrupt" in defaultResult) {
        retainAbrupt(defaultResult.abrupt);
        declarePattern(pattern.left, value, env, scope);
        return;
      }
      const defaultValue = defaultResult.value;
      merge(env, [env, fallback]);
      declarePattern(
        pattern.left,
        joinValue([value, defaultValue]),
        env,
        scope,
      );
    } else if (pattern.type === "RestElement") {
      declarePattern(pattern.argument, value, env, scope);
    } else if (pattern.type === "MemberExpression") {
      expr(
        {
          type: "AssignmentExpression",
          operator: "=",
          left: pattern,
          right: { type: "CodeEffectValue", value },
        },
        env,
      );
    } else {
      note("code_logging_scope_unresolved");
      bindNames(pattern, scope);
    }
  };
  const assignPattern = (pattern: unknown, value: Value, env: Env): void => {
    // Assignment patterns commit each binding before evaluating later defaults.
    // Declarations/parameters keep their existing local-scope binding behavior.
    const bindings = new (class extends Map<string, Value> {
      override set(name: string, binding: Value): this {
        assign(name, binding, env);
        return super.set(name, binding);
      }
    })();
    declarePattern(pattern, value, env, bindings);
  };
  const callFunction = (
    callable: Callable,
    args: Value[],
    env: Env,
    depth: number,
    receiver?: Value,
  ): Value => {
    const fn = callable.fn;
    const asynchronous = fn.async === true && fn.generator !== true;
    if (asynchronous) note("code_log_async_resumption_unresolved");
    if (
      activeFunctions.size >= 6 ||
      activeFunctions.has(fn) ||
      depth > 6 ||
      !Array.isArray(fn.params) ||
      !object(fn.body)
    ) {
      note("code_log_call_unresolved");
      if (!asynchronous) recordExceptionSnapshot(env, true);
      return unknown([
        ...args,
        ...(receiver ? [receiver] : []),
        ...env.flatMap((scope) => [...scope.values()]),
      ]);
    }
    // Captured mutable environments are conservatively read at this call. No
    // runtime closure identity, callback scheduling or recursion is certified.
    const captured = callable.closure.map(
      (scope) =>
        env.find((current) => origin(current) === origin(scope)) ?? scope,
    );
    const receiverScope = new Map<string, Value>();
    if (receiver && fn.type !== "ArrowFunctionExpression")
      receiverScope.set("this", currentHeap(receiver, env));
    args.forEach((arg, index) =>
      receiverScope.set(`argument:${index}`, currentHeap(arg, env)),
    );
    const copies = new Map<Value, Value>();
    const callEpoch = mutationEpoch;
    const child = clone([...captured, receiverScope], copies, env);
    const local = new Map<string, Value>();
    const invocation = child.pop()!;
    const clonedReceiver = invocation.get("this");
    const callArgs = args.map(
      (arg, index) => invocation.get(`argument:${index}`) ?? arg,
    );
    if (clonedReceiver) local.set("this", clonedReceiver);
    child.push(local);
    if (object(fn.id)) bindNames(fn.id, local);
    const body =
      fn.body.type === "BlockStatement" && Array.isArray(fn.body.body)
        ? fn.body.body
        : [{ type: "ReturnStatement", argument: fn.body }];
    const returns: AbruptCompletion[] = [];
    const functionExceptions: Env[] = [];
    let generator: Value | undefined;
    activeFunctions.add(fn);
    let completion: ReturnType<typeof walk>;
    exceptionSnapshots.push(functionExceptions);
    completionTargets.push(returns);
    try {
      fn.params.forEach((p, i) =>
        declarePattern(
          p,
          object(p) && p.type === "RestElement"
            ? restArguments(callArgs, i)
            : (callArgs[i] ??
                (i >= 128 ? callArgs[128] : undefined) ??
                literal(undefined)),
          child,
          local,
        ),
      );
      declarations(body, local, local, child);
      if (fn.generator === true) {
        note("code_log_generator_body_deferred");
        generator = {
          ...literal(undefined),
          definedness: "defined",
          truthiness: true,
          generatorInputs: boundedDeferredInputs(
            [
              ...callArgs,
              ...local.values(),
              ...captured.flatMap((scope) => [...scope.values()]),
            ],
            true,
          ),
        };
      } else completion = walk(body, child, depth + 1, returns);
    } catch (failure) {
      if (!(failure instanceof StaticAbrupt)) throw failure;
      for (const abrupt of failure.completions)
        appendCompletion(returns, abrupt);
      completion = "throw";
    } finally {
      completionTargets.pop();
      exceptionSnapshots.pop();
      activeFunctions.delete(fn);
    }
    for (const path of functionExceptions)
      if (implicitExceptions.has(path))
        appendCompletion(returns, captureCompletion(unknown(), path, "throw"));
    // Normal continuations own the post-call allocation state. Alias wrappers
    // below still conservatively reconcile captured bindings, but must not
    // make a definite getter/helper overwrite read its pre-call heap again.
    // Throw paths are exported separately with their own finalized heaps.
    const normalPaths = [
      ...(!completion ? [child] : []),
      ...returns
        .filter((value) => value.kind === "return")
        .map((value) => value.env),
    ];
    const normalHeap = new Map<number, HeapState>();
    if (!asynchronous && !generator)
      for (const id of new Set(
        normalPaths.flatMap((path) =>
          [...statesFor(path)]
            // A throw-only write still invalidates caller alias wrappers.
            // Restore the unchanged normal state for that allocation too.
            .filter(([id]) => (allocationMutation.get(id) ?? 0) > callEpoch)
            .map(([id]) => id),
        ),
      )) {
        const states = normalPaths.flatMap((path) => {
          const state = statesFor(path).get(id);
          return state ? [state] : [];
        });
        normalHeap.set(id, {
          value: joinValue(states.map((state) => state.value)),
          epoch: Math.max(...states.map((state) => state.epoch)),
        });
      }
    // Completed branches keep immutable return heaps. Their possible captured
    // writes still join into the caller's effect state, without rewriting the
    // value snapshots exported below.
    if (returns.length)
      merge(child, [
        ...(!completion ? [child] : []),
        ...returns.map((value) => value.env),
      ]);
    // Reconcile changed allocations anywhere in the copied invocation graph.
    // A member-read wrapper can share its property map without sharing its
    // revision scalar, so compare structural child references as well.
    const changed: [Value, Value][] = [];
    for (const [before, after] of copies) {
      if (!before.heapIds?.length) continue;
      const mapChanged =
        before.properties?.size !== after.properties?.size ||
        [...(before.properties ?? [])].some(
          ([key, value]) => after.properties?.get(key) !== copies.get(value),
        );
      const writesChanged =
        (before.unknownWrites?.length ?? 0) !==
          (after.unknownWrites?.length ?? 0) ||
        (before.unknownWrites ?? []).some(
          (write, index) =>
            after.unknownWrites?.[index]?.value !== copies.get(write.value) ||
            JSON.stringify([...(write.excludedKeys ?? [])].sort()) !==
              JSON.stringify(
                [...(after.unknownWrites?.[index]?.excludedKeys ?? [])].sort(),
              ),
        );
      const elementsChanged =
        before.elements?.length !== after.elements?.length ||
        (before.elements ?? []).some(
          (value, index) => after.elements?.[index] !== copies.get(value),
        );
      if (
        mapChanged ||
        writesChanged ||
        elementsChanged ||
        before.heapRevision !== after.heapRevision ||
        before.keyData !== after.keyData ||
        before.heapIds.some(
          (id) => (allocationMutation.get(id) ?? 0) > callEpoch,
        )
      )
        changed.push([
          before,
          joinValue([
            currentHeap(after, child),
            ...before.heapIds.flatMap((id) => {
              const state = statesFor(child).get(id);
              return state && state.epoch > callEpoch ? [state.value] : [];
            }),
          ]),
        ]);
      if (changed.length >= 512) {
        note("code_log_alias_set_limit");
        break;
      }
    }
    const pendingAliases = env.flatMap((scope) => [...scope.values()]);
    const aliases = new Set<Value>(changed.map(([before]) => before));
    const visited = new Set<Value>();
    while (pendingAliases.length && visited.size < 512) {
      const alias = pendingAliases.pop()!;
      if (visited.has(alias)) continue;
      visited.add(alias);
      aliases.add(alias);
      pendingAliases.push(
        ...(alias.properties?.values() ?? []),
        ...(alias.unknownWrites ?? []).map((write) => write.value),
      );
    }
    if (pendingAliases.length) note("code_log_alias_set_limit");
    for (const alias of aliases) {
      const updates = changed
        .filter(([before]) =>
          before.heapIds?.some((id) => alias.heapIds?.includes(id)),
        )
        .map(([, after]) => after);
      if (updates.length)
        Object.assign(alias, joinValue([alias, ...new Set(updates)]));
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
    // Explicit helper throws are possible caller completions too. Map their
    // captured bindings and allocation state back to the caller's scope before
    // a continuing call alternative can overwrite those effects.
    const target = completionTargets.at(-1);
    if (target && !asynchronous)
      for (const abrupt of returns.filter((value) => value.kind === "throw")) {
        const caller = clone(env);
        for (let index = 0; index < env.length; index++) {
          const capturedScope = abrupt.env.find(
            (scope) => origin(scope) === origin(env[index]!),
          );
          if (capturedScope)
            for (const name of caller[index]!.keys()) {
              const value = capturedScope.get(name);
              if (value) caller[index]!.set(name, value);
            }
        }
        heapStates.set(
          caller,
          new Map([...statesFor(caller), ...statesFor(abrupt.env)]),
        );
        for (const scope of caller)
          for (const [name, value] of scope)
            scope.set(name, currentHeap(value, caller));
        appendCompletion(target, {
          kind: "throw",
          value: currentHeap(abrupt.value, abrupt.env),
          env: caller,
        });
      }
    for (const [id, state] of normalHeap) statesFor(env).set(id, state);
    if (generator) return generator;
    if (!completion)
      appendCompletion(returns, captureCompletion(literal(undefined), child));
    const returned = returns.filter((value) => value.kind === "return");
    if (asynchronous) {
      // Async body failures reject a promise; they do not synchronously stop
      // the caller. Retain evaluated result/rejection candidates without
      // claiming promise scheduling, settlement or exact fulfillment shape.
      const candidates = [
        ...callArgs,
        ...returns.map(({ value, env }) => currentHeap(value, env)),
      ];
      return {
        ...unknown(candidates, child),
        definedness: "defined",
        truthiness: true,
        candidateInputs: boundedDeferredInputs(candidates),
        asyncRejections: boundedDeferredInputs(
          [
            ...returns
              .filter((value) => value.kind === "throw")
              .map(({ value, env }) => currentHeap(value, env)),
            ...returned.flatMap(
              ({ value, env }) => currentHeap(value, env).asyncRejections ?? [],
            ),
          ],
          true,
        ),
      };
    }
    // Escaping throws have already been adapted into caller completions above.
    // A callable with no normal completion cannot manufacture an undefined
    // return and allow the caller to continue evaluating its expression.
    if (completion && !returned.length) throw new StaticAbrupt([]);
    return returned.length
      ? joinValue(returned.map(({ value, env }) => currentHeap(value, env)))
      : literal(undefined);
  };
  const activeFunctions = new Set<Ast>();
  const serializationValue = (
    value: Value,
    env: Env,
    depth: number,
    active = new Set<Value>(),
    work = { nodes: 0 },
    applyToJSON = true,
    serializationKey = "",
  ): Value => {
    if (!value.properties && !value.accessors?.size && !value.elements)
      return value;
    if (++work.nodes > 512 || depth > 16 || !budget()) {
      note("code_log_serialization_limit");
      return unknown([value]);
    }
    // SerializeJSONProperty calls toJSON once. The returned object is then
    // serialized directly; its own toJSON is not called at this property.
    if (applyToJSON) {
      const custom = propertyValue(value, "toJSON", env, depth + 1);
      // Get(toJSON) may mutate the receiver even when it returns a noncallable.
      // Its effects precede the enumerable-key snapshot taken below.
      value = currentHeap(value, env);
      if (custom?.functions?.length) {
        const returns = invokeAlternatives(
          custom.functions,
          [literal(serializationKey)],
          env,
          depth + 1,
          value,
          custom.unresolvedCallable || custom.possibleNoncallable
            ? [value]
            : [],
        );
        note("code_log_serialization_custom_unresolved");
        return unknown([
          ...returns.map((returned) =>
            serializationValue(
              returned,
              env,
              depth + 1,
              active,
              work,
              false,
              serializationKey,
            ),
          ),
        ]);
      }
    }
    // Only containers whose contents are being traversed belong to the cycle
    // stack. Returning this from toJSON is valid until a child points back.
    if (
      active.has(value) ||
      [...active].some((parent) =>
        parent.heapIds?.some((id) => value.heapIds?.includes(id)),
      )
    ) {
      note("code_log_serialization_cycle");
      return unknown([value]);
    }
    active.add(value);
    try {
      const properties = value.elements
        ? new Map(value.elements.map((child, index) => [String(index), child]))
        : new Map(value.properties);
      const keys = value.elements ? [...properties.keys()] : orderedKeys(value);
      for (const key of keys) {
        const current = currentHeap(value, env);
        const child = propertyValue(current, key, env, depth + 1);
        if (current.accessors?.get(key)?.get?.length)
          note("code_log_serialization_accessor_effect");
        properties.set(
          key,
          serializationValue(child, env, depth + 1, active, work, true, key),
        );
      }
      return {
        ...value,
        properties,
        accessors: undefined,
        elements: value.elements?.map(
          (child, index) => properties.get(String(index)) ?? child,
        ),
      };
    } finally {
      active.delete(value);
    }
  };
  const callbackDependencies = (
    args: Value[],
    receiver: Value | undefined,
    env: Env,
    depth: number,
  ): Value[] => {
    const results: Value[] = [];
    const inputs = [...args, ...(receiver ? [receiver] : [])];
    const rejected = inputs.flatMap(
      (value) => currentHeap(value, env).asyncRejections ?? [],
    );
    for (const arg of args)
      for (const fn of arg.functions ?? []) {
        note("code_log_call_unresolved");
        // An unresolved consumer does not certify callback cardinality. Use
        // the existing optional-prefix/overflow lane for every formal and rest
        // binding, while ordinary direct calls retain exact missing arguments.
        const possible = unknown(inputs, env);
        const required = Array.isArray(fn.fn.params) ? fn.fn.params.length : 0;
        const callbackArgs: Value[] = Array.from(
          { length: Math.min(128, Math.max(1, required)) },
          () => ({ ...possible, argumentMaybe: true }),
        );
        callbackArgs.push({
          ...possible,
          argumentTail: true,
          argumentMaybe: true,
        });
        const branch = clone(env);
        const failures: AbruptCompletion[] = [];
        completionTargets.push(failures);
        let callback: ReturnType<typeof attemptValue>;
        try {
          callback = attemptValue(() =>
            callFunction(fn, callbackArgs, branch, depth + 1),
          );
        } finally {
          completionTargets.pop();
        }
        if ("abrupt" in callback)
          for (const completion of callback.abrupt.completions)
            appendCompletion(failures, completion);
        else results.push(currentHeap(callback.value, branch));
        // Unknown consumers may invoke synchronously or convert a failure to a
        // later rejection. Preserve both dependencies without claiming either
        // scheduling behavior. These completions already use caller scopes.
        rejected.push(
          ...failures
            .filter((value) => value.kind === "throw")
            .map(({ value, env }) => currentHeap(value, env)),
        );
        retainAbrupt(new StaticAbrupt(failures));
        merge(env, [env, branch]);
      }
    if (rejected.length)
      results.push({
        ...unknown(rejected, env),
        asyncRejections: boundedDeferredInputs(rejected, true),
      });
    return compactAlternatives(results);
  };
  const includeCallbackResults = (
    base: Value,
    results: Value[],
    env: Env,
  ): Value => {
    if (!results.length) return base;
    const candidates = [base, ...results];
    const rejections = results.flatMap((value) => value.asyncRejections ?? []);
    return {
      ...unknown(candidates, env),
      candidateInputs: boundedDeferredInputs(candidates),
      ...(rejections.length
        ? { asyncRejections: boundedDeferredInputs(rejections, true) }
        : {}),
    };
  };
  const expr = (ast: unknown, env: Env, depth = 0): Value => {
    if (!object(ast) || !budget() || depth > 32) {
      note("code_logging_scope_unresolved");
      return unknown(env.flatMap((scope) => [...scope.values()]));
    }
    if (ast.type === "CodeEffectValue") return ast.value as Value;
    if (ast.type === "Literal")
      return {
        data: host.evaluate(ast),
        definedness: "defined",
        truthiness: Boolean(ast.value),
      };
    if (ast.type === "UnaryExpression" && ast.operator === "void") {
      expr(ast.argument, env, depth + 1);
      return literal(undefined);
    }
    if (ast.type === "UnaryExpression" && ast.operator === "delete") {
      const target = ast.argument;
      if (object(target) && target.type === "ChainExpression") {
        const skipped: Env[] = [];
        optionalChainPaths.push(skipped);
        try {
          const value = expr(
            { ...ast, argument: target.expression },
            env,
            depth + 1,
          );
          if (skipped.length) merge(env, [...skipped, clone(env)]);
          return value;
        } catch (failure) {
          if (failure === optionalShortCircuit) {
            if (skipped.length) merge(env, [...skipped, clone(env)]);
            return literal(true);
          }
          if (failure instanceof StaticAbrupt && skipped.length) {
            retainAbrupt(failure);
            merge(env, skipped);
            return literal(true);
          }
          throw failure;
        } finally {
          optionalChainPaths.pop();
        }
      }
      if (!object(target) || target.type !== "MemberExpression") {
        if (object(target) && target.type === "Identifier")
          return literal(!lookup(env, String(target.name)));
        expr(target, env, depth + 1);
        return literal(true);
      }
      const receiver = expr(target.object, env, depth + 1);
      if (target.optional === true) optionalChainCheck(receiver, env);
      const computed = target.computed
        ? expr(target.property, env, depth + 1).data.constant
        : undefined;
      const key =
        keyOf(target) ??
        (typeof computed === "string" || typeof computed === "number"
          ? String(computed)
          : undefined);
      const current = currentHeap(receiver, env);
      if (propertyReadMayThrow(current)) observeFailure(current, env);
      if (
        key === undefined ||
        !current.properties ||
        !current.heapIds?.length
      ) {
        note("code_log_delete_target_unresolved");
        recordExceptionSnapshot(env);
        return unknown();
      }
      if (current.elements && key === "length") {
        note("code_log_delete_target_unresolved");
        recordExceptionSnapshot(env, true);
        return unknown();
      }
      if (uncertainDescriptors(current)) {
        note("code_log_delete_target_unresolved");
        recordExceptionSnapshot(env, true);
      }
      mutateOwnProperties(current, env, (value) => {
        value.properties!.delete(key);
        value.accessors?.delete(key);
        value.propertyOrder = value.propertyOrder?.filter(
          (name) => name !== key,
        );
        value.excludedUnknownKeys = new Set([
          ...(value.excludedUnknownKeys ?? []),
          key,
        ]);
        if (
          value.elements &&
          /^(?:0|[1-9]\d*)$/.test(key) &&
          Number(key) < value.elements.length
        )
          value.elements[Number(key)] = literal(undefined);
      });
      recordExceptionSnapshot(env);
      return uncertainDescriptors(current) ? unknown() : literal(true);
    }
    if (ast.type === "ThisExpression") return lookup(env, "this") ?? unknown();
    if (ast.type === "AwaitExpression") {
      const awaited = currentHeap(expr(ast.argument, env, depth + 1), env);
      note("code_log_async_resumption_unresolved");
      if (awaited.asyncRejections?.length)
        retainAbrupt(
          new StaticAbrupt([
            captureCompletion(
              unknown(awaited.asyncRejections, env),
              env,
              "throw",
            ),
          ]),
        );
      // Await can reject using known evaluated payloads. Its normal result is
      // still a bounded dependency summary, not an exact settlement model.
      return { ...unknown([awaited], env), candidateInputs: [awaited] };
    }
    if (ast.type === "ArrayExpression" && Array.isArray(ast.elements)) {
      const elements: Value[] = [],
        uncertain: Value[] = [];
      let unknownExtent = false;
      for (const element of ast.elements) {
        const spread = object(element) && element.type === "SpreadElement";
        let value =
          element === null
            ? literal(undefined)
            : expr(spread ? element.argument : element, env, depth + 1);
        if (spread) value = currentHeap(value, env);
        if (
          spread &&
          (!value.elements ||
            value.unknownWrites?.length ||
            value.arrayExtentUncertain)
        ) {
          if (!value.elements) observeFailure(value, env);
          unknownExtent = true;
          if (value.generatorInputs) {
            note("code_log_generator_resumption_unresolved");
            uncertain.push(...generatorCandidates(value.generatorInputs, env));
          } else uncertain.push(...uncertainSpreadValues(value));
          note("code_log_spread_arity_unresolved");
        } else {
          const items = spread ? value.elements! : [value];
          if (unknownExtent) uncertain.push(...items);
          else elements.push(...items);
        }
      }
      const array = arrayValue(
        elements.map((value) => currentHeap(value, env)),
      );
      if (unknownExtent) {
        array.arrayExtentUncertain = true;
        array.properties!.set("length", unknown());
      }
      if (uncertain.length)
        array.unknownWrites = [
          ...(array.unknownWrites ?? []),
          candidateWrite(
            unknown(
              uncertain.map((value) => currentHeap(value, env)),
              env,
            ),
          ),
        ];
      return array;
    }
    if (ast.type === "Identifier" && typeof ast.name === "string") {
      const local = lookup(env, ast.name);
      if (local) return local;
      if (ast.name === "undefined") return literal(undefined);
      if (ast.name === "console")
        return {
          ...literal(undefined),
          console: "object",
          definedness: "defined",
          truthiness: true,
        };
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
        definedness: "defined",
        truthiness: true,
        functions: [{ fn: ast, closure: [...env] }],
      };
    if (ast.type === "ChainExpression") {
      const skipped: Env[] = [];
      optionalChainPaths.push(skipped);
      try {
        const value = expr(ast.expression, env, depth + 1);
        if (!skipped.length) return value;
        merge(env, [...skipped, clone(env)]);
        return joinValue([value, literal(undefined)]);
      } catch (failure) {
        if (failure === optionalShortCircuit) {
          if (skipped.length) merge(env, [...skipped, clone(env)]);
          return literal(undefined);
        }
        if (failure instanceof StaticAbrupt && skipped.length) {
          retainAbrupt(failure);
          merge(env, skipped);
          return literal(undefined);
        }
        throw failure;
      } finally {
        optionalChainPaths.pop();
      }
    }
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
      ) {
        // Runtime input chains can encounter a missing/null intermediate.
        recordExceptionSnapshot(env, true);
        return { data: host.evaluate(ast) };
      }
      let receiver = expr(ast.object, env, depth + 1);
      if (ast.optional === true) optionalChainCheck(receiver, env);
      const key = keyOf(ast);
      const property =
        ast.computed && key === undefined
          ? marker(expr(ast.property, env, depth + 1).data)
          : ast.property;
      // The reference is retained before the key, but its property is read
      // afterwards. Key effects may have replaced the environment's heap.
      receiver = ast.computed
        ? currentHeap(receiver, env)
        : currentRoot(receiver, env);
      if (propertyReadMayThrow(receiver)) observeFailure(receiver, env);
      if (
        receiver.generatorInputs &&
        ["next", "return", "throw"].includes(key ?? "")
      ) {
        note("code_log_generator_resumption_unresolved");
        const ordinary = propertyValue(receiver, key!, env, depth);
        return {
          ...joinValue([
            ordinary,
            unknown(
              receiver.generatorInputs.map((value) => currentHeap(value, env)),
              env,
            ),
          ]),
          receiver,
          generatorResume: receiver.generatorInputs,
        };
      }
      if (key === undefined) note("code_log_dynamic_property_unresolved");
      if (key !== undefined) {
        if (
          ((receiver.console === "object" || receiver.console === "both") &&
            methods.has(key)) ||
          receiver.properties?.has(key) ||
          receiver.unknownWrites?.length ||
          receiver.accessors?.has(key)
        )
          return {
            ...propertyValue(receiver, key, env, depth),
            receiverData: materialize(receiver),
            receiver,
          };
        if (
          ast.object.type === "Identifier" &&
          ast.object.name === "globalThis" &&
          !lookup(env, "globalThis") &&
          key === "console"
        )
          return {
            ...literal(undefined),
            console: "object",
            definedness: "defined",
            truthiness: true,
          };
      }
      if (key === undefined && receiver.accessors?.size) {
        return {
          ...dynamicPropertyValue(receiver, env, depth),
          receiverData: materialize(currentHeap(receiver, env)),
          receiver,
        };
      }
      const receiverData = materialize(receiver);
      return {
        receiverData,
        receiver,
        unresolvedCallable: true,
        data: host.evaluate({
          ...ast,
          object: marker(materialize({ ...receiver, keyData: undefined })),
          property,
        }),
      };
    }
    if (ast.type === "ObjectExpression" && Array.isArray(ast.properties)) {
      const properties = new Map<string, Value>();
      const accessors = new Map<string, Accessor>();
      const unknownWrites: CandidateWrite<Value>[] = [];
      const keyFacts: AbstractValue[] = [];
      const excludedUnknownKeys = new Set<string>();
      const propertyOrder: string[] = [];
      const rebuilt = ast.properties.map((p) => {
        if (!object(p)) return p;
        if (p.type === "SpreadElement") {
          const copied = copyOwnProperties(
            expr(p.argument, env, depth + 1),
            env,
            depth,
          );
          // Exclusions belong to the writes they mask. A missing source key
          // does not overwrite an earlier destination write at that key.
          const previous = maskCandidateWrites(
            unknownWrites,
            excludedUnknownKeys,
          );
          unknownWrites.splice(0, unknownWrites.length, ...previous);
          excludedUnknownKeys.clear();
          for (const [key, child] of copied.properties ?? []) {
            properties.set(key, child);
            accessors.delete(key);
            if (!propertyOrder.includes(key)) propertyOrder.push(key);
          }
          if (!copied.completeProperties || copied.unknownWrites?.length) {
            // Spread creates data properties, including an unknown key that
            // may replace any accessor already installed in this literal.
            for (const [name, descriptor] of accessors)
              accessors.set(name, { ...descriptor, mayHaveData: true });
            if (!copied.completeProperties)
              unknownWrites.push(
                candidateWrite(
                  unknown([{ ...copied, keyData: undefined }]),
                  copied.excludedUnknownKeys,
                ),
              );
          }
          unknownWrites.push(
            ...maskCandidateWrites(
              copied.unknownWrites ?? [],
              copied.excludedUnknownKeys ?? [],
            ),
          );
          for (const key of copied.properties?.keys() ?? [])
            excludedUnknownKeys.add(key);
          if (copied.keyData) keyFacts.push(copied.keyData);
          return { ...p, argument: marker(materialize(copied)) };
        }
        const computedKey = p.computed
          ? expr(p.key, env, depth + 1)
          : undefined;
        const value = expr(p.value, env, depth + 1);
        const key = object(p.key)
          ? p.computed
            ? p.key.value
            : (p.key.name ?? p.key.value)
          : undefined;
        if (typeof key === "string" || typeof key === "number") {
          excludedUnknownKeys.add(String(key));
          if (!propertyOrder.includes(String(key)))
            propertyOrder.push(String(key));
          if ((p.kind === "get" || p.kind === "set") && value.functions?.[0]) {
            properties.delete(String(key));
            accessors.set(String(key), {
              ...accessors.get(String(key)),
              mayHaveData: false,
              [p.kind]: [value.functions[0]],
            });
            return {
              ...p,
              kind: "init",
              value: marker(host.literal(undefined)),
            };
          }
          accessors.delete(String(key));
          properties.set(String(key), value);
        } else {
          const previous = maskCandidateWrites(
            unknownWrites,
            excludedUnknownKeys,
          );
          unknownWrites.splice(0, unknownWrites.length, ...previous);
          excludedUnknownKeys.clear();
          note("code_log_dynamic_literal_key_unresolved");
          unknownWrites.push(candidateWrite(value));
          if (computedKey) keyFacts.push(materialize(computedKey));
          for (const [name, descriptor] of accessors)
            accessors.set(name, { ...descriptor, mayHaveData: true });
          // Unknown key extent lives in unknownWrites, as for dynamic member
          // assignment; keep the known local reference map authoritative.
        }
        return { ...p, value: marker(value.data) };
      });
      for (const [key, value] of properties)
        properties.set(key, currentHeap(value, env));
      return {
        data: host.evaluate({ ...ast, properties: rebuilt }),
        properties,
        accessors,
        unknownWrites: mapCandidateWrites(unknownWrites, (value) =>
          currentHeap(value, env),
        ),
        excludedUnknownKeys,
        keyData: keyFacts.length ? host.union(keyFacts) : undefined,
        propertyOrder,
        // Fallback partitions represent unknown spread contents, so this
        // constructed object's current contents remain fully represented.
        completeProperties: true,
        heapIds: [heapIdentity++],
        definedness: "defined",
        truthiness: true,
      };
    }
    if (ast.type === "UpdateExpression" && object(ast.argument)) {
      const target = ast.argument;
      const receiver =
        target.type === "MemberExpression" && object(target.object)
          ? expr(target.object, env, depth + 1)
          : undefined;
      const keyValue =
        receiver && target.computed
          ? expr(target.property, env, depth + 1)
          : undefined;
      const computed = keyValue?.data.constant;
      const key =
        keyOf(target) ??
        (typeof computed === "string" || typeof computed === "number"
          ? String(computed)
          : undefined);
      const current = receiver ? currentHeap(receiver, env) : undefined;
      if (current && propertyReadMayThrow(current))
        observeFailure(current, env);
      const previous = current
        ? key === undefined
          ? dynamicPropertyValue(current, env, depth)
          : propertyValue(current, key, env, depth)
        : expr(target, env, depth + 1);
      const facts = materialize(currentHeap(previous, env));
      const constant = previous.data.constant;
      const exact = typeof constant === "number" && Number.isFinite(constant);
      if (!exact) note("code_logging_scope_unresolved");
      const numeric = (value: number): Value => ({
        data: { ...host.union([facts, host.literal(value)]), constant: value },
        definedness: "defined",
        truthiness: Boolean(value),
      });
      const before = exact
        ? numeric(constant)
        : {
            data: host.unknown("code_logging_scope_unresolved", [facts]),
            definedness: "defined" as const,
          };
      const after = exact
        ? numeric(constant + (ast.operator === "++" ? 1 : -1))
        : before;
      expr(
        {
          type: "AssignmentExpression",
          operator: "=",
          left: receiver
            ? {
                ...target,
                object: { type: "CodeEffectValue", value: receiver },
                computed: true,
                property:
                  key === undefined
                    ? { type: "CodeEffectValue", value: keyValue ?? unknown() }
                    : { type: "Literal", value: key },
              }
            : target,
          right: { type: "CodeEffectValue", value: after },
        },
        env,
        depth + 1,
      );
      return ast.prefix ? after : before;
    }
    if (ast.type === "AssignmentExpression" && object(ast.left)) {
      // Evaluating a computed reference can itself log or assign locals. The
      // write remains conservative, but those effects precede the RHS.
      let receiver = object(ast.left.object)
        ? expr(ast.left.object, env, depth + 1)
        : undefined;
      const keyValue = ast.left.computed
        ? expr(ast.left.property, env, depth + 1)
        : undefined;
      const computedKey = keyValue?.data.constant;
      const key =
        keyOf(ast.left) ??
        (typeof computedKey === "string" || typeof computedKey === "number"
          ? String(computedKey)
          : undefined);
      const keyData =
        key === undefined && keyValue ? materialize(keyValue) : undefined;
      if (receiver) receiver = currentHeap(receiver, env);
      if (receiver && ast.operator !== "=" && propertyReadMayThrow(receiver))
        observeFailure(receiver, env);
      const before = receiver
        ? key !== undefined
          ? ast.operator === "="
            ? literal(undefined)
            : propertyValue(receiver, key, env, depth)
          : ast.operator === "="
            ? literal(undefined)
            : dynamicPropertyValue(receiver, env, depth)
        : ast.left.type === "Identifier"
          ? (lookup(env, String(ast.left.name)) ?? unknown())
          : unknown();
      if (["&&=", "||=", "??="].includes(String(ast.operator))) {
        const takeRight = logicalRight(
          before,
          String(ast.operator).slice(0, -1),
        );
        if (takeRight === false) return before;
        // Reuse the evaluated reference, including its key and getter effects.
        // The synthesized plain assignment performs only RHS and PutValue.
        const put = (path: Env, selectedReceiver: Value | undefined): Value =>
          expr(
            {
              ...ast,
              operator: "=",
              left: receiver
                ? {
                    ...(ast.left as Ast),
                    object: {
                      type: "CodeEffectValue",
                      value: selectedReceiver,
                    },
                    computed: true,
                    property:
                      key === undefined
                        ? {
                            type: "CodeEffectValue",
                            value: keyValue ?? unknown(),
                          }
                        : { type: "Literal", value: key },
                  }
                : ast.left,
            },
            path,
            depth + 1,
          );
        if (takeRight === true) return put(env, receiver);
        const copies = new Map<Value, Value>();
        const branch = clone(env, copies);
        const evaluated = attemptValue(() =>
          put(
            branch,
            receiver && (copies.get(receiver) ?? currentHeap(receiver, branch)),
          ),
        );
        if ("abrupt" in evaluated) {
          retainAbrupt(evaluated.abrupt);
          return before;
        }
        merge(env, [env, branch]);
        return joinValue([before, evaluated.value]);
      }
      let value = expr(ast.right, env, depth + 1);
      if (receiver) receiver = currentHeap(receiver, env);
      if (receiver && propertyReadMayThrow(receiver))
        observeFailure(receiver, env);
      if (ast.operator !== "=")
        value = {
          data: host.union([
            materialize(currentHeap(before, env)),
            materialize(currentHeap(value, env)),
          ]),
        };
      const assignmentResult = value;
      if (ast.left.type === "ArrayPattern" || ast.left.type === "ObjectPattern")
        assignPattern(ast.left, value, env);
      else if (
        ast.left.type === "Identifier" &&
        typeof ast.left.name === "string"
      )
        assign(ast.left.name, value, env);
      else {
        if (receiver && uncertainDescriptors(receiver))
          recordExceptionSnapshot(env, true);
        if (receiver?.elements && key === "length") {
          const primitive =
            !value.heapIds?.length &&
            !value.properties &&
            !value.elements &&
            !value.functions?.length &&
            !value.console &&
            (value.data.constant !== undefined ||
              value.definedness === "undefined");
          const length = primitive ? Number(value.data.constant) : undefined;
          if (length !== undefined) {
            if (!Number.isInteger(length) || length < 0 || length > 4294967295)
              throw new StaticAbrupt([
                captureCompletion(unknown(), env, "throw"),
              ]);
            value = literal(length);
            receiver = mutateOwnProperties(receiver, env, (array) => {
              for (const name of array.properties!.keys())
                if (
                  /^(?:0|[1-9]\d*)$/.test(name) &&
                  Number(name) < 4294967295 &&
                  Number(name) >= length
                )
                  array.properties!.delete(name);
              array.propertyOrder = array.propertyOrder?.filter(
                (name) =>
                  !/^(?:0|[1-9]\d*)$/.test(name) ||
                  Number(name) >= 4294967295 ||
                  Number(name) < length,
              );
              array.elements = array.elements!.slice(0, length);
              // Only exact high-index writes are removed by a definite cut.
              // Unknown-key, named and remapped candidates remain conservative.
              array.unknownWrites = array.unknownWrites?.filter(
                (write) =>
                  write.arrayIndex === undefined || write.arrayIndex < length,
              );
              while (array.elements.length < Math.min(length, 128))
                array.elements.push(literal(undefined));
              if (length > 128 || array.unknownWrites?.length) {
                note("code_log_array_length_unresolved");
                array.arrayExtentUncertain = true;
              }
            });
          } else {
            note("code_log_array_length_unresolved");
            value = unknown([value]);
          }
        }
        const setter =
          key === undefined ? undefined : receiver?.accessors?.get(key)?.set;
        if (setter?.length && receiver)
          invokeAlternatives(
            setter,
            [value],
            env,
            depth + 1,
            receiver,
            key !== undefined && ordinaryWritePossible(receiver, key)
              ? [literal(undefined)]
              : [],
          );
        if (receiver) receiver = currentHeap(receiver, env);
        if (
          receiver?.properties &&
          key !== undefined &&
          ordinaryWritePossible(receiver, key)
        ) {
          const growLength = (array: Value, weak: boolean): void => {
            if (
              !array.elements ||
              !array.properties ||
              !/^(?:0|[1-9]\d*)$/.test(key) ||
              Number(key) >= 4294967295
            )
              return;
            const prior = array.properties.get("length") ?? unknown();
            const next =
              typeof prior.data.constant === "number"
                ? literal(Math.max(prior.data.constant, Number(key) + 1))
                : { ...unknown([prior]), truthiness: true };
            array.properties.set(
              "length",
              weak || uncertainDescriptors(array)
                ? joinValue([prior, next])
                : next,
            );
          };
          growLength(receiver, (receiver.heapIds?.length ?? 0) > 1);
          const previous = receiver.properties.get(key);
          receiver.heapRevision = (receiver.heapRevision ?? 0) + 1;
          markHeapWrite(receiver, env);
          receiver.properties.set(
            key,
            ((receiver.heapIds?.length ?? 0) > 1 ||
              uncertainDescriptors(receiver)) &&
              previous
              ? joinValue([previous, value])
              : value,
          );
          if (receiver.heapIds?.length === 1 && !uncertainDescriptors(receiver))
            receiver.excludedUnknownKeys = new Set([
              ...(receiver.excludedUnknownKeys ?? []),
              key,
            ]);
          if (
            receiver.elements &&
            /^(?:0|[1-9]\d*)$/.test(key) &&
            Number(key) < 128
          ) {
            while (receiver.elements.length <= Number(key))
              receiver.elements.push(literal(undefined));
            receiver.elements[Number(key)] = receiver.properties.get(key)!;
          }
          if (
            receiver.elements &&
            /^(?:0|[1-9]\d*)$/.test(key) &&
            Number(key) >= 128 &&
            Number(key) < 4294967295
          ) {
            note("code_log_array_element_limit");
            addUnknownWrites(receiver, [value], Number(key));
          }
          // A branch can retain a possible alias without sharing the joined
          // object instance. Weakly update all overlapping allocation sets.
          const pending = env.flatMap((scope) => [...scope.values()]),
            seen = new Set<Value>();
          while (pending.length && seen.size < 512) {
            const alias = pending.pop()!;
            if (seen.has(alias)) continue;
            seen.add(alias);
            if (
              alias !== receiver &&
              alias.heapIds?.some((id) => receiver!.heapIds?.includes(id)) &&
              ordinaryWritePossible(alias, key)
            ) {
              growLength(
                alias,
                alias.heapIds?.length !== 1 || receiver.heapIds?.length !== 1,
              );
              const prior = alias.properties?.get(key);
              if (alias.properties)
                alias.properties.set(
                  key,
                  prior &&
                    (alias.heapIds?.length !== 1 ||
                      receiver.heapIds?.length !== 1 ||
                      uncertainDescriptors(alias))
                    ? joinValue([prior, value])
                    : value,
                );
              else addUnknownWrites(alias, [value]);
              if (
                alias.properties &&
                alias.heapIds?.length === 1 &&
                receiver.heapIds?.length === 1 &&
                !uncertainDescriptors(alias)
              )
                alias.excludedUnknownKeys = new Set([
                  ...(alias.excludedUnknownKeys ?? []),
                  key,
                ]);
              if (
                alias.elements &&
                /^(?:0|[1-9]\d*)$/.test(key) &&
                Number(key) < 128
              ) {
                while (alias.elements.length <= Number(key))
                  alias.elements.push(literal(undefined));
                alias.elements[Number(key)] =
                  alias.properties?.get(key) ?? value;
              }
              if (
                alias.elements &&
                /^(?:0|[1-9]\d*)$/.test(key) &&
                Number(key) >= 128 &&
                Number(key) < 4294967295
              )
                addUnknownWrites(alias, [value], Number(key));
            }
            pending.push(
              ...(alias.properties?.values() ?? []),
              ...(alias.unknownWrites ?? []).map((write) => write.value),
            );
          }
          if (pending.length) note("code_log_alias_set_limit");
        } else if (
          receiver &&
          !setter?.length &&
          (key === undefined || ordinaryWritePossible(receiver, key))
        ) {
          receiver.heapRevision = (receiver.heapRevision ?? 0) + 1;
          markHeapWrite(receiver, env);
          note(
            key === undefined
              ? "code_log_dynamic_accessor_unresolved"
              : "code_log_alias_mutation_unresolved",
          );
          const writes = [value];
          if (keyData)
            receiver.keyData = host.union([
              ...(receiver.keyData ? [receiver.keyData] : []),
              keyData,
            ]);
          addUnknownWrites(receiver, writes);
          if (key === undefined && receiver.elements)
            receiver.properties?.set("length", unknown());
          const pending = env.flatMap((scope) => [...scope.values()]),
            seen = new Set<Value>();
          while (pending.length && seen.size < 512) {
            const alias = pending.pop()!;
            if (seen.has(alias)) continue;
            seen.add(alias);
            if (
              alias !== receiver &&
              alias.heapIds?.some((id) => receiver!.heapIds?.includes(id))
            ) {
              addUnknownWrites(alias, writes);
              if (keyData)
                alias.keyData = host.union([
                  ...(alias.keyData ? [alias.keyData] : []),
                  keyData,
                ]);
            }
            pending.push(
              ...(alias.properties?.values() ?? []),
              ...(alias.unknownWrites ?? []).map((write) => write.value),
            );
          }
          if (pending.length) note("code_log_alias_set_limit");
          if (key === undefined) {
            const setters = [...(receiver.accessors?.values() ?? [])].flatMap(
              (descriptor) => descriptor.set ?? [],
            );
            if (setters.length)
              invokeAlternatives(setters, [value], env, depth + 1, receiver, [
                literal(undefined),
              ]);
          }
        }
      }
      recordExceptionSnapshot(env);
      return assignmentResult;
    }
    if (
      (ast.type === "CallExpression" || ast.type === "NewExpression") &&
      Array.isArray(ast.arguments)
    ) {
      if (ast.type === "NewExpression") note("code_log_call_unresolved");
      if (object(ast.callee)) {
        if (
          ast.callee.type === "Identifier" &&
          ast.callee.name === "Proxy" &&
          !lookup(env, "Proxy")
        )
          note("code_log_proxy_effect_unresolved");
        if (
          ast.callee.type === "MemberExpression" &&
          object(ast.callee.object) &&
          ast.callee.object.type === "Identifier" &&
          ast.callee.object.name === "Object" &&
          !lookup(env, "Object") &&
          ["create", "setPrototypeOf"].includes(keyOf(ast.callee) ?? "")
        )
          note("code_log_prototype_effect_unresolved");
      }
      const callee = expr(ast.callee, env, depth + 1);
      if (ast.optional === true) optionalChainCheck(callee, env);
      const args: Value[] = [];
      let unknownStart: number | undefined;
      const uncertain: Value[] = [];
      for (const argument of ast.arguments) {
        const spread = object(argument) && argument.type === "SpreadElement";
        let value = expr(spread ? argument.argument : argument, env, depth + 1);
        if (spread) value = currentHeap(value, env);
        if (
          spread &&
          (!value.elements ||
            value.unknownWrites?.length ||
            value.arrayExtentUncertain)
        ) {
          if (!value.elements) observeFailure(value, env);
          unknownStart ??= args.length;
          note("code_log_spread_arity_unresolved");
          if (!value.elements) note("code_log_iterator_effect_unresolved");
          if (value.generatorInputs) {
            note("code_log_generator_resumption_unresolved");
            uncertain.push(...generatorCandidates(value.generatorInputs, env));
          } else uncertain.push(...uncertainSpreadValues(value));
        } else {
          const items = spread ? value.elements! : [value];
          args.push(...items);
          if (unknownStart !== undefined) uncertain.push(...items);
        }
      }
      // Refresh identities while they still exist, before metadata-only
      // uncertain/overflow summaries collapse allocation references.
      for (let index = 0; index < args.length; index++)
        if (args[index]) args[index] = currentHeap(args[index]!, env);
      if (unknownStart !== undefined) {
        const possible = unknown(
          uncertain.map((value) => currentHeap(value, env)),
        );
        const required = Math.max(
          args.length,
          ...(callee.functions ?? []).map((fn) =>
            Array.isArray(fn.fn.params) ? fn.fn.params.length : 0,
          ),
        );
        for (
          let index = unknownStart;
          index < Math.min(128, required + 1);
          index++
        )
          args[index] = { ...possible, argumentMaybe: true };
        // Unknown cardinality can reach beyond the tracked prefix even when
        // the spread began at zero. Keep a distinct optional suffix lane.
        args[128] = {
          ...unknown([possible, ...args.slice(128).filter(Boolean)]),
          argumentTail: true,
          argumentMaybe: true,
        };
      }
      // One overflow lane follows the 128 tracked positions. Fixed parameters
      // and rest bindings beyond the cap conservatively consume that lane.
      if (args.length > 128) {
        note("code_log_call_argument_limit");
        args.splice(128, args.length - 128, {
          ...unknown(
            args.slice(128).filter((value): value is Value => Boolean(value)),
          ),
          argumentTail: true,
        });
      }
      // Arguments that are object references observe helper-induced heap joins
      // from later arguments. Primitive/property-read values remain snapshots.
      for (let index = 0; index < args.length; index++)
        args[index] = args[index]
          ? currentHeap(args[index]!, env)
          : literal(undefined);
      const receiver = callee.receiver
        ? currentHeap(callee.receiver, env)
        : undefined;
      const memberInvocation =
        object(ast.callee) && ast.callee.type === "MemberExpression";
      const unresolvedCopies = new Map<Value, Value>();
      const unresolvedPath =
        callee.unresolvedCallable &&
        (callee.functions?.length || callee.console || callee.generatorResume)
          ? clone(env, unresolvedCopies)
          : undefined;
      const returns: Value[] = [];
      if (callee.generatorResume) {
        note("code_log_generator_resumption_unresolved");
        returns.push(
          unknown(
            [...generatorCandidates(callee.generatorResume, env), ...args],
            env,
          ),
        );
        if (
          !callee.functions?.length &&
          !callee.console &&
          !callee.unresolvedCallable
        )
          return joinValue(returns);
      }
      if (callee.console === "method" || callee.console === "both") {
        for (const arg of args)
          appendResult(result.arguments, arg, "log_argument_limit");
        returns.push(literal(undefined));
      }
      if (callee.functions?.length) {
        const ordinaryContinuation = returns.length > 0;
        const branches: Env[] = [];
        const failures: AbruptCompletion[] = [];
        for (const fn of callee.functions) {
          const copies = new Map<Value, Value>();
          const branch = clone(env, copies);
          const evaluated = attemptValue(() =>
            callFunction(
              fn,
              args,
              branch,
              depth + 1,
              object(ast.callee) && ast.callee.type === "MemberExpression"
                ? receiver && (copies.get(receiver) ?? receiver)
                : undefined,
            ),
          );
          if ("abrupt" in evaluated)
            failures.push(...evaluated.abrupt.completions);
          else {
            returns.push(evaluated.value);
            branches.push(branch);
          }
        }
        if (!returns.length && !callee.unresolvedCallable)
          throw new StaticAbrupt(failures);
        retainAbrupt(new StaticAbrupt(failures));
        if (branches.length)
          merge(env, ordinaryContinuation ? [env, ...branches] : branches);
      }
      if (
        returns.length ||
        (callee.functions?.length && callee.unresolvedCallable)
      ) {
        // A modeled callable can share a branch with an unresolved one. Keep
        // that gap even though the modeled alternative produced an effect.
        if (callee.unresolvedCallable) {
          const branch = unresolvedPath ?? clone(env, unresolvedCopies);
          const possibleArgs = args.map(
            (arg) => unresolvedCopies.get(arg) ?? arg,
          );
          const possibleReceiver =
            memberInvocation && receiver
              ? (unresolvedCopies.get(receiver) ?? receiver)
              : undefined;
          unknownCallEffects(possibleReceiver, possibleArgs, branch);
          recordExceptionSnapshot(branch, true);
          note("code_log_call_unresolved");
          returns.push(
            includeCallbackResults(
              unknown(
                [
                  ...possibleArgs,
                  ...(possibleReceiver ? [possibleReceiver] : []),
                ],
                branch,
              ),
              callbackDependencies(
                possibleArgs,
                possibleReceiver,
                branch,
                depth,
              ),
              branch,
            ),
          );
          merge(env, [env, branch]);
        }
        return joinValue(returns);
      }
      // Preserve n8n/JSON/string built-in semantics using the common evaluator.
      const original = object(ast.callee) ? ast.callee : {};
      let evaluatedArgs = args;
      if (
        original.type === "MemberExpression" &&
        object(original.object) &&
        original.object.type === "Identifier" &&
        original.object.name === "JSON" &&
        !lookup(env, "JSON") &&
        keyOf(original) === "stringify" &&
        args[0]
      ) {
        args[0] = serializationValue(args[0], env, depth + 1);
        if (args[1] && args[1].data.constant !== null)
          note("code_log_serialization_replacer_unresolved");
        // Arguments were already evaluated for effects. A null replacer and
        // fixed numeric/whitespace indentation do not alter item selection or
        // data provenance; other formatter/replacer forms remain unresolved.
        const spacing = args[2]?.data.constant;
        if (
          args.length > 1 &&
          args.length <= 3 &&
          args[1]!.data.constant === null &&
          (!args[2] ||
            typeof spacing === "number" ||
            (typeof spacing === "string" && /^[\t\n\r ]{0,10}$/.test(spacing)))
        )
          evaluatedArgs = [args[0]!];
      }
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
            object: marker(
              callee.receiver
                ? materialize(currentHeap(callee.receiver, env))
                : (callee.receiverData ?? host.evaluate(owner)),
            ),
          };
      } else if (
        original.type === "Identifier" &&
        lookup(env, String(original.name))
      )
        rebuilt = marker(callee.data);
      recordExceptionSnapshot(env, true);
      const data = host.evaluate({
        ...ast,
        callee: rebuilt,
        arguments: evaluatedArgs.map((v) => marker(materialize(v))),
      });
      for (const code of data.diagnosticCodes) note(code);
      if (data.diagnosticCodes.includes("expression_semantics_unsupported")) {
        unknownCallEffects(memberInvocation ? receiver : undefined, args, env);
        recordExceptionSnapshot(env, true);
        note("code_log_call_unresolved");
      }
      // Unknown callback scheduling retains possible log effects with unknown
      // callback arguments. It is a static candidate, not an observed call.
      const callbackResults = data.diagnosticCodes.includes(
        "expression_semantics_unsupported",
      )
        ? callbackDependencies(args, receiver, env, depth)
        : [];
      if (
        object(original.object) &&
        keyOf(original) &&
        methods.has(keyOf(original)!)
      )
        note("code_log_call_unresolved");
      return includeCallbackResults(
        { data, unresolvedCallable: true },
        callbackResults,
        env,
      );
    }
    if (ast.type === "ConditionalExpression") {
      const condition = expr(ast.test, env, depth + 1);
      const conditionTruth = truthiness(condition);
      if (conditionTruth !== undefined)
        return expr(
          conditionTruth ? ast.consequent : ast.alternate,
          env,
          depth + 1,
        );
      const yes = clone(env),
        no = clone(env);
      const branches = [
        {
          env: yes,
          result: attemptValue(() => expr(ast.consequent, yes, depth + 1)),
        },
        {
          env: no,
          result: attemptValue(() => expr(ast.alternate, no, depth + 1)),
        },
      ];
      const normal = branches.filter(
        (branch): branch is { env: Env; result: { value: Value } } =>
          "value" in branch.result,
      );
      const abrupt = branches.flatMap((branch) =>
        "abrupt" in branch.result ? branch.result.abrupt.completions : [],
      );
      if (!normal.length) throw new StaticAbrupt(abrupt);
      retainAbrupt(new StaticAbrupt(abrupt));
      merge(
        env,
        normal.map((branch) => branch.env),
      );
      const values = normal.map((branch) => branch.result.value);
      if (values.length === 1) return values[0]!;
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
      const takeRight = logicalRight(left, String(ast.operator));
      if (takeRight === false) return left;
      const evaluated = attemptValue(() => expr(ast.right, branch, depth + 1));
      if ("abrupt" in evaluated) {
        if (takeRight === true) throw evaluated.abrupt;
        retainAbrupt(evaluated.abrupt);
        return left;
      }
      const right = evaluated.value;
      if (takeRight === true) {
        merge(env, [branch]);
        return right;
      }
      merge(env, [env, branch]);
      return joinValue([left, right]);
    }
    if (ast.type === "SequenceExpression" && Array.isArray(ast.expressions)) {
      let value = literal(undefined);
      for (const expression of ast.expressions)
        value = expr(expression, env, depth + 1);
      return value;
    }
    if (ast.type === "BinaryExpression") {
      // Both operands are evaluated before binary coercion. Retain references
      // until RHS effects finish; scalar reads already remain snapshots.
      const left = expr(ast.left, env, depth + 1);
      const right = expr(ast.right, env, depth + 1);
      return {
        data: host.evaluate({
          ...ast,
          left: marker(materialize(currentHeap(left, env))),
          right: marker(materialize(currentHeap(right, env))),
        }),
        unresolvedCallable: true,
      };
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
          object(v)
            ? marker(materialize(currentHeap(expr(v, env, depth + 1), env)))
            : v,
        );
      else if (object(value))
        rebuilt[field] = marker(
          materialize(currentHeap(expr(value, env, depth + 1), env)),
        );
    }
    return { data: host.evaluate(rebuilt), unresolvedCallable: true };
  };
  const walk = (
    body: unknown[],
    env: Env,
    depth = 0,
    returns: AbruptCompletion[] = [],
  ): "return" | "throw" | "abrupt" | "break" | "continue" | undefined => {
    const scopeDepth = env.length;
    completionTargets.push(returns);
    try {
      if (depth > 16) {
        note("code_log_scope_limit");
        return;
      }
      for (const item of body) {
        if (!object(item) || !budget()) return;
        recordExceptionSnapshot(env);
        if (item.type === "BlockStatement" && Array.isArray(item.body)) {
          const local = new Map<string, Value>();
          declarations(item.body, local, undefined, [...env, local]);
          env.push(local);
          const stop = walk(item.body, env, depth + 1, returns);
          env.pop();
          if (stop) return stop;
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
          const value = object(item.argument)
            ? expr(item.argument, env)
            : literal(undefined);
          if (item.type === "ReturnStatement")
            appendCompletion(returns, captureCompletion(value, env));
          else {
            appendCompletion(returns, captureCompletion(value, env, "throw"));
            appendResult(
              result.throws!,
              currentHeap(value, env),
              "code_throw_value_limit",
            );
          }
          return item.type === "ReturnStatement" ? "return" : "throw";
        } else if (item.type === "IfStatement") {
          expr(item.test, env);
          const yes = clone(env),
            no = clone(env);
          const yesStop = walk([item.consequent], yes, depth + 1, returns);
          const noStop = object(item.alternate)
            ? walk([item.alternate], no, depth + 1, returns)
            : undefined;
          const continuing = [
            ...(!yesStop ? [yes] : []),
            ...(!noStop ? [no] : []),
          ];
          merge(env, continuing.length ? continuing : [yes, no]);
          if (yesStop && yesStop === noStop) return yesStop;
          if (yesStop && noStop) return "abrupt";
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
          let iterable = object(item.right) ? expr(item.right, env) : undefined;
          if (iterable) iterable = currentHeap(iterable, env);
          if (item.type === "ForOfStatement" && !iterable?.elements)
            observeFailure(iterable ?? unknown(), env);
          if (iterable?.generatorInputs) {
            note("code_log_generator_resumption_unresolved");
            const inputs = generatorCandidates(iterable.generatorInputs, env);
            iterable = { ...unknown(inputs, env), candidateInputs: inputs };
          }
          if (item.type === "ForOfStatement" && !iterable?.elements)
            note("code_log_iterator_effect_unresolved");
          const before = clone(env);
          const bindIteration = (): void => {
            if (!object(item.left)) return;
            const current = iterable ? currentHeap(iterable, env) : undefined;
            const candidates =
              item.type === "ForOfStatement" && current?.elements
                ? [
                    ...current.elements,
                    ...(current.unknownWrites ?? []).map(
                      (write) => write.value,
                    ),
                  ]
                : undefined;
            const selected = candidates?.length
              ? joinValue(candidates)
              : {
                  ...unknown(current ? [current] : []),
                  candidateInputs: current ? [current] : [],
                };
            if (
              item.left.type === "VariableDeclaration" &&
              Array.isArray(item.left.declarations)
            ) {
              for (const d of item.left.declarations)
                if (object(d))
                  if (item.left.kind === "var")
                    assignPattern(d.id, selected, env);
                  else declarePattern(d.id, selected, env, local);
            } else assignPattern(item.left, selected, env);
          };
          // Iterate information flow, then widen written values. No iteration
          // count or termination claim is made; the zero-iteration path remains.
          const changed = new Set<string>();
          const loopExits: Env[] = [];
          for (let iteration = 0; iteration < 4 && steps <= 4096; iteration++) {
            if (object(item.test)) expr(item.test, env);
            bindIteration();
            const prior = clone(env);
            const bodyCompletions: AbruptCompletion[] = [];
            const bodyStop = walk([item.body], env, depth + 1, bodyCompletions);
            const nextIterations = bodyStop ? [] : [clone(env)];
            for (const completion of bodyCompletions) {
              completion.env.splice(env.length);
              if (completion.kind === "break") loopExits.push(completion.env);
              else if (completion.kind === "continue")
                nextIterations.push(completion.env);
              else appendCompletion(returns, completion);
            }
            if (!nextIterations.length) {
              merge(env, [before]);
              break;
            }
            merge(env, nextIterations);
            if (object(item.update)) expr(item.update, env);
            for (let i = 0; i < env.length; i++)
              for (const [name, value] of env[i]!)
                if (value.data.valueId !== prior[i]?.get(name)?.data.valueId)
                  changed.add(i + ":" + name);
            merge(env, [before, env]);
          }
          if (loopExits.length) merge(env, [env, ...loopExits]);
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
          const snapshots: Env[] = [clone(env)];
          const tryCompletions: AbruptCompletion[] = [];
          exceptionSnapshots.push(snapshots);
          const normalStop = walk(
            [item.block],
            normal,
            depth + 1,
            tryCompletions,
          );
          exceptionSnapshots.pop();
          const thrown = tryCompletions.filter(
            (value) => value.kind === "throw",
          );
          merge(failed, [
            ...snapshots,
            normal,
            ...thrown.map((value) => value.env),
          ]);
          const pendingReturns = tryCompletions.filter(
            (value) => !object(item.handler) || value.kind !== "throw",
          );
          const caughtPaths: { env: Env; stop: ReturnType<typeof walk> }[] = [];
          if (object(item.handler)) {
            const handler = item.handler;
            const catchPath = (path: Env, value: Value): void => {
              const local = new Map<string, Value>();
              const outerDepth = path.length;
              bindNames(handler.param, local);
              path.push(local);
              const catchExceptions: Env[] = [];
              exceptionSnapshots.push(catchExceptions);
              completionTargets.push(pendingReturns);
              let stop: ReturnType<typeof walk>;
              try {
                declarePattern(handler.param, value, path, local);
                stop = walk([handler.body], path, depth + 1, pendingReturns);
              } catch (failure) {
                if (!(failure instanceof StaticAbrupt)) throw failure;
                for (const abrupt of failure.completions)
                  appendCompletion(pendingReturns, abrupt);
                stop = "throw";
              } finally {
                path.splice(outerDepth);
                completionTargets.pop();
                exceptionSnapshots.pop();
              }
              for (const failed of catchExceptions)
                if (implicitExceptions.has(failed))
                  appendCompletion(
                    pendingReturns,
                    captureCompletion(unknown(), failed, "throw"),
                  );
              caughtPaths.push({ env: path, stop });
            };
            // Unknown implicit exceptions retain intermediate effects. They do
            // not share a catch value with explicit finalized object throws:
            // that would either erase identity or revive pre-finalizer heaps.
            catchPath(failed, unknown());
            if (thrown.length) {
              const explicit = clone(env);
              merge(
                explicit,
                thrown.map((value) => value.env),
              );
              catchPath(
                explicit,
                joinValue(
                  thrown.map((value) => currentHeap(value.value, value.env)),
                ),
              );
            }
          }
          const continued: Env[] = [],
            finished: Env[] = [];
          const stops: Exclude<ReturnType<typeof walk>, undefined>[] = [];
          const finishPath = (
            path: Env,
            priorStop: ReturnType<typeof walk>,
            pending?: AbruptCompletion,
          ): void => {
            const finalReturns: AbruptCompletion[] = [];
            const finalExceptions: Env[] = [];
            let finalStop: ReturnType<typeof walk>;
            if (object(item.finalizer)) {
              exceptionSnapshots.push(finalExceptions);
              try {
                finalStop = walk(
                  [item.finalizer],
                  path,
                  depth + 1,
                  finalReturns,
                );
              } finally {
                exceptionSnapshots.pop();
              }
              for (const failed of finalExceptions)
                if (implicitExceptions.has(failed))
                  appendCompletion(
                    finalReturns,
                    captureCompletion(unknown(), failed, "throw"),
                  );
            }
            for (const completion of finalReturns)
              appendCompletion(returns, completion);
            if (!finalStop && pending)
              appendCompletion(returns, {
                kind: pending.kind,
                value: currentHeap(pending.value, path),
                env: path,
              });
            const stop = finalStop ?? priorStop;
            if (stop) stops.push(stop);
            else continued.push(path);
            finished.push(path);
          };
          for (const pending of pendingReturns) {
            // Finally is outside the try/catch block's lexical scope. Retain
            // allocation state and return references, but exit those local maps.
            pending.env.splice(env.length);
            finishPath(pending.env, pending.kind, pending);
          }
          if (!normalStop) finishPath(normal, normalStop);
          for (const path of caughtPaths)
            if (!path.stop) finishPath(path.env, path.stop);
          if (!object(item.handler) && object(item.finalizer)) {
            const implicit = snapshots.filter((path) =>
              implicitExceptions.has(path),
            );
            if (implicit.length) {
              const exceptional = clone(env);
              merge(exceptional, implicit);
              finishPath(
                exceptional,
                "throw",
                captureCompletion(unknown(), exceptional, "throw"),
              );
            }
          }
          if (finished.length)
            merge(env, continued.length ? continued : finished);
          note("code_log_call_unresolved");
          if (!continued.length && stops.length)
            return stops.every((stop) => stop === stops[0])
              ? stops[0]
              : "abrupt";
        } else if (
          item.type === "SwitchStatement" &&
          Array.isArray(item.cases)
        ) {
          const discriminant = expr(item.discriminant, env);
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
          // Selection carries test effects along the unmatched path. Once
          // selected, fallthrough executes bodies without evaluating tests.
          const selected: { start: number; env: Env }[] = [];
          const paths: Env[] = [];
          const stops: Exclude<ReturnType<typeof walk>, undefined>[] = [];
          const comparable = (value: Value): boolean =>
            !value.heapIds?.length &&
            !value.functions?.length &&
            !value.console &&
            !value.properties &&
            !value.elements &&
            (value.data.constant !== undefined ||
              value.definedness === "undefined");
          let unmatched: Env | undefined = clone(env);
          let defaultIndex = -1;
          for (let index = 0; index < cases.length && unmatched; index++) {
            const branch = cases[index]!;
            if (!object(branch.test)) {
              defaultIndex = index;
              continue;
            }
            if (!budget()) break;
            const tested = attemptValue(() => expr(branch.test, unmatched!));
            if ("abrupt" in tested) {
              stops.push("throw");
              for (const completion of tested.abrupt.completions) {
                completion.env.splice(env.length - 1);
                appendCompletion(returns, completion);
                stops.push(completion.kind);
              }
              unmatched = undefined;
              break;
            }
            const equal =
              comparable(discriminant) && comparable(tested.value)
                ? discriminant.data.constant === tested.value.data.constant
                : undefined;
            if (equal !== false)
              selected.push({ start: index, env: clone(unmatched) });
            if (equal === true) unmatched = undefined;
          }
          if (unmatched) {
            if (defaultIndex >= 0)
              selected.push({ start: defaultIndex, env: unmatched });
            else paths.push(unmatched);
          }
          for (const selection of selected) {
            const path = selection.env;
            let stopped = false;
            for (const branch of cases.slice(selection.start)) {
              if (!Array.isArray(branch.consequent)) continue;
              const branchCompletions: AbruptCompletion[] = [];
              const stop = walk(
                branch.consequent,
                path,
                depth + 1,
                branchCompletions,
              );
              for (const completion of branchCompletions) {
                completion.env.splice(env.length - 1);
                if (completion.kind === "break") paths.push(completion.env);
                else appendCompletion(returns, completion);
              }
              if (stop) {
                stopped = true;
                stops.push(stop);
                break;
              }
            }
            if (!stopped) paths.push(path);
          }
          if (paths.length) merge(env, paths);
          env.pop();
          if (!paths.length && stops.length)
            return stops.every((stop) => stop === stops[0])
              ? stops[0] === "break"
                ? undefined
                : stops[0]
              : "abrupt";
          note("code_log_call_unresolved");
        } else if (
          item.type === "BreakStatement" ||
          item.type === "ContinueStatement"
        ) {
          appendCompletion(
            returns,
            captureCompletion(
              literal(undefined),
              env,
              item.type === "BreakStatement" ? "break" : "continue",
            ),
          );
          return item.type === "BreakStatement" ? "break" : "continue";
        } else if (
          !["FunctionDeclaration", "EmptyStatement"].includes(String(item.type))
        ) {
          note("code_logging_scope_unresolved");
        }
      }
      return;
    } catch (failure) {
      if (!(failure instanceof StaticAbrupt)) throw failure;
      for (const abrupt of failure.completions)
        appendCompletion(returns, abrupt);
      return "throw";
    } finally {
      env.splice(scopeDepth);
      completionTargets.pop();
    }
  };
  // A possibly throwing expression can observe any preceding assignment. Keep
  // bounded snapshots; these are possible exceptional states, never executions.
  const exceptionSnapshots: Env[][] = [];
  const implicitExceptions = new WeakSet<Env>();
  const recordExceptionSnapshot = (env: Env, implicit = false): void => {
    // Handlers, finalizers and invocations re-export escaping completions.
    // An inner exception must not bypass those boundaries in every parent.
    const snapshots = exceptionSnapshots.at(-1);
    if (snapshots) {
      if (snapshots.length < 64) {
        const snapshot = clone(env);
        snapshots.push(snapshot);
        if (implicit) implicitExceptions.add(snapshot);
      } else {
        const aggregate = snapshots.find(
          (path) => implicitExceptions.has(path) === implicit,
        );
        if (aggregate) merge(aggregate, [aggregate, env]);
        else {
          // Keep ordinary and exceptional aggregates distinct under the same
          // total cap, so an earlier handled state cannot become exceptional.
          merge(snapshots[0]!, [snapshots[0]!, snapshots[1]!]);
          snapshots.splice(1, 1);
          const snapshot = clone(env);
          snapshots.push(snapshot);
          if (implicit) implicitExceptions.add(snapshot);
        }
        note("code_log_exception_state_limit");
      }
    }
  };
  const top = new Map<string, Value>();
  if (!Array.isArray(program.body))
    return { arguments: [], diagnostics: ["code_logging_scope_unresolved"] };
  if (screenCodeEffects(program).pureDataOnly)
    return { arguments: [], throws: [], diagnostics: [] };
  declarations(program.body, top, top);
  const escaped: AbruptCompletion[] = [];
  walk(program.body, [top], 0, escaped);
  for (const completion of escaped)
    if (completion.kind === "throw")
      appendResult(
        result.throws!,
        currentHeap(completion.value, completion.env),
        "code_throw_value_limit",
      );
  if (result.arguments.length === 0 && hasNoLoggingSurface(program)) {
    const keepThrowDiagnostics = (result.throws?.length ?? 0) > 0;
    result.diagnostics = result.diagnostics.filter((code) => {
      if (code === "code_log_abrupt_completion_limit") return true;
      if (
        keepThrowDiagnostics &&
        (code === "code_log_exception_state_limit" ||
          code === "code_throw_value_limit")
      )
        return true;
      return (
        !code.startsWith("code_log_") &&
        code !== "code_logging_scope_unresolved"
      );
    });
  }
  return result;
}
