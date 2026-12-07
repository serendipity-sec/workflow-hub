import { parameterTemplate } from "./parameter-template.js";
import { setAssignmentOrder, setFieldPath } from "./set-field-path.js";
import { selectItem, guardAppliesToIdentity } from "./item-proofs.js";
import {
  transferExtentOf,
  type ValueIdentity,
  type ItemContext,
  type TransferExtent,
} from "./semantic-contract.js";
import { createHash } from "node:crypto";
import { parse, parseExpressionAt } from "acorn";
import {
  analyzeBoundedCode,
  observeInvalidCode,
  type BoundedCodeHost,
} from "./bounded-code.js";
import { aiPromptInputs } from "../rules/ai-flow.js";
import {
  matchCatalogServiceSource,
  matchLocalCatalogEffect,
} from "./node-catalog.js";
import { preserveValueShape } from "./value-shape.js";
import { isCredentialPlaceholder } from "./credential-placeholder.js";
import { analyzeCodeLogs, type CodeLogResult } from "./code-log-flow.js";
import type { NormalizedNode } from "./n8n.js";
import { isObject, stringSelector } from "./static-context.js";
import type { Context } from "./static-context.js";

// Internal analysis structures. Field names and guard literals are untrusted
// input data and MUST NOT be copied into public result evidence.
export type Sensitivity =
  "secret_candidate" | "pii_candidate" | "public_literal" | "unknown";
export type Origin = {
  /** Owning analysis context; node keys alone can collide across files. */
  contextId?: string;
  nodeKey: string;
  fieldPath: string;
  // Candidate subtree retained by collection selection/reindexing. Never an
  // assertion of a descendant's exact output position or presence.
  includesDescendants?: true;
  // Known member selections after unknown collection indices. null means a
  // possible array index, never a wildcard property name or a proven index.
  descendantPath?: (string | null)[];
  // A transform retains its input dependency selector, but its output shape
  // cannot be used to narrow that selector any further.
  projectionUnknown?: true;
  kind:
    | "webhook"
    | "literal"
    | "credential"
    | "database"
    | "subworkflow"
    | "node_output"
    | "model_generated";
};
export type TransformEvidence = {
  nodeKey: string;
  kind:
    | "numeric_conversion"
    | "url_component_encoding"
    | "html_escape"
    | "concatenation"
    | "object_mapping"
    | "serialization"
    | "string_processing"
    | "json_parsing"
    | "collection_mapping";
  inputValueIds: string[];
};
export type GuardEvidence = {
  identity?: ValueIdentity;
  nodeKey: string;
  outputs: number[];
  kind: "number_type" | "equals_literal" | "not_equals_literal";
  valueId: string;
  operator: string;
  literal?: string | number | boolean;
  origins: Origin[];
};
export interface AbstractValue {
  identity?: ValueIdentity;
  itemContext?: ItemContext;
  transferExtent?: TransferExtent;
  /** Internal scalar literal evidence; never copy to public reports. */
  constant?: string | number | boolean | null;
  status: "resolved" | "partial" | "unknown";
  presence: "present" | "absent" | "unknown";
  origins: Origin[];
  sensitivity: Sensitivity;
  sensitivityClasses: Sensitivity[];
  sensitivityBasis: string[];
  trust: "external" | "internal" | "unknown";
  transforms: TransformEvidence[];
  guards: GuardEvidence[];
  paths: string[][];
  fullObject: boolean;
  diagnosticCodes: string[];
  valueId: string;
  fields?: Record<string, AbstractValue>;
  fieldsComplete?: boolean;
  /** Possible item of a bounded collection; never a stored item at index zero. */
  representativeElement?: AbstractValue;
  /** A selection with uncertain index alignment or optional field presence. */
  representativeSelection?: true;
  /** Alternative values, projected separately before their results are joined. */
  projectionAlternatives?: AbstractValue[];
  /** Control dependencies are retained without treating them as array items. */
  projectionDependencies?: AbstractValue[];
  /** Serialized contents were fully mapped; this does not preserve JSON shape. */
  contentComplete?: true;
  /** True only when a standard Code node stops with a throw on all non-opaque paths. */
  alwaysThrows?: boolean;
}
export interface FlowDiagnostic {
  nodeKey: string;
  code: string;
}
export interface SourceAnnotation {
  nodeKey: string;
  fieldPath: string;
  sensitivity: "secret_candidate" | "pii_candidate" | "public_literal";
  provenance: "operator" | "schema" | "detector";
  setAssignmentIndex?: number;
}
export interface InputBindingState {
  revision(): number;
  valueRevision(): number;
  get(nodeKey: string): AbstractValue | undefined;
  diagnosticCodes(): readonly string[];
  subworkflowDiagnosticCodes?(nodeKey: string): readonly string[];
}
export interface ValueFlowOptions {
  inputBindingState?: InputBindingState;
  sourceAnnotations?: readonly SourceAnnotation[];
  callContext?: string;
  inputBindings?: ReadonlyMap<string, AbstractValue>;
  resolveSubworkflowOutput?: (nodeKey: string) => AbstractValue | undefined;
  resolveForeignOrigin?: (
    origin: Origin,
    path: string[],
  ) => AbstractValue | undefined;
}
export interface ResolveOptions {
  expressionMode?: "n8n" | "template";
  fieldName?: string;
}
export interface ValueFlow {
  inspectCodeLogs(nodeKey: string, source: string): CodeLogResult;
  resolve(
    nodeKey: string,
    value: unknown,
    options?: ResolveOptions,
  ): AbstractValue;
  /** Internal Code AST text: parsed as one expression, never as an n8n template. */
  resolveExpression(nodeKey: string, expression: string): AbstractValue;
  output(nodeKey: string, fieldPath: string, port?: number): AbstractValue;
  projectOrigin(origin: Origin, path: string[]): AbstractValue | undefined;
  selectValue(
    nodeKey: string,
    value: AbstractValue,
    path: string[],
  ): AbstractValue;
  isBlockedByUpstreamGuard(nodeKey: string): NormalizedNode | undefined;
  readonly diagnostics: FlowDiagnostic[];
}

/** Wait interval success preserves input items; webhook/form resume does not. */
export function isStaticIntervalWait(node: NormalizedNode): boolean {
  return (
    node.type === "n8n-nodes-base.wait" &&
    [1, 1.1].includes(node.typeVersion) &&
    (node.parameters.resume === undefined ||
      node.parameters.resume === "timeInterval") &&
    (node.parameters.amount === undefined ||
      (typeof node.parameters.amount === "number" &&
        Number.isFinite(node.parameters.amount) &&
        node.parameters.amount >= 0)) &&
    (node.parameters.unit === undefined ||
      (typeof node.parameters.unit === "string" &&
        ["seconds", "minutes", "hours", "days"].includes(node.parameters.unit)))
  );
}

/** Fixed Limit slices the item list without changing any emitted item's JSON. */
export function isStaticItemLimit(node: NormalizedNode): boolean {
  const p = node.parameters;
  const count = p.maxItems === undefined ? 1 : p.maxItems;
  return (
    node.type === "n8n-nodes-base.limit" &&
    node.typeVersion === 1 &&
    Object.keys(p).every((key) =>
      ["maxItems", "keep", "options"].includes(key),
    ) &&
    (p.options === undefined ||
      (isObject(p.options) && Object.keys(p.options).length === 0)) &&
    typeof count === "number" &&
    Number.isSafeInteger(count) &&
    count >= 1 &&
    count <= 1000000 &&
    (p.keep === undefined || p.keep === "firstItems" || p.keep === "lastItems")
  );
}

export const valueFlowLimits = {
  recursion: 64,
  requests: 4096,
  astNodes: 2048,
  expressionCharacters: 65536,
  fields: 128,
  alternatives: 64,
  annotations: 256,
} as const;

const prefix = "n8n-nodes-base.";
const hash = (value: unknown): string =>
  createHash("sha256").update(JSON.stringify(value)).digest("hex");
const unique = <T>(values: T[]): T[] => [
  ...new Map(values.map((value) => [JSON.stringify(value), value])).values(),
];
const pointer = (parts: string[]): string =>
  parts.length
    ? "/" +
      parts
        .map((part) => part.replace(/~/g, "~0").replace(/\//g, "~1"))
        .join("/")
    : "";
const parts = (path: string): string[] =>
  path.startsWith("/")
    ? path
        .slice(1)
        .split("/")
        .map((part) => part.replace(/~1/g, "/").replace(/~0/g, "~"))
    : path === ""
      ? []
      : path.split(".");
const safeParts = (path: string[]): boolean =>
  path.length <= 32 &&
  path.every(
    (part) =>
      part.length <= 256 &&
      !["__proto__", "prototype", "constructor"].includes(part),
  );

/** Match retained candidate subtrees without assigning an exact array index. */
export function originIncludesField(origin: Origin, field: string): boolean {
  if (field === origin.fieldPath) return true;
  if (!origin.includesDescendants || !field.startsWith(origin.fieldPath + "/"))
    return false;
  if (!origin.descendantPath) return true;
  const relative = parts(field).slice(parts(origin.fieldPath).length);
  // A classification of an ancestor of the selected field still applies to
  // that field; an unrelated sibling after a known member selection does not.
  return origin.descendantPath.every((part, index) =>
    index >= relative.length
      ? true
      : part === null
        ? /^(?:0|[1-9]\d*)$/.test(relative[index]!)
        : relative[index] === part,
  );
}
const severity = (sensitivity: Sensitivity): number =>
  ({ public_literal: 0, unknown: 1, pii_candidate: 2, secret_candidate: 3 })[
    sensitivity
  ];

function empty(nodeKey: string, code?: string, absent = false): AbstractValue {
  return {
    status: code ? "unknown" : "resolved",
    presence: absent ? "absent" : "unknown",
    origins: [],
    sensitivity: absent ? "public_literal" : "unknown",
    sensitivityClasses: [absent ? "public_literal" : "unknown"],
    sensitivityBasis: absent ? ["field_absent"] : [],
    trust: "unknown",
    transforms: [],
    guards: [],
    paths: [[nodeKey]],
    fullObject: false,
    diagnosticCodes: code ? [code] : [],
    valueId: hash([nodeKey, code ?? "absent"]),
  };
}

function guardKey(guard: GuardEvidence): string {
  return JSON.stringify([
    guard.nodeKey,
    guard.kind,
    guard.valueId,
    guard.operator,
    guard.literal,
    guard.identity,
  ]);
}

function attachFacts(
  value: AbstractValue,
  nodeKey: string,
  callContext?: string,
): AbstractValue {
  // Expose the current scope already used by identity construction. This does
  // not equate it with first/all/index selectors or assert runtime cardinality.
  value.itemContext ??= {
    contextId:
      value.identity?.itemContextId ??
      hash(["current", value.origins.map((origin) => origin.nodeKey)]),
    selector: "current",
    nodeKey,
    inputPort: 0,
    outputPort: 0,
    runContext: "symbolic_run",
    callContext: callContext ?? value.identity?.callContextId ?? "root",
    relation: "one_to_one",
    parentContextRefs: [],
    cardinality: "unknown",
  };
  value.identity = {
    valueId: value.valueId,
    revision: Math.max(value.identity?.revision ?? 0, value.transforms.length),
    itemContextId:
      value.itemContext?.contextId ??
      hash(["current", value.origins.map((origin) => origin.nodeKey)]),
    branchContextId: hash(
      value.guards.map((guard) => [guard.nodeKey, guard.outputs]),
    ),
    callContextId: callContext ?? value.identity?.callContextId ?? "root",
  };
  value.guards = value.guards.map((guard) =>
    guard.valueId === value.valueId && !guard.identity
      ? { ...guard, identity: value.identity }
      : guard,
  );
  value.transferExtent = transferExtentOf(value);
  return value;
}

function unknownProjection(value: AbstractValue): AbstractValue {
  return {
    ...value,
    origins: value.origins.map((origin) =>
      origin.kind === "literal"
        ? origin
        : { ...origin, projectionUnknown: true },
    ),
    constant: undefined,
    fields: undefined,
    fieldsComplete: false,
    representativeElement: undefined,
    representativeSelection: undefined,
    projectionAlternatives: undefined,
    projectionDependencies: undefined,
    contentComplete: undefined,
    guards: [],
  };
}

function projectionShapeFits(values: AbstractValue[]): boolean {
  const pending = values.map((value) => ({ value, depth: 0 }));
  let count = 0;
  while (pending.length) {
    const { value, depth } = pending.pop()!;
    if (++count > 512 || depth > 32) return false;
    for (const child of [
      ...Object.values(value.fields ?? {}),
      ...(value.representativeElement ? [value.representativeElement] : []),
      ...(value.projectionAlternatives ?? []),
      ...(value.projectionDependencies ?? []),
    ])
      pending.push({ value: child, depth: depth + 1 });
  }
  return true;
}

export function isExternalValue(value: AbstractValue | undefined): boolean {
  return (
    !!value &&
    (value.trust === "external" ||
      value.origins.some(
        (origin) =>
          origin.kind === "webhook" ||
          origin.kind === "subworkflow" ||
          origin.kind === "model_generated",
      ))
  );
}

function join(
  values: AbstractValue[],
  nodeKey: string,
  code?: string,
  alternatives = false,
): AbstractValue {
  if (!values.length) return empty(nodeKey, code ?? "input_not_connected");
  if (values.length === 1 && !code && alternatives)
    return structuredClone(values[0]!);
  // This synchronous join only reads its input DTOs. Reuse serialized keys
  // inside this invocation, never across joins where heap facts may mutate.
  // Map.set preserves the first key position and the last equivalent value.
  const serialized = new Map<unknown, string | undefined>();
  const mergeLists = <T>(lists: Iterable<readonly T[]>): T[] => {
    const result = new Map<string | undefined, T>();
    for (const list of lists)
      for (const value of list) {
        let key = serialized.get(value);
        if (key === undefined && !serialized.has(value)) {
          key = JSON.stringify(value);
          // Keep keys for representatives, not every freshly cloned equal
          // object. Shared DTOs benefit without retaining a cache entry for
          // each duplicate clone in a large input list.
          if (!result.has(key)) serialized.set(value, key);
        }
        result.set(key, value);
      }
    return [...result.values()];
  };
  const unique = <T>(items: readonly T[]): T[] => mergeLists([items]);
  // Metadata strings recur even when the surrounding DTOs are fresh clones.
  // Intern only immutable strings inside this join. Typed token keys avoid
  // repeatedly quoting long node/context IDs; no input object is interned.
  const strings = new Map<string, number>();
  const stringId = (value: string): number => {
    let id = strings.get(value);
    if (id === undefined) {
      id = strings.size;
      strings.set(value, id);
    }
    return id;
  };
  const pathKey = (value: unknown, nullable = false): string | undefined => {
    if (
      !Array.isArray(value) ||
      typeof (value as { toJSON?: unknown }).toJSON === "function"
    )
      return;
    const tokens: (number | string)[] = [];
    for (const part of value) {
      if (typeof part === "string") tokens.push(stringId(part));
      else if (part === null && nullable) tokens.push("null");
      else return;
    }
    return "[" + tokens.join(",") + "]";
  };
  const metadataKey = (
    value: Origin | TransformEvidence,
  ): string | undefined => {
    const prototype = Object.getPrototypeOf(value);
    if (
      (prototype !== Object.prototype && prototype !== null) ||
      typeof (value as { toJSON?: unknown }).toJSON === "function"
    )
      return;
    const tokens: string[] = [];
    for (const key of Object.keys(value)) {
      const part = (value as Record<string, unknown>)[key];
      if (part === undefined) continue;
      let token: string;
      if (typeof part === "string") token = "s" + stringId(part);
      else if (typeof part === "boolean") token = part ? "true" : "false";
      else if (part === null) token = "null";
      else if (key === "descendantPath" || key === "inputValueIds") {
        const path = pathKey(part, key === "descendantPath");
        if (path === undefined) return;
        token = path;
      } else return;
      tokens.push(stringId(key) + ":" + token);
    }
    return "{" + tokens.join(",") + "}";
  };
  const collect = <T>(
    select: (value: AbstractValue) => readonly T[],
    keyFor?: (value: T) => string | undefined,
  ): T[] => {
    const lists = values.map(select);
    if (!keyFor) return mergeLists(lists);
    const result = new Map<string, T>();
    const keys = new Map<T, string>();
    for (const list of lists)
      for (const value of list) {
        const key = keys.get(value) ?? keyFor(value);
        // All-or-nothing per collection: generic/toJSON values must use the
        // same JSON key space as ordinary values they might serialize to.
        if (key === undefined) return mergeLists(lists);
        if (!result.has(key)) keys.set(value, key);
        result.set(key, value);
      }
    return [...result.values()];
  };
  const ids = unique(values.map((value) => value.valueId));
  const commonGuards = values[0]!.guards
    .filter((guard) =>
      values.every((value) =>
        value.guards.some((other) => guardKey(other) === guardKey(guard)),
      ),
    )
    .map((guard) => ({
      ...guard,
      outputs: unique(
        values.flatMap((value) =>
          value.guards
            .filter((other) => guardKey(other) === guardKey(guard))
            .flatMap((other) => other.outputs),
        ),
      ),
    }));
  const sensitivityClasses = unique<Sensitivity>([
    ...collect((value) => value.sensitivityClasses),
    ...(code ? ["unknown" as const] : []),
  ]).sort((a, b) => severity(b) - severity(a));
  const origins = collect((value) => value.origins, metadataKey);
  const paths = collect(
    (value) => value.paths,
    (path) => pathKey(path),
  );
  const limited =
    origins.length > valueFlowLimits.alternatives ||
    paths.length > valueFlowLimits.alternatives;
  // Literal alternatives must not evict every database/input/credential
  // representative. Preserve one of each observed source kind before filling
  // the remaining bounded slots with nonliteral candidates and literals.
  const kinds = new Set<Origin["kind"]>();
  const representatives = origins.filter((origin) => {
    if (origin.kind === "literal" || kinds.has(origin.kind)) return false;
    kinds.add(origin.kind);
    return true;
  });
  const boundedOrigins =
    origins.length > valueFlowLimits.alternatives
      ? [
          ...new Set([
            ...representatives,
            ...origins.filter((origin) => origin.kind !== "literal"),
            ...origins,
          ]),
        ].slice(0, valueFlowLimits.alternatives)
      : origins;
  if (limited && !sensitivityClasses.includes("unknown")) {
    sensitivityClasses.push("unknown");
    sensitivityClasses.sort((a, b) => severity(b) - severity(a));
  }
  const diagnostics = unique([
    ...collect((value) => value.diagnosticCodes),
    ...(code ? [code] : []),
    ...(limited ? ["flow_alternative_limit"] : []),
  ]);
  // Literal decoration has no item scope. Every other operand must agree;
  // mixed selections cannot inherit the first operand's item proof.
  const scoped = values.filter(
    (value) =>
      value.itemContext ||
      value.status !== "resolved" ||
      value.origins.some((origin) => origin.kind !== "literal"),
  );
  const firstContext = scoped[0]?.itemContext;
  const itemContext: ItemContext | undefined =
    firstContext &&
    scoped.every(
      (value) => value.itemContext?.contextId === firstContext.contextId,
    )
      ? structuredClone(firstContext)
      : scoped.some((value) => value.itemContext)
        ? {
            contextId: hash([
              "joined_item_context",
              scoped
                .map((value) => value.itemContext?.contextId ?? value.valueId)
                .sort(),
            ]),
            selector: "unknown",
            nodeKey,
            inputPort: 0,
            outputPort: 0,
            runContext: "symbolic_run",
            callContext: firstContext?.callContext ?? "root",
            relation: "unknown",
            parentContextRefs: unique(
              scoped.flatMap((value) =>
                value.itemContext ? [value.itemContext.contextId] : [],
              ),
            ),
            cardinality: "unknown",
          }
        : undefined;
  if (itemContext && values.some((value) => value.itemContext?.orderUncertain))
    itemContext.orderUncertain = true;
  const result: AbstractValue = {
    itemContext,
    status: diagnostics.length
      ? origins.length
        ? "partial"
        : "unknown"
      : values.some((value) => value.status !== "resolved")
        ? "partial"
        : "resolved",
    presence: values.every((value) => value.presence === "present")
      ? "present"
      : values.every((value) => value.presence === "absent")
        ? "absent"
        : "unknown",
    origins: boundedOrigins,
    sensitivity: sensitivityClasses[0]!,
    sensitivityClasses,
    sensitivityBasis: collect((value) => value.sensitivityBasis),
    trust: values.some((value) => value.trust === "external")
      ? "external"
      : values.every((value) => value.trust === "internal")
        ? "internal"
        : "unknown",
    transforms: collect((value) => value.transforms, metadataKey).slice(
      0,
      valueFlowLimits.alternatives,
    ),
    guards: limited ? [] : commonGuards,
    paths: paths.slice(0, valueFlowLimits.alternatives),
    fullObject: values.some((value) => value.fullObject),
    ...(values.some((value) => value.fullObject) &&
    !values.some((value) => transferExtentOf(value).kind === "whole_origin") &&
    values.some((value) => transferExtentOf(value).kind === "aggregate")
      ? {
          transferExtent: {
            kind: "aggregate",
            originRefs: unique(boundedOrigins.map((origin) => origin.nodeKey)),
            serialized: values.some((value) =>
              value.transforms.some((t) => t.kind === "serialization"),
            ),
            completeness:
              diagnostics.length ||
              values.some((value) => value.status !== "resolved")
                ? "partial"
                : "known",
          },
        }
      : {}),
    // Joining mapped alternatives does not preserve a field map. Their
    // origins describe the mapped values, not an object on which new path
    // components can be appended. Keep that structural uncertainty explicit.
    fieldsComplete: values.some(
      (value) => value.fields !== undefined || value.fieldsComplete === false,
    )
      ? false
      : undefined,
    diagnosticCodes: diagnostics,
    valueId: ids.length === 1 ? ids[0]! : hash(ids.sort()),
  };
  // Dependency aggregation (object fields, serialization, call arguments) is
  // different from choosing one possible value. Only value alternatives carry
  // structure into a subsequent projection; never promote a child array into
  // its containing object or a serialized string.
  if (
    alternatives &&
    values.some(
      (value) =>
        value.fields ||
        value.representativeElement ||
        value.projectionAlternatives ||
        value.origins.some(
          (origin) => origin.descendantPath && !origin.projectionUnknown,
        ),
    )
  ) {
    if (
      values.length <= valueFlowLimits.alternatives &&
      projectionShapeFits(values)
    ) {
      result.projectionAlternatives = values;
      result.fieldsComplete = false;
      result.guards = [];
    } else {
      const bounded = unknownProjection(result);
      bounded.status = bounded.origins.length ? "partial" : "unknown";
      bounded.diagnosticCodes = unique([
        ...bounded.diagnosticCodes,
        "code_value_shape_limit",
      ]);
      bounded.sensitivityClasses = unique<Sensitivity>([
        ...bounded.sensitivityClasses,
        "unknown",
      ]).sort((a, b) => severity(b) - severity(a));
      bounded.sensitivity = bounded.sensitivityClasses[0]!;
      return bounded;
    }
  }
  return result;
}

export function buildValueFlow(
  context: Context,
  options: ValueFlowOptions = {},
): ValueFlow {
  const analyzer = new ValueFlowAnalyzer(context, options);
  const runObserved = <T>(
    operation: () => T,
    apply: (
      result: T,
      codes: readonly string[],
      touched: ReadonlySet<string>,
    ) => T,
  ): T => {
    const touched = new Set<string>();
    analyzer.pushTouches(touched);
    try {
      const revision = analyzer.synchronizeBindingState();
      const raw = operation();
      const latestRevision = analyzer.synchronizeBindingState();
      const codes = analyzer.codesForTouches(touched);
      const changed = touched.has("self") && revision !== latestRevision;
      return apply(
        raw,
        changed ? [...codes, "subworkflow_binding_value_changed"] : codes,
        touched,
      );
    } finally {
      analyzer.popTouches();
    }
  };
  const value = (operation: () => AbstractValue): AbstractValue =>
    runObserved(operation, (raw, codes, touched) => {
      const overlaid = applyValueUncertainty(raw, codes);
      analyzer.recordValueTouches(overlaid, touched, raw);
      return overlaid;
    });
  return {
    get diagnostics() {
      analyzer.synchronizeBindingState();
      return analyzer.diagnostics;
    },
    resolve: (nodeKey, raw, resolveOptions) =>
      value(() => analyzer.resolve(nodeKey, raw, resolveOptions)),
    resolveExpression: (nodeKey, expression) =>
      value(() => analyzer.resolveExpression(nodeKey, expression)),
    output: (nodeKey, path, port) =>
      value(() => analyzer.output(nodeKey, path, port)),
    selectValue: (nodeKey, input, path) =>
      value(() => analyzer.selectValue(nodeKey, input, path)),
    isBlockedByUpstreamGuard: (nodeKey) =>
      runObserved(
        () => analyzer.isBlockedByUpstreamGuard(nodeKey),
        (raw, codes) =>
          codes.includes("subworkflow_binding_value_changed") ? undefined : raw,
      ),
    projectOrigin: (origin, path) =>
      runObserved(
        () => analyzer.projectOrigin(origin, path),
        (raw, codes, touched) => {
          if (!raw) return undefined;
          const overlaid = applyValueUncertainty(raw, codes);
          analyzer.recordValueTouches(overlaid, touched, raw);
          return overlaid;
        },
      ),
    inspectCodeLogs: (nodeKey, source) =>
      runObserved(
        () => analyzer.inspectCodeLogs(nodeKey, source),
        (result, codes, touched) => ({
          ...result,
          arguments: result.arguments.map((argument) => {
            const overlaid = applyValueUncertainty(argument, codes);
            analyzer.recordValueTouches(overlaid, touched, argument);
            return overlaid;
          }),
          throws: result.throws?.map((argument) => {
            const overlaid = applyValueUncertainty(argument, codes);
            analyzer.recordValueTouches(overlaid, touched, argument);
            return overlaid;
          }),
          diagnostics: unique([...result.diagnostics, ...codes]),
        }),
      ),
  };
}

/** Possible model argument at one static callsite, never an observed invocation/value. */
export function modelGeneratedValue(
  nodeKey: string,
  fieldPath: string,
  callContext: string,
): AbstractValue {
  return {
    status: "unknown",
    presence: "unknown",
    origins: [
      { nodeKey, fieldPath, kind: "model_generated", contextId: callContext },
    ],
    sensitivity: "unknown",
    sensitivityClasses: ["unknown"],
    sensitivityBasis: ["model_generated_unobserved"],
    trust: "external",
    transforms: [],
    guards: [],
    paths: [[nodeKey]],
    fullObject: false,
    fieldsComplete: false,
    diagnosticCodes: ["workflow_tool_model_argument_unverified"],
    valueId: hash(["model_argument_callsite", callContext, nodeKey, fieldPath]),
  };
}

/** A bounded remainder carries possible sources, never precise shape or a guard. */
export function incompleteArgumentValue(
  value: AbstractValue,
  code: string,
): AbstractValue {
  return unknownProjection(partialValue(value, code));
}

export function boundedArgumentSummary<T>(
  nodeKey: string,
  values: readonly T[],
  resolve: (value: T) => AbstractValue,
  code: string,
): AbstractValue {
  const buckets: T[][] = [[], [], []];
  for (const value of values) {
    const priority =
      typeof value === "string"
        ? /\$credentials|\$env|password|secret|token|api[_-]?key|email|gh[pousr]_|sk-/i.test(
            value,
          )
          ? 0
          : /^(?:=)|\{\{/.test(value)
            ? 1
            : 2
        : isObject(value) &&
            Array.isArray(value.sensitivityClasses) &&
            value.sensitivityClasses.some(
              (item) => item === "secret_candidate" || item === "pii_candidate",
            )
          ? 0
          : 1;
    buckets[priority]!.push(value);
  }
  const seen = new Set<string>();
  const objects = new WeakSet<object>();
  let observations = 0;
  let result: AbstractValue | undefined;
  let limited = false;
  for (const value of buckets.flat()) {
    const objectValue = typeof value === "object" && value !== null;
    const key = objectValue ? "" : (JSON.stringify(value) ?? "undefined");
    if (objectValue ? objects.has(value) : seen.has(key)) continue;
    if (observations >= valueFlowLimits.requests) {
      limited = true;
      break;
    }
    observations++;
    if (objectValue) objects.add(value);
    else seen.add(key);
    const next = resolve(value);
    result = result ? unionValues([result, next], nodeKey) : next;
  }
  result ??= unionValues([], nodeKey);
  if (limited)
    result = partialValue(
      unionValues([result, unionValues([], nodeKey)], nodeKey),
      "subworkflow_argument_summary_limit",
    );
  return incompleteArgumentValue(result, code);
}

/** Internal construction for reviewed call/trigger mapping; never public data. */
export function mappedValue(
  fields: Record<string, AbstractValue>,
  nodeKey: string,
  inherited?: AbstractValue,
): AbstractValue {
  const values = Object.values(fields);
  const aggregate = join(
    [...(inherited ? [inherited] : []), ...values],
    nodeKey,
  );
  return {
    ...aggregate,
    status: values.length || inherited ? aggregate.status : "resolved",
    presence: "present",
    fields: { ...inherited?.fields, ...fields },
    fieldsComplete: !inherited || inherited.fieldsComplete === true,
    fullObject: true,
    guards: [],
    valueId: hash([
      "call_mapping",
      nodeKey,
      inherited?.valueId,
      Object.entries(fields).map(([name, value]) => [name, value.valueId]),
    ]),
    transferExtent: {
      kind: "aggregate",
      originRefs: unique(aggregate.origins.map((origin) => origin.nodeKey)),
      serialized: false,
      completeness: aggregate.status === "resolved" ? "known" : "partial",
    },
  };
}

export function partialValue(
  value: AbstractValue,
  code: string,
): AbstractValue {
  return {
    ...value,
    status: value.origins.length ? "partial" : "unknown",
    constant: undefined,
    guards: [],
    diagnosticCodes: unique([...value.diagnosticCodes, code]),
  };
}

/** Monotonic uncertainty withdraws value proofs. Normalized recursive inputs
 * may retain their statically declared field sets while losing constants. */
export function applyValueUncertainty(
  value: AbstractValue,
  codes: readonly string[],
  preserveStaticShape = false,
): AbstractValue {
  if (!codes.length) return value;
  const seen = new WeakMap<AbstractValue, AbstractValue>();
  const visit = (input: AbstractValue): AbstractValue => {
    const cached = seen.get(input);
    if (cached) return cached;
    const result = {
      ...input,
      status: input.origins.length
        ? ("partial" as const)
        : ("unknown" as const),
      constant: undefined,
      guards: [],
      diagnosticCodes: unique([...input.diagnosticCodes, ...codes]),
      ...(input.fieldsComplete !== undefined
        ? { fieldsComplete: preserveStaticShape ? input.fieldsComplete : false }
        : {}),
      ...(input.transferExtent
        ? {
            transferExtent: {
              ...input.transferExtent,
              completeness: "partial" as const,
            },
          }
        : {}),
    };
    seen.set(input, result);
    if (input.fields)
      result.fields = Object.fromEntries(
        Object.entries(input.fields).map(([key, child]) => [key, visit(child)]),
      );
    if (input.representativeElement)
      result.representativeElement = visit(input.representativeElement);
    if (input.projectionAlternatives)
      result.projectionAlternatives = input.projectionAlternatives.map(visit);
    if (input.projectionDependencies)
      result.projectionDependencies = input.projectionDependencies.map(visit);
    return result;
  };
  return visit(value);
}

export function unionValues(
  values: AbstractValue[],
  nodeKey: string,
): AbstractValue {
  return join(values, nodeKey, undefined, true);
}

const runtimeOnlyShapeDiagnostics = new Set([
  "service_response_shape_unverified",
  "trigger_payload_schema_unverified",
  "trigger_runtime_data_unverified",
]);

/**
 * True when an AbstractValue still carries static analysis uncertainty
 * (missing origins, unrendered projections, or non-runtime diagnostics).
 * False ONLY when every remaining unknown is purely runtime payload/shape.
 */
export function hasStaticProvenanceGap(value: AbstractValue): boolean {
  if (value.origins.length === 0) return true;
  if (
    value.diagnosticCodes.some((code) => !runtimeOnlyShapeDiagnostics.has(code))
  )
    return true;
  if (value.status !== "resolved" && value.diagnosticCodes.length === 0)
    return true;
  if (
    value.transforms.length === 0 &&
    value.origins.some((origin) => origin.projectionUnknown === true)
  )
    return true;
  return false;
}

class ValueFlowAnalyzer implements ValueFlow {
  readonly diagnostics: FlowDiagnostic[] = [];
  private readonly active = new Set<string>();
  private readonly cache = new Map<string, AbstractValue>();
  private readonly cacheTouches = new Map<string, Set<string>>();
  private readonly codeOutputs = new Map<string, AbstractValue>();
  private readonly codeOutputTouches = new Map<string, Set<string>>();
  private readonly resolvedInputs = new Map<string, AbstractValue>();
  private readonly resolvedInputTouches = new Map<string, Set<string>>();
  private readonly codeLogs = new Map<string, CodeLogResult>();
  private readonly codeLogTouches = new Map<string, Set<string>>();
  private readonly touchStack: Set<string>[] = [];
  private readonly boundValues = new WeakSet<AbstractValue>();
  private readonly valueTouches = new WeakMap<AbstractValue, Set<string>>();
  private readonly subworkflowCodes = new Map<string, Set<string>>();
  private readonly logBudgets = new Map<
    string,
    { requests: number; constantCharacters: number }
  >();
  private bindingRevision = -1;
  private bindingValueRevision = -1;
  private readonly bindingCodes = new Set<string>();
  private requests = 0;
  private constantCharacters = 0;
  constructor(
    private readonly context: Context,
    private readonly options: ValueFlowOptions,
  ) {}

  pushTouches(frame: Set<string>): void {
    this.touchStack.push(frame);
  }

  popTouches(): void {
    this.touchStack.pop();
  }

  private touchBinding(key: string): void {
    for (const frame of this.touchStack) frame.add(key);
  }

  private replayTouches(saved: ReadonlySet<string> | undefined): void {
    if (!saved) return;
    for (const key of saved) this.touchBinding(key);
  }

  recordValueTouches(
    overlaid: AbstractValue,
    touched: ReadonlySet<string>,
    raw?: AbstractValue,
  ): void {
    const inherited = raw ? this.valueTouches.get(raw) : undefined;
    if (!touched.size && !inherited?.size) return;
    const merged = new Set([...(inherited ?? []), ...touched]);
    this.valueTouches.set(overlaid, merged);
    if (raw && raw !== overlaid && !inherited?.size)
      this.valueTouches.set(raw, new Set(merged));
  }

  codesForTouches(touched: ReadonlySet<string>): readonly string[] {
    const codes = new Set<string>();
    if (touched.has("self"))
      for (const code of this.bindingCodes) codes.add(code);
    for (const key of touched) {
      if (!key.startsWith("sub:")) continue;
      const callNodeKey = key.slice(4);
      const subSet =
        this.subworkflowCodes.get(callNodeKey) ?? new Set<string>();
      for (const code of this.options.inputBindingState?.subworkflowDiagnosticCodes?.(
        callNodeKey,
      ) ?? []) {
        subSet.add(code);
        this.note(callNodeKey, code);
      }
      if (subSet.size) this.subworkflowCodes.set(callNodeKey, subSet);
      for (const code of subSet) codes.add(code);
    }
    return [...codes];
  }

  synchronizeBindingState(): number | undefined {
    const state = this.options.inputBindingState;
    if (!state) return;
    const revision = state.revision();
    if (revision !== this.bindingRevision) {
      for (const code of state.diagnosticCodes()) this.bindingCodes.add(code);
      if (state.subworkflowDiagnosticCodes)
        for (const [callNodeKey, subSet] of this.subworkflowCodes)
          for (const code of state.subworkflowDiagnosticCodes(callNodeKey))
            subSet.add(code);
      this.bindingRevision = revision;
    }
    // Value changes invalidate structure. Uncertainty-only changes preserve the
    // bounded structural cache; every observation receives the latest overlay.
    const valueRevision = state.valueRevision();
    if (valueRevision !== this.bindingValueRevision) {
      this.bindingValueRevision = valueRevision;
      this.cache.clear();
      this.cacheTouches.clear();
      this.codeOutputs.clear();
      this.codeOutputTouches.clear();
      this.resolvedInputs.clear();
      this.resolvedInputTouches.clear();
      this.codeLogs.clear();
      this.codeLogTouches.clear();
      // Analysis counters and per-Code log budgets are deliberately not reset.
    }
    for (const node of this.context.nodes)
      if (node.type === "n8n-nodes-base.executeWorkflowTrigger")
        for (const code of this.bindingCodes) this.note(node.key, code);
    for (const [callNodeKey, subSet] of this.subworkflowCodes)
      for (const code of subSet) this.note(callNodeKey, code);
    return valueRevision;
  }

  selectValue(
    nodeKey: string,
    value: AbstractValue,
    path: string[],
  ): AbstractValue {
    this.replayTouches(this.valueTouches.get(value));
    if (
      this.options.inputBindingState &&
      (this.boundValues.has(value) ||
        this.context.nodes.some(
          (node) =>
            node.type === prefix + "executeWorkflowTrigger" &&
            this.options.inputBindingState!.get(node.key) === value,
        ))
    )
      this.touchBinding("self");
    if (!safeParts(path))
      return this.unknown(nodeKey, "field_projection_partial", [value]);
    return this.project(value, path, nodeKey, 0);
  }

  inspectCodeLogs(nodeKey: string, source: string): CodeLogResult {
    if (source.length > valueFlowLimits.expressionCharacters) {
      // Recover only a bounded complete suffix after leading whitespace/comments.
      // Never parse an oversized AST or regex-match calls inside arbitrary code.
      let offset = 0,
        comments = 0;
      if (source.length <= 262144) {
        while (offset < source.length && comments <= 128) {
          if (/\s/.test(source[offset]!)) {
            offset++;
            continue;
          }
          if (source.startsWith("/*", offset)) {
            const end = source.indexOf("*/", offset + 2);
            if (end < 0) break;
            offset = end + 2;
            comments++;
            continue;
          }
          if (source.startsWith("//", offset)) {
            const end = source.slice(offset + 2).search(/[\r\n\u2028\u2029]/);
            offset = end < 0 ? source.length : offset + 2 + end;
            comments++;
            continue;
          }
          break;
        }
      }
      if (
        offset > 0 &&
        comments <= 128 &&
        source.length - offset <= valueFlowLimits.expressionCharacters
      ) {
        const recovered = this.inspectCodeLogs(nodeKey, source.slice(offset));
        return {
          ...recovered,
          diagnostics: [
            ...new Set(["code_log_source_limit", ...recovered.diagnostics]),
          ],
        };
      }
      return { arguments: [], diagnostics: ["code_log_source_limit"] };
    }
    const cacheKey = hash([nodeKey, source]);
    const cached = this.codeLogs.get(cacheKey);
    if (cached) {
      this.replayTouches(this.codeLogTouches.get(cacheKey));
      return structuredClone(cached);
    }
    const node = this.context.nodeByKey.get(nodeKey);
    if (!node)
      return { arguments: [], diagnostics: ["code_logging_scope_unresolved"] };
    // Each Code effect inspection has its own bounded value-flow budget. A
    // large earlier node must not erase later nodes' independent log sources,
    // nor consume the SQL/egress rules' shared transfer budget.
    const logValues = new ValueFlowAnalyzer(this.context, this.options);
    const priorBudget = this.logBudgets.get(nodeKey);
    logValues.requests = priorBudget?.requests ?? 0;
    logValues.constantCharacters = priorBudget?.constantCharacters ?? 0;
    const logFrame = new Set<string>();
    logValues.pushTouches(logFrame);
    try {
      const ast: unknown = parse(source, {
        ecmaVersion: "latest",
        allowReturnOutsideFunction: true,
        allowAwaitOutsideFunction: true,
      });
      if (!isObject(ast)) throw new Error("invalid_ast");
      const result = analyzeCodeLogs(ast, logValues.codeHost(node, 0));
      result.arguments = result.arguments.map((value) =>
        attachFacts(value, nodeKey, this.options.callContext),
      );
      result.throws = result.throws?.map((value) =>
        attachFacts(value, nodeKey, this.options.callContext),
      );
      this.replayTouches(logFrame);
      if (this.codeLogs.size < 128) {
        this.codeLogs.set(cacheKey, structuredClone(result));
        this.codeLogTouches.set(cacheKey, new Set(logFrame));
      }
      return result;
    } catch {
      return { arguments: [], diagnostics: ["javascript_parse_unavailable"] };
    } finally {
      logValues.popTouches();
      // Retain counters, not the analyzer's potentially large value caches.
      // A different source request for the same node cannot reset its budget.
      this.logBudgets.set(nodeKey, {
        requests: logValues.requests,
        constantCharacters: logValues.constantCharacters,
      });
    }
  }

  resolve(
    nodeKey: string,
    value: unknown,
    options: ResolveOptions = {},
  ): AbstractValue {
    const key = hash([nodeKey, typeof value, value, options]);
    const cached = this.resolvedInputs.get(key);
    if (cached) {
      this.replayTouches(this.resolvedInputTouches.get(key));
      return structuredClone(cached);
    }
    const frame = new Set<string>();
    this.pushTouches(frame);
    let result: AbstractValue;
    try {
      result = attachFacts(
        this.resolveValue(nodeKey, value, options, 0),
        nodeKey,
        this.options.callContext,
      );
    } finally {
      this.popTouches();
    }
    if (this.resolvedInputs.size < valueFlowLimits.requests) {
      this.resolvedInputs.set(key, structuredClone(result));
      this.resolvedInputTouches.set(key, frame);
    }
    return result;
  }

  output(nodeKey: string, fieldPath: string, port = 0): AbstractValue {
    return this.nodeValue(nodeKey, parts(fieldPath), port, 0);
  }

  isBlockedByUpstreamGuard(nodeKey: string): NormalizedNode | undefined {
    // Memoize only within this observation: input bindings can change between
    // calls. A recursion-path set alone revisits diamond DAGs exponentially.
    const completed = new Map<string, NormalizedNode | undefined>();
    const visiting = new Set<string>();
    let work = 0;
    let exhausted = false;
    const visit = (key: string): NormalizedNode | undefined => {
      if (
        ++work > valueFlowLimits.requests ||
        visiting.size > valueFlowLimits.recursion
      ) {
        exhausted = true;
        this.note(nodeKey, "flow_budget_exceeded");
        return undefined;
      }
      if (completed.has(key)) return completed.get(key);
      if (visiting.has(key)) return undefined;
      const node = this.context.nodeByKey.get(key);
      if (!node) return undefined;
      if (
        node.type.toLowerCase().includes("trigger") ||
        node.type === prefix + "webhook" ||
        node.type === prefix + "emailReadImap"
      )
        return undefined;
      if (this.context.unsupportedEdges.some((edge) => edge.to === key))
        return undefined;
      const incoming = this.context.edges.filter((edge) => edge.to === key);
      if (!incoming.length) return undefined;
      visiting.add(key);
      let firstGuard: NormalizedNode | undefined;
      let proved = false;
      try {
        for (const edge of incoming) {
          const from = this.context.nodeByKey.get(edge.from);
          if (
            !from ||
            edge.output !== 0 ||
            (isObject(this.context.document.pinData) &&
              Object.hasOwn(this.context.document.pinData, from.name))
          )
            return undefined;
          if (
            !from.disabled &&
            from.type === prefix + "code" &&
            [1, 2].includes(from.typeVersion) &&
            from.raw.continueOnFail !== true &&
            (from.raw.onError === undefined ||
              from.raw.onError === "stopWorkflow")
          ) {
            const codeOutput = this.codeValue(from, [], 0);
            if (codeOutput.alwaysThrows === true) {
              firstGuard ??= from;
              continue;
            }
          }
          const nested = visit(from.key);
          if (!nested) return undefined;
          firstGuard ??= nested;
        }
        proved = true;
        return firstGuard;
      } finally {
        visiting.delete(key);
        completed.set(key, proved ? firstGuard : undefined);
      }
    };
    const guard = visit(nodeKey);
    return exhausted ? undefined : guard;
  }

  projectOrigin(origin: Origin, path: string[]): AbstractValue | undefined {
    if (!safeParts(path) || !this.bounded(origin.nodeKey, 0)) return;
    if (
      origin.contextId !== undefined &&
      origin.contextId !== (this.options.callContext ?? "root")
    )
      return this.options.resolveForeignOrigin?.(origin, path);
    const owner = this.context.nodeByKey.get(origin.nodeKey);
    if (
      owner?.type === prefix + "executeWorkflowTrigger" &&
      this.options.inputBindingState
    )
      this.touchBinding("self");
    return owner
      ? this.source(
          owner,
          [...parts(origin.fieldPath), ...path],
          origin.kind,
          1,
        )
      : undefined;
  }

  resolveExpression(nodeKey: string, expression: string): AbstractValue {
    if (expression.length > valueFlowLimits.expressionCharacters)
      return this.unknown(nodeKey, "expression_size_limit");
    const key = hash(["code_expression", nodeKey, expression]);
    const cached = this.resolvedInputs.get(key);
    if (cached) {
      this.replayTouches(this.resolvedInputTouches.get(key));
      return structuredClone(cached);
    }
    if (!this.bounded(nodeKey, 0))
      return this.unknown(nodeKey, "flow_budget_exceeded");
    const frame = new Set<string>();
    this.pushTouches(frame);
    let result: AbstractValue;
    try {
      result = attachFacts(
        this.expression(nodeKey, expression, 1),
        nodeKey,
        this.options.callContext,
      );
    } finally {
      this.popTouches();
    }
    if (this.resolvedInputs.size < valueFlowLimits.requests) {
      this.resolvedInputs.set(key, structuredClone(result));
      this.resolvedInputTouches.set(key, frame);
    }
    return result;
  }

  private note(nodeKey: string, code: string): void {
    if (
      this.diagnostics.length < 256 &&
      !this.diagnostics.some(
        (item) => item.nodeKey === nodeKey && item.code === code,
      )
    )
      this.diagnostics.push({ nodeKey, code });
  }

  private unknown(
    nodeKey: string,
    code: string,
    values: AbstractValue[] = [],
  ): AbstractValue {
    this.note(nodeKey, code);
    if (!values.length) return empty(nodeKey, code);
    const result = join(values, nodeKey, code);
    return [
      "field_projection_partial",
      "code_collection_shape_unverified",
      "code_collection_cardinality_unverified",
      "code_collection_index_unverified",
      "code_branch_field_optional",
      "code_array_spread_shape_unverified",
      "collection_cardinality_unverified",
      "service_response_shape_unverified",
      "trigger_payload_schema_unverified",
      "trigger_runtime_data_unverified",
    ].includes(code)
      ? result
      : unknownProjection(result);
  }

  private bounded(nodeKey: string, depth: number): boolean {
    this.requests++;
    if (
      depth > valueFlowLimits.recursion ||
      this.requests > valueFlowLimits.requests
    ) {
      this.note(nodeKey, "flow_budget_exceeded");
      return false;
    }
    return true;
  }

  private classify(name: string): {
    sensitivity: Sensitivity;
    basis: string[];
  } {
    if (
      /(?:password|passwd|secret|token|api[_-]?key|authorization|cookie)/i.test(
        name,
      )
    )
      return {
        sensitivity: "secret_candidate",
        basis: ["field_name_inference"],
      };
    if (/(?:email|phone|mobile|ssn|birth|address|full[_-]?name)/i.test(name))
      return { sensitivity: "pii_candidate", basis: ["field_name_inference"] };
    return { sensitivity: "unknown", basis: [] };
  }

  private reserveConstant(nodeKey: string, characters: number): boolean {
    if (
      characters > valueFlowLimits.expressionCharacters ||
      this.constantCharacters + characters >
        valueFlowLimits.expressionCharacters
    ) {
      this.note(nodeKey, "constant_inference_size_limit");
      return false;
    }
    this.constantCharacters += characters;
    return true;
  }

  private literal(
    nodeKey: string,
    value: unknown,
    fieldName = "",
    depth = 0,
  ): AbstractValue {
    if (!this.bounded(nodeKey, depth))
      return this.unknown(nodeKey, "flow_budget_exceeded");
    if (isObject(value) || Array.isArray(value)) {
      const entries = Object.entries(value);
      if (entries.length === 0)
        return {
          ...empty(nodeKey),
          presence: "present",
          sensitivity: "public_literal",
          sensitivityClasses: ["public_literal"],
          sensitivityBasis: ["literal_definition"],
          trust: "internal",
          fullObject: true,
          fields: {},
          fieldsComplete: true,
          valueId: hash(["literal", value]),
        };
      const fields = Object.fromEntries(
        entries
          .slice(0, valueFlowLimits.fields)
          .map(([key, child]) => [
            pointer([key]),
            this.literal(nodeKey, child, key, depth + 1),
          ]),
      );
      const result = join(
        Object.values(fields),
        nodeKey,
        entries.length > valueFlowLimits.fields
          ? "flow_field_limit"
          : undefined,
      );
      return {
        ...result,
        constant: undefined,
        presence: "present",
        fullObject: true,
        fields,
        fieldsComplete: entries.length <= valueFlowLimits.fields,
        valueId: hash([
          "object",
          Object.entries(fields).map(([key, child]) => [key, child.valueId]),
        ]),
      };
    }
    const inferred = this.classify(fieldName);
    const placeholderSecret =
      inferred.sensitivity === "secret_candidate" &&
      typeof value === "string" &&
      isCredentialPlaceholder(value);
    const stringPii =
      typeof value === "string" &&
      /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i.test(value);
    const sensitivity = placeholderSecret
      ? "public_literal"
      : inferred.sensitivity !== "unknown"
        ? inferred.sensitivity
        : stringPii
          ? "pii_candidate"
          : "public_literal";
    const constantFits =
      typeof value !== "string" || this.reserveConstant(nodeKey, value.length);
    const result: AbstractValue = {
      status: "resolved",
      ...((value === null ||
        ["string", "number", "boolean"].includes(typeof value)) &&
      constantFits
        ? { constant: value as string | number | boolean | null }
        : {}),
      presence: "present",
      origins: [
        {
          nodeKey,
          fieldPath: "",
          kind: "literal",
          contextId: this.options.callContext ?? "root",
        },
      ],
      sensitivity,
      sensitivityClasses: unique([
        sensitivity,
        ...(stringPii ? ["pii_candidate" as const] : []),
      ]),
      sensitivityBasis: placeholderSecret
        ? ["credential_placeholder_inference"]
        : inferred.basis.length
          ? inferred.basis
          : stringPii
            ? ["literal_format_inference"]
            : ["literal_definition"],
      trust: "internal",
      transforms: [],
      guards: [],
      paths: [[nodeKey]],
      fullObject: false,
      diagnosticCodes: [],
      valueId: hash(["literal", value]),
    };
    return constantFits
      ? result
      : this.unknown(nodeKey, "constant_inference_size_limit", [result]);
  }

  private source(
    node: NormalizedNode,
    path: string[],
    kind: Origin["kind"],
    depth: number,
  ): AbstractValue {
    const fieldPath = pointer(path);
    const inferred = this.classify(path.at(-1) ?? "");
    const annotations = (this.options.sourceAnnotations ?? [])
      .slice(0, valueFlowLimits.annotations)
      .filter(
        (item) =>
          item.nodeKey === node.key &&
          item.setAssignmentIndex === undefined &&
          safeParts(parts(item.fieldPath)),
      );
    const exactMatches = annotations.filter(
      (item) => pointer(parts(item.fieldPath)) === fieldPath,
    );
    const exact = exactMatches.sort(
      (a, b) => severity(b.sensitivity) - severity(a.sensitivity),
    )[0];
    const credential = kind === "credential";
    const modelGenerated = kind === "model_generated";
    const result: AbstractValue = {
      status: modelGenerated ? "unknown" : "resolved",
      presence: "unknown",
      origins: [
        {
          nodeKey: node.key,
          fieldPath,
          kind,
          contextId: this.options.callContext ?? "root",
        },
      ],
      sensitivity: modelGenerated
        ? "unknown"
        : credential
          ? "secret_candidate"
          : (exact?.sensitivity ?? inferred.sensitivity),
      sensitivityClasses: modelGenerated
        ? ["unknown"]
        : credential
          ? ["secret_candidate"]
          : exact
            ? unique(exactMatches.map((item) => item.sensitivity))
            : [inferred.sensitivity],
      sensitivityBasis: modelGenerated
        ? ["model_generated_unobserved"]
        : credential
          ? ["credential_reference"]
          : exact
            ? ["trusted_" + exact.provenance + "_annotation"]
            : inferred.basis,
      trust: credential
        ? "internal"
        : kind === "webhook" || kind === "subworkflow" || modelGenerated
          ? "external"
          : "unknown",
      transforms: [],
      guards: [],
      paths: [[node.key]],
      fullObject: path.length === 0,
      diagnosticCodes: [],
      valueId: hash([kind, node.key, fieldPath]),
    };
    if (annotations.length && depth < valueFlowLimits.recursion) {
      // Visit each child path once, rather than re-expanding every descendant
      // both directly and through each of its ancestors.
      const children = unique(
        annotations
          .map((item) => parts(item.fieldPath))
          .filter((entry) => pointer(entry).startsWith(fieldPath + "/"))
          .map((entry) => entry[path.length]!),
      );
      result.fields = Object.fromEntries(
        children
          .slice(0, valueFlowLimits.fields)
          .map((part) => [
            pointer([part]),
            this.source(node, [...path, part], kind, depth + 1),
          ]),
      );
      const aggregate = join(
        [result, ...Object.values(result.fields)],
        node.key,
      );
      result.sensitivity = aggregate.sensitivity;
      result.sensitivityClasses = aggregate.sensitivityClasses;
      result.sensitivityBasis = aggregate.sensitivityBasis;
    }
    if (
      (this.options.sourceAnnotations?.length ?? 0) >
      valueFlowLimits.annotations
    )
      return this.unknown(node.key, "source_annotation_limit", [result]);
    if (new Set(exactMatches.map((item) => item.sensitivity)).size > 1)
      return this.unknown(node.key, "source_annotation_conflict", [result]);
    return result;
  }

  private resolveValue(
    nodeKey: string,
    value: unknown,
    options: ResolveOptions,
    depth: number,
  ): AbstractValue {
    if (!this.bounded(nodeKey, depth))
      return this.unknown(nodeKey, "flow_budget_exceeded");
    if (
      typeof value !== "string" ||
      (options.expressionMode !== "template" && !value.startsWith("="))
    )
      return this.literal(nodeKey, value, options.fieldName, depth + 1);
    const template = parameterTemplate(value, options.expressionMode);
    const { text, holes } = template;
    const values = holes.map((hole) =>
      this.expression(nodeKey, hole.expression.slice(2, -2), depth + 1),
    );
    if (template.malformed) {
      if (!template.limitExceeded)
        return this.unknown(nodeKey, "expression_syntax_unsupported", values);
      const limited = this.unknown(
        nodeKey,
        "expression_template_limit",
        values,
      );
      if (!template.syntaxMalformed) return limited;
      this.note(nodeKey, "expression_syntax_unsupported");
      return partialValue(limited, "expression_syntax_unsupported");
    }
    if (!holes.length)
      return this.literal(nodeKey, text, options.fieldName, depth + 1);
    if (
      holes.length === 1 &&
      holes[0]!.offset === 0 &&
      holes[0]!.end === text.length
    )
      return values[0]!;
    const ordered: AbstractValue[] = [];
    let offset = 0;
    for (const [index, match] of holes.entries()) {
      ordered.push(
        this.literal(nodeKey, text.slice(offset, match.offset)),
        values[index]!,
      );
      offset = match.end;
    }
    ordered.push(this.literal(nodeKey, text.slice(offset)));
    return this.transform(nodeKey, ordered, "concatenation");
  }

  private expression(
    nodeKey: string,
    text: string,
    depth: number,
  ): AbstractValue {
    const hasCrossNodeToken = /\$\s*\(|\$(?:node|items)\b/.test(text);
    try {
      const ast = parseExpressionAt(text, 0, {
        ecmaVersion: "latest",
        preserveParens: true,
      }) as unknown;
      if (
        !isObject(ast) ||
        typeof ast.end !== "number" ||
        text.slice(ast.end).trim()
      )
        return this.unknown(
          nodeKey,
          "expression_syntax_unsupported",
          hasCrossNodeToken
            ? [this.unknown(nodeKey, "direct_reference_unconnected")]
            : [],
        );
      const stack: unknown[] = [ast];
      let count = 0;
      while (stack.length) {
        const value = stack.pop();
        if (!isObject(value)) continue;
        if (++count > valueFlowLimits.astNodes)
          return this.unknown(
            nodeKey,
            "expression_ast_limit",
            hasCrossNodeToken
              ? [this.unknown(nodeKey, "direct_reference_unconnected")]
              : [],
          );
        for (const child of Object.values(value)) {
          if (Array.isArray(child)) stack.push(...child);
          else if (isObject(child)) stack.push(child);
        }
      }
      return this.astValue(nodeKey, ast, depth + 1);
    } catch {
      return this.unknown(
        nodeKey,
        "expression_parse_unavailable",
        hasCrossNodeToken
          ? [this.unknown(nodeKey, "direct_reference_unconnected")]
          : [],
      );
    }
  }

  private transform(
    nodeKey: string,
    values: AbstractValue[],
    kind: TransformEvidence["kind"],
  ): AbstractValue {
    const merged = unknownProjection(join(values, nodeKey));
    let constant: string | undefined;
    let constantOverflow = false;
    if (
      kind === "concatenation" &&
      values.every((value) => typeof value.constant === "string")
    ) {
      const length = values.reduce(
        (total, value) => total + (value.constant as string).length,
        0,
      );
      if (this.reserveConstant(nodeKey, length))
        constant = values.map((value) => value.constant).join("");
      else constantOverflow = true;
    }
    const preserveAggregate =
      (kind === "serialization" || kind === "concatenation") &&
      !values.some(
        (value) => transferExtentOf(value).kind === "whole_origin",
      ) &&
      values.some((value) => transferExtentOf(value).kind === "aggregate");
    const result: AbstractValue = {
      ...merged,
      constant,
      fullObject: kind === "serialization" && merged.fullObject,
      ...(preserveAggregate
        ? {
            transferExtent: {
              kind: "aggregate",
              originRefs: unique(
                merged.origins.map((origin) => origin.nodeKey),
              ),
              serialized:
                kind === "serialization" ||
                values.some((value) => transferExtentOf(value).serialized),
              completeness: merged.status === "resolved" ? "known" : "partial",
            },
          }
        : {}),
      contentComplete:
        kind === "serialization" &&
        values.every(
          (value) =>
            value.status === "resolved" &&
            value.fieldsComplete === true &&
            value.fields !== undefined,
        )
          ? true
          : undefined,
      guards: [],
      transforms: [
        ...merged.transforms,
        { nodeKey, kind, inputValueIds: values.map((value) => value.valueId) },
      ].slice(0, valueFlowLimits.alternatives),
      valueId: hash([kind, values.map((value) => value.valueId)]),
    };
    return constantOverflow
      ? this.unknown(nodeKey, "constant_inference_size_limit", [result])
      : result;
  }

  private astValue(
    nodeKey: string,
    ast: Record<string, unknown>,
    depth: number,
  ): AbstractValue {
    if (!this.bounded(nodeKey, depth))
      return this.unknown(nodeKey, "flow_budget_exceeded");
    if (ast.type === "BoundedValue" && isObject(ast.value))
      return structuredClone(ast.value) as unknown as AbstractValue;
    if (ast.type === "ParenthesizedExpression" && isObject(ast.expression))
      return this.astValue(nodeKey, ast.expression, depth + 1);
    if (ast.type === "Literal") {
      if (isObject(ast.regex)) {
        const rawPattern =
          typeof ast.raw === "string"
            ? ast.raw
            : String(ast.regex.pattern ?? "");
        const unescapedDots = rawPattern.replace(/\\\./g, ".");
        const base = join(
          [
            this.literal(nodeKey, rawPattern, "", depth + 1),
            ...(unescapedDots !== rawPattern
              ? [this.literal(nodeKey, unescapedDots, "", depth + 1)]
              : []),
          ],
          nodeKey,
        );
        return {
          ...base,
          constant: undefined,
          fieldsComplete: false,
          valueId: hash(["regex_literal", nodeKey, rawPattern]),
        };
      }
      const value = this.literal(nodeKey, ast.value, "", depth + 1);
      if (ast.boundedClock === true) {
        delete value.constant;
        value.sensitivityBasis = ["runtime_clock"];
        const arguments_ = Array.isArray(ast.boundedClockArguments)
          ? ast.boundedClockArguments
              .filter(isObject)
              .map((argument) => this.astValue(nodeKey, argument, depth + 1))
          : [];
        // Luxon format strings may emit quoted literal text. Formatting a
        // literal must not erase its existing secret/PII candidate classes.
        return {
          ...join([value, ...arguments_], nodeKey),
          fullObject: false,
          fieldsComplete: false,
        };
      }
      return value;
    }
    if (ast.type === "ChainExpression" && isObject(ast.expression)) {
      const value = this.astValue(nodeKey, ast.expression, depth + 1);
      // Optional access may produce undefined. It never establishes a
      // present value or inherits a guard for the non-optional expression.
      return {
        ...value,
        presence: value.presence === "absent" ? "absent" : "unknown",
        guards: [],
        valueId: hash(["optional_access", value.valueId]),
      };
    }
    if (
      ast.type === "LogicalExpression" &&
      ["||", "??", "&&"].includes(String(ast.operator)) &&
      isObject(ast.left) &&
      isObject(ast.right)
    ) {
      // Both alternatives are possible; do not execute truthiness/nullish
      // checks or turn a fallback into sanitization of the original value.
      const values = [
        this.astValue(nodeKey, ast.left, depth + 1),
        this.astValue(nodeKey, ast.right, depth + 1),
      ];
      return {
        ...join(values, nodeKey, undefined, true),
        // A logical selection is not a direct source reference, even when
        // both alternatives are scalar or their object shape is unknown.
        fieldsComplete: false,
        guards: [],
        valueId: hash([
          "logical_selection",
          ast.operator,
          values.map((v) => v.valueId),
        ]),
      };
    }
    if (
      ast.type === "UnaryExpression" &&
      ["!", "+", "-", "typeof", "void"].includes(String(ast.operator)) &&
      isObject(ast.argument)
    ) {
      const argument = this.astValue(nodeKey, ast.argument, depth + 1);
      if (
        (ast.operator === "-" || ast.operator === "+") &&
        argument.status === "resolved" &&
        typeof argument.constant === "number" &&
        Number.isFinite(argument.constant)
      ) {
        return {
          ...argument,
          constant:
            ast.operator === "-" ? -argument.constant : +argument.constant,
          valueId: hash([
            "unary_numeric_literal",
            ast.operator,
            argument.valueId,
          ]),
        };
      }
      return this.transform(
        nodeKey,
        [argument],
        ast.operator === "+" || ast.operator === "-"
          ? "numeric_conversion"
          : "string_processing",
      );
    }
    if (
      ast.type === "Identifier" &&
      (ast.name === "$now" || ast.name === "$today")
    ) {
      return {
        ...this.literal(nodeKey, "", "", depth + 1),
        constant: undefined,
        fieldsComplete: false,
        sensitivityBasis: ["runtime_clock"],
        valueId: hash(["runtime_clock", nodeKey, ast.name]),
      };
    }
    if (
      ast.type === "NewExpression" &&
      isObject(ast.callee) &&
      ast.callee.type === "Identifier" &&
      ast.callee.name === "Date" &&
      Array.isArray(ast.arguments) &&
      ast.arguments.length <= 7 &&
      ast.arguments.every(
        (arg) => isObject(arg) && arg.type !== "SpreadElement",
      )
    ) {
      const clockBase: AbstractValue = {
        ...this.literal(nodeKey, "", "", depth + 1),
        constant: undefined,
        fieldsComplete: false,
        sensitivityBasis: ["runtime_clock"],
      };
      const args = ast.arguments.map((arg) =>
        this.astValue(nodeKey, arg as Record<string, unknown>, depth + 1),
      );
      const transformed = this.transform(
        nodeKey,
        [clockBase, ...args],
        "string_processing",
      );
      return {
        ...transformed,
        constant: undefined,
        fullObject: false,
        fieldsComplete: false,
        guards: [],
        valueId: hash(["new_date", nodeKey, args.map((arg) => arg.valueId)]),
      };
    }
    if (
      ast.type === "Identifier" &&
      (ast.name === "$itemIndex" || ast.name === "$runIndex")
    ) {
      return {
        ...this.literal(nodeKey, 0, "", depth + 1),
        constant: undefined,
        fieldsComplete: false,
        sensitivityBasis: ["runtime_metadata"],
        valueId: hash(["runtime_metadata", nodeKey, ast.name]),
      };
    }
    if (
      ast.type === "MemberExpression" &&
      ast.computed !== true &&
      isObject(ast.object) &&
      ast.object.type === "Identifier" &&
      isObject(ast.property) &&
      ast.property.type === "Identifier" &&
      ((ast.object.name === "$workflow" &&
        ["id", "name", "active"].includes(String(ast.property.name))) ||
        (ast.object.name === "$execution" &&
          ["id", "mode"].includes(String(ast.property.name))))
    ) {
      return {
        ...this.literal(nodeKey, "", "", depth + 1),
        constant: undefined,
        fieldsComplete: false,
        sensitivityBasis: ["runtime_metadata"],
        valueId: hash([
          "runtime_metadata",
          nodeKey,
          ast.object.name,
          ast.property.name,
        ]),
      };
    }
    if (
      ast.type === "CallExpression" &&
      isObject(ast.callee) &&
      ast.callee.type === "MemberExpression" &&
      isObject(ast.callee.object) &&
      ast.callee.object.name === "$input" &&
      isObject(ast.callee.property) &&
      ast.callee.property.name === "all" &&
      Array.isArray(ast.arguments) &&
      ast.arguments.length === 0
    )
      return selectItem(
        { ...this.input(nodeKey, [], depth + 1), fullObject: true },
        nodeKey,
        "all",
        undefined,
        this.options.callContext,
      );
    const ref = this.reference(ast);
    if (ref) {
      if (!safeParts(ref.path))
        return this.unknown(nodeKey, "unsafe_field_reference");
      if (ref.kind === "current") {
        const value = this.input(nodeKey, ref.path, depth + 1);
        return ref.selector
          ? selectItem(
              value,
              nodeKey,
              ref.selector,
              ref.index,
              this.options.callContext,
            )
          : value;
      }
      if (ref.kind === "credential") {
        const owner = this.context.nodeByKey.get(nodeKey);
        if (!owner) return this.unknown(nodeKey, "node_missing");
        return {
          ...this.source(owner, ref.path, "credential", depth + 1),
          sensitivity: "secret_candidate",
          sensitivityClasses: ["secret_candidate"],
          sensitivityBasis: ["credential_reference"],
          trust: "internal",
        };
      }
      if (ref.kind === "node_param") {
        const matchingNodes = this.context.nodes.filter(
          (candidate) => candidate.name === ref.name,
        );
        const source =
          matchingNodes.length === 1 ? matchingNodes[0] : undefined;
        if (!source)
          return this.unknown(nodeKey, "node_parameter_reference_unresolved");
        const first = ref.path[0];
        if (first === undefined || !Object.hasOwn(source.parameters, first))
          return this.unknown(nodeKey, "node_parameter_reference_unresolved");
        const paramKey = `param:${source.key}:${pointer([first])}`;
        if (this.active.has(paramKey)) {
          this.note(nodeKey, "cyclic_dataflow");
          return this.unknown(nodeKey, "cyclic_dataflow");
        }
        let raw: unknown = source.parameters[first];
        if (isObject(raw) && raw.__rl === true) {
          if (raw.__regex !== undefined || typeof raw.value !== "string")
            return this.unknown(
              nodeKey,
              "node_parameter_reference_unresolved",
              this.parameterExpressions(nodeKey, raw, depth + 1),
            );
          raw = raw.value;
        }
        this.active.add(paramKey);
        try {
          // n8n's getter resolves only the top-level parameter. Nested object
          // members are then ordinary property reads, including '=' strings.
          const resolved =
            typeof raw === "string" && raw.startsWith("=")
              ? this.resolveValue(nodeKey, raw, { fieldName: first }, depth + 1)
              : this.literal(source.key, raw, first, depth + 1);
          return ref.path.length > 1
            ? this.project(resolved, ref.path.slice(1), nodeKey, depth + 1)
            : resolved;
        } finally {
          this.active.delete(paramKey);
        }
      }
      const source = this.context.nodeByName.get(ref.name!);
      if (!source || !this.connected(source.key, nodeKey))
        return this.unknown(nodeKey, "direct_reference_unconnected");
      const selected = selectItem(
        this.nodeValue(source.key, ref.path, 0, depth + 1),
        source.key,
        ref.selector ?? "paired",
        ref.index,
        this.options.callContext,
        this.pairedPathSupported(source.key, nodeKey),
      );
      if (
        selected.status !== "resolved" ||
        ref.selector !== "first" ||
        source.type !== prefix + "webhook" ||
        this.context.edges.some((edge) => edge.to === source.key) ||
        this.context.unsupportedEdges.length > 0 ||
        !this.pairedPathSupported(source.key, nodeKey)
      )
        return selected;
      const incoming = this.context.edges.find((edge) => edge.to === nodeKey);
      const guard = incoming && this.context.nodeByKey.get(incoming.from);
      if (
        !incoming ||
        !guard ||
        guard.disabled ||
        guard.type !== prefix + "if" ||
        ![2, 2.1, 2.2, 2.3].includes(guard.typeVersion) ||
        guard.raw.rewireOutputLogTo !== undefined
      )
        return selected;
      const observed = this.branchValue(
        guard,
        ref.path,
        incoming.output,
        depth + 1,
        selected,
      );
      return observed.guards.length ? observed : selected;
    }
    if (
      ast.type === "MemberExpression" &&
      isObject(ast.object) &&
      ast.object.type === "Identifier" &&
      ast.object.name === "$node" &&
      isObject(ast.property)
    ) {
      const targetName =
        ast.computed === true
          ? ast.property.type === "Literal"
            ? ast.property.value
            : undefined
          : ast.property.name;
      if (typeof targetName !== "string") {
        const dynamicKey = this.astValue(nodeKey, ast.property, depth + 1);
        return this.unknown(nodeKey, "direct_reference_unconnected", [
          dynamicKey,
        ]);
      }
      const source = this.context.nodeByName.get(targetName);
      if (!source || !this.connected(source.key, nodeKey))
        return this.unknown(nodeKey, "direct_reference_unconnected");
      return this.unknown(nodeKey, "expression_semantics_unsupported", [
        this.nodeValue(source.key, [], 0, depth + 1),
      ]);
    }
    if (
      ast.type === "CallExpression" &&
      isObject(ast.callee) &&
      ast.callee.type === "Identifier" &&
      (ast.callee.name === "$" || ast.callee.name === "$items") &&
      Array.isArray(ast.arguments)
    ) {
      if (ast.arguments.length === 1 && isObject(ast.arguments[0])) {
        const argVal = this.astValue(nodeKey, ast.arguments[0], depth + 1);
        if (
          argVal.status === "resolved" &&
          typeof argVal.constant === "string"
        ) {
          const source = this.context.nodeByName.get(argVal.constant);
          if (!source || !this.connected(source.key, nodeKey))
            return this.unknown(nodeKey, "direct_reference_unconnected");
          return this.unknown(nodeKey, "expression_semantics_unsupported", [
            this.nodeValue(source.key, [], 0, depth + 1),
          ]);
        }
        return this.unknown(nodeKey, "direct_reference_unconnected", [argVal]);
      }
      return this.unknown(nodeKey, "direct_reference_unconnected");
    }
    if (
      ast.type === "MemberExpression" &&
      isObject(ast.object) &&
      isObject(ast.property)
    ) {
      const key =
        ast.computed === true
          ? ast.property.type === "Literal"
            ? ast.property.value
            : undefined
          : ast.property.name;
      if (
        (typeof key === "string" || typeof key === "number") &&
        safeParts([String(key)])
      )
        return this.project(
          this.astValue(nodeKey, ast.object, depth + 1),
          [String(key)],
          nodeKey,
          depth + 1,
        );
    }
    if (
      ast.type === "CallExpression" &&
      isObject(ast.callee) &&
      Array.isArray(ast.arguments) &&
      ast.arguments.length === 1 &&
      isObject(ast.arguments[0])
    ) {
      const name =
        ast.callee.type === "Identifier" ? ast.callee.name : undefined;
      if (
        name === "Number" ||
        name === "parseInt" ||
        name === "parseFloat" ||
        name === "encodeURIComponent" ||
        name === "encodeURI" ||
        name === "decodeURIComponent" ||
        name === "decodeURI" ||
        name === "String" ||
        name === "Boolean"
      )
        return this.transform(
          nodeKey,
          [this.astValue(nodeKey, ast.arguments[0], depth + 1)],
          name === "String" ||
            name === "Boolean" ||
            name === "decodeURIComponent" ||
            name === "decodeURI"
            ? "string_processing"
            : name === "encodeURIComponent" || name === "encodeURI"
              ? "url_component_encoding"
              : "numeric_conversion",
        );
      if (
        ast.callee.type === "MemberExpression" &&
        ast.callee.computed !== true &&
        isObject(ast.callee.object) &&
        ast.callee.object.name === "Array" &&
        isObject(ast.callee.property) &&
        ast.callee.property.name === "isArray"
      )
        return this.transform(
          nodeKey,
          [this.astValue(nodeKey, ast.arguments[0], depth + 1)],
          "string_processing",
        );
      if (
        ast.callee.type === "MemberExpression" &&
        isObject(ast.callee.object) &&
        ast.callee.object.name === "JSON" &&
        isObject(ast.callee.property) &&
        ast.callee.property.name === "stringify"
      )
        return this.transform(
          nodeKey,
          [this.astValue(nodeKey, ast.arguments[0], depth + 1)],
          "serialization",
        );
      if (
        ast.callee.type === "MemberExpression" &&
        isObject(ast.callee.object) &&
        ast.callee.object.name === "JSON" &&
        isObject(ast.callee.property) &&
        ast.callee.property.name === "parse"
      ) {
        const input = this.astValue(nodeKey, ast.arguments[0], depth + 1);
        if (
          typeof input.constant === "string" &&
          input.constant.length <= valueFlowLimits.expressionCharacters
        ) {
          try {
            const decoded = this.literal(
              nodeKey,
              JSON.parse(input.constant),
              "",
              depth + 1,
            );
            const value = join([input, decoded], nodeKey);
            return {
              ...value,
              constant: decoded.constant,
              fullObject: decoded.fullObject,
              fieldsComplete: false,
              transforms: [
                ...value.transforms,
                {
                  nodeKey,
                  kind: "json_parsing",
                  inputValueIds: [input.valueId],
                },
              ],
            };
          } catch {
            return this.unknown(nodeKey, "json_parse_content_unresolved", [
              input,
            ]);
          }
        }
        return {
          ...this.unknown(nodeKey, "json_parse_shape_unverified", [input]),
          fullObject: true,
          fieldsComplete: false,
          guards: [],
        };
      }
    }
    if (
      ast.type === "CallExpression" &&
      isObject(ast.callee) &&
      ast.callee.type === "MemberExpression" &&
      isObject(ast.callee.object) &&
      isObject(ast.callee.property) &&
      ast.callee.computed !== true &&
      Array.isArray(ast.arguments) &&
      ast.arguments.every(isObject)
    ) {
      const method = ast.callee.property.name;
      if (
        isObject(ast.callee.object) &&
        ast.callee.object.type === "Identifier" &&
        ast.callee.object.name === "Date" &&
        method === "now" &&
        ast.arguments.length === 0
      ) {
        return {
          ...this.literal(nodeKey, 0, "", depth + 1),
          constant: undefined,
          fieldsComplete: false,
          sensitivityBasis: ["runtime_clock"],
          valueId: hash(["date_now", nodeKey]),
        };
      }
      if (
        isObject(ast.callee.object) &&
        ast.callee.object.type === "Identifier" &&
        ast.callee.object.name === "Math" &&
        [
          "abs",
          "ceil",
          "floor",
          "round",
          "trunc",
          "min",
          "max",
          "pow",
          "sqrt",
          "sign",
          "random",
        ].includes(String(method)) &&
        ast.arguments.every((arg) => arg.type !== "SpreadElement")
      ) {
        if (method === "random" && ast.arguments.length === 0) {
          return {
            ...this.literal(nodeKey, 0, "", depth + 1),
            constant: undefined,
            fieldsComplete: false,
            sensitivityBasis: ["runtime_metadata"],
            valueId: hash(["math_random", nodeKey]),
          };
        }
        if (ast.arguments.length > 0 && ast.arguments.length <= 16) {
          return this.transform(
            nodeKey,
            ast.arguments.map((argument) =>
              this.astValue(nodeKey, argument, depth + 1),
            ),
            "numeric_conversion",
          );
        }
      }
      if (
        [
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
          "getDay",
          "getHours",
          "getMinutes",
          "getSeconds",
          "getMilliseconds",
          "getTime",
          "getUTCFullYear",
          "getUTCMonth",
          "getUTCDate",
          "toFormat",
          "toISO",
          "toISODate",
          "toMillis",
          "toSeconds",
          "minus",
          "plus",
          "startOf",
          "endOf",
          "setZone",
        ].includes(String(method)) &&
        ast.arguments.length <= 4 &&
        ast.arguments.every((arg) => arg.type !== "SpreadElement")
      ) {
        const receiver = this.astValue(nodeKey, ast.callee.object, depth + 1);
        if (receiver.sensitivityBasis.includes("runtime_clock")) {
          const args = ast.arguments.map((argument) =>
            this.astValue(nodeKey, argument, depth + 1),
          );
          const transformed = this.transform(
            nodeKey,
            [receiver, ...args],
            "string_processing",
          );
          return {
            ...transformed,
            constant: undefined,
            fullObject: false,
            fieldsComplete: false,
            guards: [],
            valueId: hash([
              "clock_method",
              String(method),
              receiver.valueId,
              args.map((arg) => arg.valueId),
            ]),
          };
        }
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
          "split",
          "join",
          "slice",
          "substring",
          "concat",
          "includes",
          "startsWith",
          "endsWith",
          "padStart",
          "padEnd",
          "repeat",
          "charAt",
          "at",
          "indexOf",
          "lastIndexOf",
          "search",
          "localeCompare",
          "normalize",
          "toString",
        ].includes(String(method))
      ) {
        const receiver = this.astValue(nodeKey, ast.callee.object, depth + 1);
        const args = ast.arguments.map((argument) =>
          this.astValue(nodeKey, argument, depth + 1),
        );
        const result = this.transform(
          nodeKey,
          [receiver, ...args],
          "string_processing",
        );
        if (method === "split")
          return {
            ...this.unknown(nodeKey, "string_split_cardinality_unverified", [
              result,
            ]),
            fullObject: true,
            fieldsComplete: false,
          };
        return result;
      }
    }
    if (
      ast.type === "ConditionalExpression" &&
      isObject(ast.test) &&
      isObject(ast.consequent) &&
      isObject(ast.alternate)
    ) {
      const condition = this.astValue(nodeKey, ast.test, depth + 1);
      const values = [
        this.astValue(nodeKey, ast.consequent, depth + 1),
        this.astValue(nodeKey, ast.alternate, depth + 1),
      ];
      const selected = join(values, nodeKey, undefined, true);
      if (
        selected.projectionAlternatives &&
        !projectionShapeFits([...selected.projectionAlternatives, condition])
      )
        return this.unknown(nodeKey, "code_value_shape_limit", [
          selected,
          condition,
        ]);
      return {
        ...join([condition, selected], nodeKey),
        projectionAlternatives: selected.projectionAlternatives,
        projectionDependencies: selected.projectionAlternatives
          ? [unknownProjection(condition)]
          : undefined,
        guards: [],
        fieldsComplete: false,
        valueId: hash([
          "conditional_selection",
          condition.valueId,
          values.map((value) => value.valueId),
        ]),
      };
    }
    if (
      ast.type === "BinaryExpression" &&
      isObject(ast.left) &&
      isObject(ast.right)
    ) {
      if (ast.operator === "+")
        return this.transform(
          nodeKey,
          [
            this.astValue(nodeKey, ast.left, depth + 1),
            this.astValue(nodeKey, ast.right, depth + 1),
          ],
          "concatenation",
        );
      if (["-", "*", "/", "%", "**"].includes(String(ast.operator)))
        return this.transform(
          nodeKey,
          [
            this.astValue(nodeKey, ast.left, depth + 1),
            this.astValue(nodeKey, ast.right, depth + 1),
          ],
          "numeric_conversion",
        );
      if (
        ["===", "!==", "==", "!=", "<", "<=", ">", ">=", "in"].includes(
          String(ast.operator),
        )
      )
        return this.transform(
          nodeKey,
          [
            this.astValue(nodeKey, ast.left, depth + 1),
            this.astValue(nodeKey, ast.right, depth + 1),
          ],
          "string_processing",
        );
    }
    if (
      ast.type === "TemplateLiteral" &&
      Array.isArray(ast.expressions) &&
      Array.isArray(ast.quasis)
    ) {
      const ordered: AbstractValue[] = [];
      for (const [index, quasi] of ast.quasis.entries()) {
        ordered.push(
          isObject(quasi) &&
            isObject(quasi.value) &&
            typeof quasi.value.cooked === "string"
            ? this.literal(nodeKey, quasi.value.cooked)
            : this.unknown(nodeKey, "expression_syntax_unsupported"),
        );
        if (index < ast.expressions.length) {
          const value = ast.expressions[index];
          ordered.push(
            isObject(value)
              ? this.astValue(nodeKey, value, depth + 1)
              : this.unknown(nodeKey, "expression_syntax_unsupported"),
          );
        }
      }
      if (ast.quasis.length !== ast.expressions.length + 1)
        return this.unknown(nodeKey, "expression_syntax_unsupported", ordered);
      return this.transform(nodeKey, ordered, "concatenation");
    }
    if (ast.type === "ObjectExpression" && Array.isArray(ast.properties)) {
      if (!ast.properties.length)
        return this.literal(nodeKey, {}, "", depth + 1);
      const fields: Record<string, AbstractValue> = {};
      const properties = ast.properties;
      const withFieldHint = (
        value: AbstractValue,
        name: string,
      ): AbstractValue => {
        const inferred = this.classify(name);
        return inferred.sensitivity === "unknown" ||
          value.sensitivityBasis.some((basis) => basis.startsWith("trusted_"))
          ? value
          : {
              ...value,
              sensitivity:
                severity(inferred.sensitivity) > severity(value.sensitivity)
                  ? inferred.sensitivity
                  : value.sensitivity,
              sensitivityClasses: unique([
                ...value.sensitivityClasses,
                inferred.sensitivity,
              ]),
              sensitivityBasis: unique([
                ...value.sensitivityBasis,
                ...inferred.basis,
              ]),
            };
      };
      const unresolved = (code: string, start: number): AbstractValue => {
        const candidates = Object.values(fields);
        for (const item of properties.slice(start, valueFlowLimits.fields)) {
          if (!isObject(item)) continue;
          if (item.type === "Property" && item.kind !== "init")
            candidates.push(this.input(nodeKey, [], depth + 1));
          if (item.computed === true && isObject(item.key))
            candidates.push(this.astValue(nodeKey, item.key, depth + 1));
          if (isObject(item.value)) {
            const value = this.astValue(nodeKey, item.value, depth + 1);
            const name =
              item.computed !== true && isObject(item.key)
                ? (item.key.name ?? item.key.value)
                : undefined;
            candidates.push(
              typeof name === "string" ? withFieldHint(value, name) : value,
            );
          }
          if (item.type === "SpreadElement" && isObject(item.argument))
            candidates.push(this.astValue(nodeKey, item.argument, depth + 1));
        }
        if (properties.length > valueFlowLimits.fields)
          candidates.push(this.unknown(nodeKey, "flow_field_limit"));
        return this.unknown(nodeKey, code, candidates);
      };
      for (const [index, item] of properties
        .slice(0, valueFlowLimits.fields)
        .entries()) {
        if (
          !isObject(item) ||
          item.type !== "Property" ||
          item.computed === true ||
          item.kind !== "init" ||
          !isObject(item.key) ||
          !isObject(item.value)
        )
          return unresolved("object_expression_unsupported", index);
        const name =
          item.key.type === "Identifier" ? item.key.name : item.key.value;
        if (typeof name !== "string" || !safeParts([name]))
          return unresolved("unsafe_field_reference", index);
        const value = this.astValue(nodeKey, item.value, depth + 1);
        // Object syntax and Code aliases retain the same field-name hints as
        // JSON/Set mappings. A hint adds a class; it never replaces the value's
        // existing secret, personal, public or unknown possibilities.
        fields[pointer([name])] = withFieldHint(value, name);
      }
      const children = Object.values(fields);
      const result = join(
        children,
        nodeKey,
        ast.properties.length > valueFlowLimits.fields
          ? "flow_field_limit"
          : undefined,
      );
      const hasWholeOriginChild = children.some(
        (child) => transferExtentOf(child).kind === "whole_origin",
      );
      return {
        ...result,
        constant: undefined,
        fullObject: true,
        ...(hasWholeOriginChild
          ? {}
          : {
              transferExtent: {
                kind: "aggregate",
                originRefs: unique(
                  result.origins.map((origin) => origin.nodeKey),
                ),
                serialized: false,
                completeness:
                  result.status === "resolved" ? "known" : "partial",
              },
            }),
        fields,
        fieldsComplete: ast.properties.length <= valueFlowLimits.fields,
        valueId: hash(
          Object.entries(fields).map(([name, value]) => [name, value.valueId]),
        ),
      };
    }
    if (ast.type === "ArrayExpression" && Array.isArray(ast.elements)) {
      if (!ast.elements.length) return this.literal(nodeKey, [], "", depth + 1);
      const fields = Object.fromEntries(
        ast.elements
          .slice(0, valueFlowLimits.fields)
          .map((value, index) => [
            pointer([String(index)]),
            isObject(value)
              ? this.astValue(nodeKey, value, depth + 1)
              : this.literal(nodeKey, null),
          ]),
      );
      const children = Object.values(fields);
      const arrayResult = join(
        children,
        nodeKey,
        ast.elements.length > valueFlowLimits.fields
          ? "flow_field_limit"
          : undefined,
      );
      const hasWholeOriginChild = children.some(
        (child) => transferExtentOf(child).kind === "whole_origin",
      );
      return {
        ...arrayResult,
        constant: undefined,
        fullObject: true,
        ...(hasWholeOriginChild
          ? {}
          : {
              transferExtent: {
                kind: "aggregate",
                originRefs: unique(
                  arrayResult.origins.map((origin) => origin.nodeKey),
                ),
                serialized: false,
                completeness:
                  arrayResult.status === "resolved" ? "known" : "partial",
              },
            }),
        fields,
        fieldsComplete: ast.elements.length <= valueFlowLimits.fields,
      };
    }
    const candidates: AbstractValue[] = [];
    for (const child of Object.values(ast)) {
      if (isObject(child) && typeof child.type === "string")
        candidates.push(this.astValue(nodeKey, child, depth + 1));
      else if (Array.isArray(child))
        for (const entry of child)
          if (isObject(entry) && typeof entry.type === "string")
            candidates.push(this.astValue(nodeKey, entry, depth + 1));
    }
    return this.unknown(
      nodeKey,
      "expression_semantics_unsupported",
      candidates,
    );
  }

  private reference(ast: Record<string, unknown>):
    | {
        kind: "current" | "direct" | "credential" | "node_param";
        name?: string;
        path: string[];
        selector?: ItemContext["selector"];
        index?: number;
      }
    | undefined {
    const suffix: string[] = [];
    let current = ast;
    while (true) {
      if (
        current.type === "ParenthesizedExpression" &&
        isObject(current.expression)
      ) {
        current = current.expression;
        continue;
      }
      if (!(
        current.type === "MemberExpression" &&
        isObject(current.object) &&
        isObject(current.property)
      ))
        break;
      const key =
        current.computed === true
          ? current.property.type === "Literal"
            ? current.property.value
            : undefined
          : current.property.name;
      if (typeof key !== "string" && typeof key !== "number") return;
      suffix.unshift(String(key));
      current = current.object;
    }
    if (current.type === "Identifier" && current.name === "$json")
      return { kind: "current", path: suffix };
    if (
      current.type === "Identifier" &&
      current.name === "$input" &&
      suffix[0] === "item" &&
      suffix[1] === "json"
    )
      return { kind: "current", path: suffix.slice(2) };
    if (
      current.type === "Identifier" &&
      current.name === "$node" &&
      suffix.length >= 2 &&
      suffix[1] === "json"
    )
      return { kind: "direct", name: suffix[0], path: suffix.slice(2) };
    if (
      current.type === "Identifier" &&
      current.name === "$node" &&
      suffix.length >= 3 &&
      suffix[1] === "parameter"
    )
      return { kind: "node_param", name: suffix[0], path: suffix.slice(2) };
    if (
      current.type === "CallExpression" &&
      isObject(current.callee) &&
      current.callee.name === "$" &&
      Array.isArray(current.arguments) &&
      current.arguments.length === 1 &&
      isObject(current.arguments[0]) &&
      current.arguments[0].type === "Literal" &&
      typeof current.arguments[0].value === "string"
    ) {
      if (suffix[0] === "item" && suffix[1] === "json")
        return {
          kind: "direct",
          name: current.arguments[0].value,
          path: suffix.slice(2),
          selector: "paired",
        };
      if (suffix[0] === "params" && suffix.length >= 2)
        return {
          kind: "node_param",
          name: current.arguments[0].value,
          path: suffix.slice(1),
        };
    }
    if (
      current.type === "Identifier" &&
      ["$env", "$credentials"].includes(String(current.name))
    )
      return {
        kind: "credential",
        path: [String(current.name).slice(1), ...suffix],
      };
    if (
      current.type === "CallExpression" &&
      isObject(current.callee) &&
      current.callee.type === "MemberExpression" &&
      isObject(current.callee.property) &&
      ["first", "last", "all"].includes(String(current.callee.property.name)) &&
      isObject(current.callee.object) &&
      Array.isArray(current.arguments) &&
      current.arguments.length === 0 &&
      (suffix[0] === "json" ||
        (current.callee.property.name === "all" &&
          /^\d+$/.test(suffix[0] ?? "") &&
          suffix[1] === "json"))
    ) {
      const target = current.callee.object;
      const indexed = current.callee.property.name === "all";
      const selectedPath = suffix.slice(indexed ? 2 : 1);
      const selector = indexed
        ? "index"
        : current.callee.property.name === "first"
          ? "first"
          : "unknown";
      const index = indexed ? Number(suffix[0]) : undefined;
      if (target.type === "Identifier" && target.name === "$input")
        return { kind: "current", path: selectedPath, selector, index };
      if (
        target.type === "CallExpression" &&
        isObject(target.callee) &&
        target.callee.name === "$" &&
        Array.isArray(target.arguments) &&
        target.arguments.length === 1 &&
        isObject(target.arguments[0]) &&
        target.arguments[0].type === "Literal" &&
        typeof target.arguments[0].value === "string"
      )
        return {
          kind: "direct",
          name: target.arguments[0].value,
          path: selectedPath,
          selector,
          index,
        };
    }
  }

  private parameterExpressions(
    nodeKey: string,
    parameters: unknown,
    depth: number,
  ): AbstractValue[] {
    if (depth > 24) {
      this.note(nodeKey, "parameter_expression_limit");
      return [this.unknown(nodeKey, "parameter_expression_limit", [])];
    }
    const results: AbstractValue[] = [];
    const pending: { value: unknown; walkDepth: number }[] = [
      { value: parameters, walkDepth: 0 },
    ];
    let visited = 0;
    let truncated = false;
    while (pending.length > 0 && visited < 256 && results.length < 32) {
      visited++;
      const { value, walkDepth } = pending.pop()!;
      if (walkDepth > 16) {
        truncated = true;
        continue;
      }
      if (
        typeof value === "string" &&
        value.startsWith("=") &&
        value.includes("{{")
      ) {
        results.push(this.resolveValue(nodeKey, value, {}, depth + 1));
      } else if (Array.isArray(value)) {
        if (value.length > 64) truncated = true;
        for (const item of value.slice(0, 64))
          pending.push({ value: item, walkDepth: walkDepth + 1 });
      } else if (isObject(value)) {
        const entries = Object.values(value);
        if (entries.length > 64) truncated = true;
        for (const item of entries.slice(0, 64))
          pending.push({ value: item, walkDepth: walkDepth + 1 });
      }
    }
    if (pending.length > 0) truncated = true;
    if (truncated) {
      this.note(nodeKey, "parameter_expression_limit");
      results.push(this.unknown(nodeKey, "parameter_expression_limit", []));
    }
    return results;
  }

  private connected(from: string, to: string): boolean {
    const pending = [from],
      visited = new Set<string>();
    while (pending.length && visited.size <= 64) {
      const key = pending.shift()!;
      if (key === to) return true;
      if (visited.has(key)) continue;
      visited.add(key);
      pending.push(
        ...this.context.edges
          .filter((edge) => edge.from === key)
          .map((edge) => edge.to),
      );
    }
    return false;
  }

  private pairedPathSupported(from: string, to: string): boolean {
    const seen = new Set<string>();
    let current = to;
    while (current !== from && seen.size < 64) {
      if (seen.has(current)) return false;
      seen.add(current);
      const incoming = this.context.edges.filter((edge) => edge.to === current);
      if (incoming.length !== 1 || incoming[0]!.input !== 0) return false;
      current = incoming[0]!.from;
      if (current === from) return true;
      const node = this.context.nodeByKey.get(current);
      if (
        !node ||
        node.raw.alwaysOutputData === true ||
        node.raw.executeOnce === true ||
        node.raw.continueOnFail === true ||
        (node.raw.onError !== undefined && node.raw.onError !== "stopWorkflow")
      )
        return false;
      if (!(
        (node.type === prefix + "noOp" && node.typeVersion === 1) ||
        (node.type === prefix + "set" &&
          [1, 2, 3, 3.1, 3.2, 3.3, 3.4, 3.5].includes(node.typeVersion)) ||
        (node.type === prefix + "if" &&
          [2, 2.1, 2.2, 2.3].includes(node.typeVersion)) ||
        isStaticIntervalWait(node) ||
        isStaticItemLimit(node)
      ))
        return false;
    }
    return current === from;
  }

  private workflowToolFallback(
    node: NormalizedNode,
    depth: number,
  ): AbstractValue {
    const mapper = isObject(node.parameters.workflowInputs)
      ? node.parameters.workflowInputs
      : undefined;
    const schema = Array.isArray(mapper?.schema) ? mapper.schema : [];
    const removed = new Set(
      schema
        .filter(isObject)
        .filter(
          (field) =>
            field.removed === true && typeof field.displayName === "string",
        )
        .map((field) => field.displayName),
    );
    const values: unknown[] =
      schema.length && isObject(mapper?.value)
        ? Object.entries(mapper.value)
            .filter(([name]) => !removed.has(name))
            .map(([, value]) => value)
        : [];
    if (
      isObject(node.parameters.fields) &&
      Array.isArray(node.parameters.fields.values)
    )
      values.push(
        ...node.parameters.fields.values.flatMap((entry) =>
          isObject(entry)
            ? Object.entries(entry)
                .filter(([key]) => key !== "name" && key !== "type")
                .map(([, value]) => value)
            : [],
        ),
      );
    const summary = boundedArgumentSummary(
      node.key,
      values,
      (value) => this.resolveValue(node.key, value, {}, depth + 1),
      "workflow_tool_argument_fallback_unresolved",
    );
    if (summary.diagnosticCodes.includes("subworkflow_argument_summary_limit"))
      this.note(node.key, "subworkflow_argument_summary_limit");
    return unknownProjection(
      this.unknown(node.key, "workflow_tool_child_output_unresolved", [
        summary,
        modelGeneratedValue(
          node.key,
          "/query",
          this.options.callContext ?? "root",
        ),
      ]),
    );
  }

  private input(
    nodeKey: string,
    path: string[],
    depth: number,
    inputIndex?: number,
  ): AbstractValue {
    const edges = this.context.edges.filter(
      (edge) =>
        edge.to === nodeKey &&
        (inputIndex === undefined || edge.input === inputIndex),
    );
    if (
      inputIndex === undefined &&
      this.context.nodeByKey.get(nodeKey)?.type !== prefix + "merge" &&
      edges.some((edge) => edge.input !== 0)
    )
      return this.unknown(nodeKey, "input_port_unsupported");
    const value = join(
      edges.map((edge) =>
        this.nodeValue(edge.from, path, edge.output, depth + 1),
      ),
      nodeKey,
      undefined,
      true,
    );
    // Joining incoming item streams retains provenance, not row position.
    if (edges.length > 1) {
      value.itemContext = value.itemContext
        ? { ...value.itemContext, orderUncertain: true }
        : {
            contextId: hash([
              "joined_edges",
              nodeKey,
              edges.map((edge) => edge.from),
            ]),
            selector: "unknown",
            nodeKey,
            inputPort: 0,
            outputPort: 0,
            runContext: "symbolic_run",
            callContext: this.options.callContext ?? "root",
            relation: "unknown",
            parentContextRefs: [],
            cardinality: "unknown",
            orderUncertain: true,
          };
    }
    return value;
  }

  private nodeValue(
    nodeKey: string,
    path: string[],
    port: number,
    depth: number,
  ): AbstractValue {
    if (!safeParts(path))
      return this.unknown(nodeKey, "unsafe_field_reference");
    const cacheKey = JSON.stringify([nodeKey, path, port]);
    const cached = this.cache.get(cacheKey);
    if (cached) {
      this.replayTouches(this.cacheTouches.get(cacheKey));
      return structuredClone(cached);
    }
    if (!this.bounded(nodeKey, depth))
      return this.unknown(nodeKey, "flow_budget_exceeded");
    if (this.active.has(cacheKey))
      return this.unknown(nodeKey, "cyclic_dataflow");
    const node = this.context.nodeByKey.get(nodeKey);
    if (!node) return this.unknown(nodeKey, "node_missing");
    this.active.add(cacheKey);
    const frame = new Set<string>();
    this.pushTouches(frame);
    let result: AbstractValue;
    try {
      if (
        node.raw.continueOnFail === true ||
        (node.raw.onError !== undefined &&
          node.raw.onError !== "stopWorkflow") ||
        node.raw.alwaysOutputData === true ||
        node.raw.executeOnce === true ||
        node.raw.rewireOutputLogTo !== undefined
      )
        result = this.unknown(nodeKey, "node_execution_semantics_unresolved");
      else if (
        node.type === prefix + "webhook" &&
        [2, 2.1, 2.2].includes(node.typeVersion)
      ) {
        result = this.source(node, path, "webhook", depth + 1);
        const multiple = node.parameters.multipleMethods;
        const methods =
          node.parameters.httpMethod ??
          (multiple === true ? ["GET", "POST"] : "GET");
        const known = [
          "GET",
          "POST",
          "PUT",
          "PATCH",
          "DELETE",
          "HEAD",
          "OPTIONS",
        ];
        const valid =
          multiple === true
            ? Array.isArray(methods) &&
              methods.length > 0 &&
              methods.every(
                (method) =>
                  typeof method === "string" && known.includes(method),
              ) &&
              new Set(methods).size === methods.length &&
              port < methods.length
            : (multiple === undefined || multiple === false) &&
              typeof methods === "string" &&
              known.includes(methods) &&
              port === 0;
        if (!valid || this.context.edges.some((edge) => edge.to === node.key))
          result = this.unknown(node.key, "webhook_output_unresolved", [
            result,
          ]);
        if (
          isObject(node.parameters.options) &&
          node.parameters.options.rawBody === true &&
          path[0] === "body" &&
          path.length > 1
        )
          result = this.unknown(node.key, "webhook_raw_body_shape_unresolved", [
            result,
          ]);
      } else if (
        node.type === prefix + "executeWorkflowTrigger" &&
        [1, 1.1, 1.2, 1.3].includes(node.typeVersion) &&
        port === 0
      ) {
        const rawBinding = this.options.inputBindingState
          ? this.options.inputBindingState.get(node.key)
          : this.options.inputBindings?.get(node.key);
        if (this.options.inputBindingState) {
          this.touchBinding("self");
          if (rawBinding) this.boundValues.add(rawBinding);
        }
        // Binding uncertainty is an observation overlay, not a declaration that
        // its retained source structure is non-projectable. Actual unknowns in
        // rawBinding remain unknown; no budget or source fact is upgraded.
        const binding = rawBinding;
        result = binding
          ? this.project(structuredClone(binding), path, node.key, depth + 1)
          : this.unknown(node.key, "subworkflow_argument_context_unresolved", [
              this.source(node, path, "subworkflow", depth + 1),
            ]);
      } else if (
        node.type === "@n8n/n8n-nodes-langchain.toolWorkflow" &&
        [2, 2.1, 2.2].includes(node.typeVersion) &&
        port === 0 &&
        this.options.resolveSubworkflowOutput
      ) {
        this.touchBinding("sub:" + node.key);
        const output = this.options.resolveSubworkflowOutput(node.key);
        result = output
          ? unknownProjection(
              partialValue(output, "workflow_tool_response_possible_influence"),
            )
          : this.workflowToolFallback(node, depth + 1);
        this.note(node.key, "workflow_tool_response_possible_influence");
      } else if (
        node.type === prefix + "executeWorkflow" &&
        [1, 1.1, 1.2, 1.3, 1.4].includes(node.typeVersion) &&
        port === 0 &&
        this.options.resolveSubworkflowOutput
      ) {
        this.touchBinding("sub:" + node.key);
        const output = this.options.resolveSubworkflowOutput(node.key);
        result = output
          ? this.project(output, path, nodeKey, depth + 1)
          : this.unknown(
              nodeKey,
              "subworkflow_argument_and_return_flow_unresolved",
              [
                this.input(nodeKey, [], depth + 1),
                ...this.parameterExpressions(
                  nodeKey,
                  node.parameters,
                  depth + 1,
                ),
              ],
            );
      } else if (
        node.type === prefix + "postgres" &&
        [2.4, 2.5, 2.6, 2.8].includes(node.typeVersion)
      )
        result = this.source(node, path, "database", depth + 1);
      else if (
        node.type === prefix + "noOp" &&
        node.typeVersion === 1 &&
        port === 0
      )
        result = this.input(nodeKey, path, depth + 1);
      else if (isStaticIntervalWait(node) && port === 0)
        result = this.input(nodeKey, path, depth + 1);
      else if (
        isStaticItemLimit(node) &&
        port === 0 &&
        this.context.edges.filter((edge) => edge.to === node.key).length ===
          1 &&
        this.context.edges.every(
          (edge) =>
            (edge.to !== node.key || edge.input === 0) &&
            (edge.from !== node.key || edge.output === 0),
        ) &&
        !this.context.unsupportedEdges.some(
          (edge) => edge.to === node.key || edge.from === node.key,
        )
      )
        result = this.input(nodeKey, path, depth + 1);
      else if (
        node.type === prefix + "aggregate" &&
        node.typeVersion === 1 &&
        port === 0
      )
        result = this.aggregateValue(node, path, depth + 1);
      else if (
        node.type === prefix + "set" &&
        [1, 2, 3, 3.1, 3.2, 3.3, 3.4, 3.5].includes(node.typeVersion) &&
        port === 0
      )
        result = this.setValue(node, path, depth + 1);
      else if (
        (node.type === prefix + "if" &&
          [2, 2.1, 2.2, 2.3].includes(node.typeVersion)) ||
        (node.type === prefix + "switch" &&
          [3, 3.1, 3.2, 3.3, 3.4, 3.5].includes(node.typeVersion))
      )
        result = this.branchValue(node, path, port, depth + 1);
      else if (
        node.type === prefix + "merge" &&
        [3, 3.1, 3.2].includes(node.typeVersion) &&
        port === 0
      )
        result = this.mergeValue(node, path, depth + 1);
      else if (
        matchLocalCatalogEffect(node) !== undefined &&
        port === 0 &&
        !this.context.unsupportedEdges.some(
          (edge) => edge.to === node.key || edge.from === node.key,
        )
      ) {
        const localCatalog = matchLocalCatalogEffect(node)!;
        const incoming = this.context.edges.filter(
          (edge) => edge.to === node.key,
        );
        const outgoing = this.context.edges.filter(
          (edge) => edge.from === node.key,
        );
        const paramValues = this.parameterExpressions(
          nodeKey,
          node.parameters,
          depth + 1,
        );
        const applyParamLimit = (base: AbstractValue): AbstractValue =>
          paramValues.some((val) =>
            val.diagnosticCodes.includes("parameter_expression_limit"),
          )
            ? partialValue(
                join(
                  [base, ...paramValues],
                  nodeKey,
                  "parameter_expression_limit",
                ),
                "parameter_expression_limit",
              )
            : base;
        if (
          localCatalog.kind === "passthrough" &&
          incoming.length === 1 &&
          incoming.every((edge) => edge.input === 0) &&
          outgoing.every((edge) => edge.output === 0)
        ) {
          result = this.input(nodeKey, path, depth + 1);
          result = paramValues.some((val) =>
            val.diagnosticCodes.includes("direct_reference_unconnected"),
          )
            ? this.unknown(nodeKey, "direct_reference_unconnected", [
                result,
                ...paramValues,
              ])
            : applyParamLimit(result);
        } else if (
          localCatalog.kind === "append_merge" &&
          incoming.every((edge) => edge.input < localCatalog.inputs) &&
          outgoing.every((edge) => edge.output === 0)
        ) {
          result = applyParamLimit(this.mergeValue(node, path, depth + 1));
        } else {
          result = this.unknown(nodeKey, "node_transform_unsupported", [
            this.source(node, path, "node_output", depth + 1),
            this.input(nodeKey, [], depth + 1),
            ...paramValues,
          ]);
        }
      } else if (
        node.type === prefix + "code" &&
        [1, 2].includes(node.typeVersion) &&
        port === 0
      )
        result = this.codeValue(node, path, depth + 1);
      else if (port !== 0)
        result = this.unknown(nodeKey, "service_output_port_unresolved", [
          this.source(node, path, "node_output", depth + 1),
          this.input(nodeKey, [], depth + 1),
        ]);
      else {
        const ai = aiPromptInputs(node, this.context);
        const service = ai
          ? undefined
          : this.serviceValue(node, path, depth + 1);
        if (ai) {
          for (const code of ai.diagnostics) this.note(node.key, code);
          const possibleToolResults: AbstractValue[] = [];
          if (
            node.type === "@n8n/n8n-nodes-langchain.agent" &&
            node.typeVersion === 2.2 &&
            this.options.resolveSubworkflowOutput
          ) {
            const typed = this.context.unsupportedEdges.filter(
              (edge) => edge.channel === "ai_tool",
            );
            const consumers = new Set([
              node.key,
              ...typed
                .filter(
                  (edge) =>
                    edge.to === node.key &&
                    this.context.nodeByKey.get(edge.from)?.type ===
                      "@n8n/n8n-nodes-langchain.chatHitlTool" &&
                    this.context.nodeByKey.get(edge.from)?.typeVersion ===
                      1.3 &&
                    !this.context.nodeByKey.get(edge.from)?.disabled,
                )
                .map((edge) => edge.from),
            ]);
            const tools = [
              ...new Set(
                typed
                  .filter((edge) => consumers.has(edge.to))
                  .map((edge) => edge.from),
              ),
            ]
              .filter((toolKey) => {
                const tool = this.context.nodeByKey.get(toolKey);
                return (
                  tool &&
                  tool.type === "@n8n/n8n-nodes-langchain.toolWorkflow" &&
                  [2, 2.1, 2.2].includes(tool.typeVersion)
                );
              })
              .sort((left, right) => {
                const leftDisabled = Number(
                  Boolean(this.context.nodeByKey.get(left)?.disabled),
                );
                const rightDisabled = Number(
                  Boolean(this.context.nodeByKey.get(right)?.disabled),
                );
                return leftDisabled - rightDisabled;
              });
            for (const toolKey of tools.slice(0, 64)) {
              possibleToolResults.push(
                unknownProjection(
                  partialValue(
                    this.nodeValue(toolKey, [], 0, depth + 1),
                    "workflow_tool_response_possible_influence",
                  ),
                ),
              );
            }
            if (tools.length > 64) {
              this.note(node.key, "workflow_tool_influence_limit");
              const tail = tools
                .slice(64)
                .map((toolKey) => this.nodeValue(toolKey, [], 0, depth + 1));
              possibleToolResults.push(
                boundedArgumentSummary(
                  node.key,
                  tail,
                  (value) => value,
                  "workflow_tool_influence_limit",
                ),
              );
            }
            possibleToolResults.sort(
              (left, right) =>
                severity(right.sensitivity) - severity(left.sensitivity),
            );
            if (possibleToolResults.length)
              this.note(node.key, "workflow_tool_response_possible_influence");
          }
          result = this.unknown(node.key, "ai_generation_output_unverified", [
            this.source(node, path, "node_output", depth + 1),
            ...possibleToolResults,
            ...ai.inputs.map((input) =>
              input.value === undefined
                ? this.unknown(node.key, "ai_prompt_value_unresolved")
                : this.resolveValue(
                    input.nodeKey ?? node.key,
                    input.value,
                    {},
                    depth + 1,
                  ),
            ),
          ]);
          result.guards = [];
          result.fullObject = path.length === 0;
          result.fieldsComplete = false;
        } else if (service) result = service;
        else
          result = this.unknown(nodeKey, "node_transform_unsupported", [
            this.source(node, path, "node_output", depth + 1),
            this.input(nodeKey, [], depth + 1),
            ...this.parameterExpressions(nodeKey, node.parameters, depth + 1),
          ]);
      }
      if (
        result.status === "unknown" &&
        !result.origins.length &&
        !result.diagnosticCodes.includes("flow_budget_exceeded")
      )
        result = this.unknown(
          nodeKey,
          result.diagnosticCodes[0] ?? "node_transform_unsupported",
          [result, this.input(nodeKey, [], depth + 1)],
        );
      result.paths = result.paths.map((entry) =>
        entry.at(-1) === nodeKey ? entry : [...entry, nodeKey].slice(-64),
      );
      if (result.fullObject) delete result.constant;
      if (
        node.type === prefix + "set" &&
        [1, 2, 3, 3.1, 3.2, 3.3, 3.4, 3.5].includes(node.typeVersion) &&
        port === 0
      ) {
        const fieldPath = pointer(path);
        const detectorAnnotations = (
          this.options.sourceAnnotations ?? []
        ).filter(
          (annotation) =>
            annotation.nodeKey === nodeKey &&
            annotation.provenance === "detector" &&
            annotation.setAssignmentIndex === undefined &&
            annotation.sensitivity !== "public_literal" &&
            safeParts(parts(annotation.fieldPath)) &&
            (pointer(parts(annotation.fieldPath)) === fieldPath ||
              (result.fullObject &&
                pointer(parts(annotation.fieldPath)).startsWith(
                  fieldPath + "/",
                ))),
        );
        const detectorClasses = detectorAnnotations.map(
          (annotation) => annotation.sensitivity,
        );
        if (detectorClasses.length) {
          result.sensitivityClasses = unique([
            ...result.sensitivityClasses,
            ...detectorClasses,
          ]).sort((a, b) => severity(b) - severity(a));
          result.sensitivity = result.sensitivityClasses[0]!;
          result.sensitivityBasis = unique([
            ...result.sensitivityBasis,
            "detector_literal_candidate",
          ]);
          const annotateChildren = (
            value: AbstractValue,
            base: string,
            depth: number,
          ): void => {
            if (depth > 32) return;
            for (const [key, child] of Object.entries(value.fields ?? {})) {
              const selected = base + key;
              const classes = detectorAnnotations
                .filter(
                  (annotation) =>
                    pointer(parts(annotation.fieldPath)) === selected ||
                    pointer(parts(annotation.fieldPath)).startsWith(
                      selected + "/",
                    ),
                )
                .map((annotation) => annotation.sensitivity);
              if (classes.length) {
                child.sensitivityClasses = unique([
                  ...child.sensitivityClasses,
                  ...classes,
                ]).sort((a, b) => severity(b) - severity(a));
                child.sensitivity = child.sensitivityClasses[0]!;
                child.sensitivityBasis = unique([
                  ...child.sensitivityBasis,
                  "detector_literal_candidate",
                ]);
                annotateChildren(child, selected, depth + 1);
              }
            }
          };
          annotateChildren(result, fieldPath, 0);
        }
      }
      if (node.disabled) {
        const hasMainInput = this.context.edges.some(
          (edge) => edge.to === node.key && edge.input === 0,
        );
        if (hasMainInput) {
          const passthrough = this.input(node.key, path, depth + 1);
          result = join([result, passthrough], node.key, undefined, true);
          result.paths = result.paths.map((entry) =>
            entry.at(-1) === nodeKey ? entry : [...entry, nodeKey].slice(-64),
          );
        }
        result = { ...result, guards: [], constant: undefined };
      }
      attachFacts(result, nodeKey, this.options.callContext);
      this.cache.set(cacheKey, structuredClone(result));
      this.cacheTouches.set(cacheKey, frame);
      return result;
    } finally {
      this.popTouches();
      this.active.delete(cacheKey);
    }
  }

  private serviceValue(
    node: NormalizedNode,
    path: string[],
    depth: number,
  ): AbstractValue | undefined {
    if (node.type === prefix + "manualTrigger" && node.typeVersion === 1)
      return this.project(
        this.literal(node.key, {}),
        path,
        node.key,
        depth + 1,
      );
    const emailTrigger =
      (node.type === prefix + "gmailTrigger" &&
        [1, 1.1, 1.2, 1.3, 1.4].includes(node.typeVersion)) ||
      (node.type === prefix + "emailReadImap" &&
        [1, 2, 2.1, 2.2].includes(node.typeVersion));
    const externalTrigger =
      emailTrigger ||
      (node.type === prefix + "telegramTrigger" &&
        [1, 1.1, 1.2, 1.3, 1.4, 1.5].includes(node.typeVersion)) ||
      (node.type === prefix + "formTrigger" &&
        [2, 2.1, 2.2, 2.3, 2.4, 2.5, 2.6].includes(node.typeVersion));
    if (externalTrigger) {
      const source = this.source(node, path, "node_output", depth + 1);
      source.trust = "external";
      if (
        emailTrigger &&
        (!path.length ||
          path.some((part) =>
            /^(?:from|to|cc|bcc|sender|replyTo|text|html|snippet)$/i.test(part),
          )) &&
        !source.sensitivityBasis.some((basis) => basis.startsWith("trusted_"))
      ) {
        source.sensitivityClasses = unique([
          ...source.sensitivityClasses,
          "pii_candidate",
        ]);
        source.sensitivity =
          source.sensitivity === "secret_candidate"
            ? "secret_candidate"
            : "pii_candidate";
        source.sensitivityBasis.push("service_email_schema_candidate");
      }
      return {
        ...this.unknown(
          node.key,
          this.context.edges.some((edge) => edge.to === node.key)
            ? "trigger_input_connection_unresolved"
            : "trigger_payload_schema_unverified",
          [source],
        ),
        guards: [],
        fullObject: path.length === 0,
        fieldsComplete: false,
      };
    }
    const operation = node.parameters.operation;
    const gmail =
      node.type === prefix + "gmail" &&
      [2.1, 2.2].includes(node.typeVersion) &&
      (node.parameters.resource ?? "message") === "message" &&
      (["get", "getAll"].includes(stringSelector(operation)) ||
        operation === "sendAndWait");
    const emailWait =
      node.type === prefix + "emailSend" &&
      node.typeVersion === 2.1 &&
      (node.parameters.resource ?? "email") === "email" &&
      operation === "sendAndWait";
    const airtable =
      node.type === prefix + "airtable" &&
      [2, 2.1, 2.2].includes(node.typeVersion) &&
      (node.parameters.resource ?? "record") === "record" &&
      ["get", "search", "create", "update", "upsert", "deleteRecord"].includes(
        stringSelector(operation ?? "get"),
      );
    const sheets =
      node.type === prefix + "googleSheets" &&
      [3, 4, 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7].includes(node.typeVersion) &&
      (node.parameters.resource ?? "sheet") === "sheet" &&
      (operation ?? "read") === "read";
    const http =
      node.type === prefix + "httpRequest" &&
      [3, 4, 4.1, 4.2, 4.3].includes(node.typeVersion);
    const notion =
      node.type === prefix + "notion" &&
      [2, 2.1, 2.2].includes(node.typeVersion) &&
      ((node.parameters.resource === "databasePage" &&
        ["get", "getAll"].includes(stringSelector(operation))) ||
        (node.parameters.resource === "database" && operation === "get"));
    const docs =
      node.type === prefix + "googleDocs" &&
      [1, 2].includes(node.typeVersion) &&
      (node.parameters.resource ?? "document") === "document" &&
      operation === "get";
    const trigger =
      node.type === prefix + "errorTrigger" && node.typeVersion === 1;
    if (
      gmail ||
      emailWait ||
      airtable ||
      sheets ||
      http ||
      trigger ||
      notion ||
      docs
    ) {
      const source = this.source(node, path, "node_output", depth + 1);
      source.trust = "external";
      if (
        gmail &&
        operation !== "sendAndWait" &&
        (!path.length ||
          path.some((part) =>
            /^(?:from|to|cc|bcc|sender|replyTo|text|html|snippet)$/i.test(part),
          )) &&
        !source.sensitivityBasis.some((basis) => basis.startsWith("trusted_"))
      ) {
        source.sensitivityClasses = unique([
          ...source.sensitivityClasses,
          "pii_candidate",
        ]);
        source.sensitivity =
          source.sensitivity === "secret_candidate"
            ? "secret_candidate"
            : "pii_candidate";
        source.sensitivityBasis = unique([
          ...source.sensitivityBasis,
          "service_email_schema_candidate",
        ]);
      }
      return {
        ...this.unknown(
          node.key,
          trigger
            ? "trigger_runtime_data_unverified"
            : "service_response_shape_unverified",
          [source],
        ),
        guards: [],
        fullObject: path.length === 0,
        fieldsComplete: false,
      };
    }
    if (
      node.type === prefix + "googleSheets" &&
      [3, 4, 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7].includes(node.typeVersion) &&
      (node.parameters.resource ?? "sheet") === "sheet" &&
      operation === "append"
    )
      return {
        ...this.unknown(node.key, "sheets_append_output_mode_unverified", [
          this.source(node, path, "node_output", depth + 1),
          this.input(node.key, [], depth + 1),
        ]),
        guards: [],
        fieldsComplete: false,
      };
    const catalogService = matchCatalogServiceSource(node);
    if (catalogService) {
      if (catalogService.kind === "html_extract") {
        const extractedInput = this.input(
          node.key,
          [catalogService.sourceProperty],
          depth + 1,
        );
        const wholeInput = this.input(node.key, [], depth + 1);
        const nodeSource = this.source(node, path, "node_output", depth + 1);
        nodeSource.trust = extractedInput.trust;
        const paramValues = this.parameterExpressions(
          node.key,
          node.parameters,
          depth + 1,
        );
        const merged = this.unknown(node.key, "field_projection_partial", [
          nodeSource,
          extractedInput,
          wholeInput,
          ...paramValues,
        ]);
        return {
          ...merged,
          trust:
            extractedInput.trust === "external" ||
            wholeInput.trust === "external"
              ? "external"
              : merged.trust,
          guards: [],
          fullObject: path.length === 0,
          fieldsComplete: false,
        };
      }
      const source = this.source(node, path, "node_output", depth + 1);
      source.trust = "external";
      if (
        catalogService.piiFieldPattern &&
        catalogService.piiBasis &&
        (!path.length ||
          path.some((part) => catalogService.piiFieldPattern!.test(part))) &&
        !source.sensitivityBasis.some((basis) => basis.startsWith("trusted_"))
      ) {
        source.sensitivityClasses = unique([
          ...source.sensitivityClasses,
          "pii_candidate",
        ]);
        source.sensitivity =
          source.sensitivity === "secret_candidate"
            ? "secret_candidate"
            : "pii_candidate";
        source.sensitivityBasis = unique([
          ...source.sensitivityBasis,
          catalogService.piiBasis,
        ]);
      }
      return {
        ...this.unknown(
          node.key,
          catalogService.kind === "external_trigger"
            ? this.context.edges.some((edge) => edge.to === node.key)
              ? "trigger_input_connection_unresolved"
              : "trigger_payload_schema_unverified"
            : "service_response_shape_unverified",
          [source],
        ),
        guards: [],
        fullObject: path.length === 0,
        fieldsComplete: false,
      };
    }
    return;
  }

  private aggregateValue(
    node: NormalizedNode,
    path: string[],
    depth: number,
  ): AbstractValue {
    const parameters = node.parameters;
    const options = isObject(parameters.options) ? parameters.options : {};
    const unresolved = (code: string): AbstractValue =>
      this.unknown(node.key, code, [this.input(node.key, [], depth + 1)]);
    if (
      (parameters.options !== undefined && !isObject(parameters.options)) ||
      Object.entries(options).some(
        ([key, value]) =>
          ![
            "disableDotNotation",
            "mergeLists",
            "keepMissing",
            "includeBinaries",
            "keepOnlyUnique",
          ].includes(key) || typeof value !== "boolean",
      )
    )
      return unresolved("aggregate_options_unresolved");
    const candidateSubtree = (value: AbstractValue): AbstractValue => ({
      ...value,
      origins: value.origins.map((origin) =>
        origin.kind === "literal"
          ? origin
          : { ...origin, includesDescendants: true },
      ),
    });
    // A representative element carries every possible input's classification.
    // Its index, presence, cardinality and branch guards are not established.
    const collection = (value: AbstractValue): AbstractValue => ({
      ...this.unknown(node.key, "collection_cardinality_unverified", [value]),
      constant: undefined,
      guards: [],
      presence: "unknown",
      fullObject: true,
      fields: undefined,
      fieldsComplete: false,
      valueId: hash(["aggregate_collection", node.key, value.valueId]),
    });
    const keys = (value: unknown): string[] | undefined => {
      const entries =
        typeof value === "string"
          ? value
              .split(",")
              .map((entry) => entry.trim())
              .filter(Boolean)
          : Array.isArray(value)
            ? value
            : undefined;
      if (
        !entries ||
        entries.length > valueFlowLimits.fields ||
        entries.some(
          (entry) =>
            typeof entry !== "string" ||
            entry.startsWith("=") ||
            !safeParts([entry]),
        )
      )
        return;
      return entries as string[];
    };
    const mode =
      parameters.aggregate === undefined
        ? "aggregateIndividualFields"
        : parameters.aggregate;
    if (mode === "aggregateAllItemData") {
      const destination =
        parameters.destinationFieldName === undefined
          ? "data"
          : parameters.destinationFieldName;
      const include = keys(
        parameters.fieldsToInclude === undefined
          ? ""
          : parameters.fieldsToInclude,
      );
      const exclude = keys(
        parameters.fieldsToExclude === undefined
          ? ""
          : parameters.fieldsToExclude,
      );
      if (
        typeof destination !== "string" ||
        destination.startsWith("=") ||
        !safeParts([destination]) ||
        !include ||
        !exclude
      )
        return unresolved("aggregate_fields_unresolved");
      const accepts = (key: string): boolean =>
        (!include.length || include.includes(key)) && !exclude.includes(key);
      const item = (field: string[]): AbstractValue => {
        if (field.length)
          return accepts(field[0]!)
            ? this.input(node.key, field, depth + 1)
            : empty(node.key, undefined, true);
        if (include.length) {
          const selected = include
            .filter(accepts)
            .map((key) => this.input(node.key, [key], depth + 1));
          return selected.length
            ? join(selected, node.key)
            : this.literal(node.key, {});
        }
        const value = this.input(node.key, [], depth + 1);
        return exclude.length
          ? this.unknown(node.key, "aggregate_excluded_unknown_fields", [value])
          : value;
      };
      if (path.length && path[0] !== destination)
        return empty(node.key, undefined, true);
      if (path.length > 1 && /^(?:0|[1-9]\d*)$/.test(path[1]!)) {
        const value = item(path.slice(2));
        const selected =
          path.length > 2 || include.length || !exclude.length
            ? candidateSubtree(value)
            : value;
        return { ...collection(selected), fullObject: value.fullObject };
      }
      const whole = item([]);
      // With exclude-only on an unknown input shape, the remaining root fields
      // are not known. Do not widen that root to include removed descendants.
      const value = collection(
        include.length || !exclude.length ? candidateSubtree(whole) : whole,
      );
      return path.length
        ? value
        : {
            ...value,
            fields: { [pointer([destination])]: value },
            fieldsComplete: true,
          };
    }
    if (mode !== "aggregateIndividualFields")
      return unresolved("aggregate_mode_unresolved");
    const configured = isObject(parameters.fieldsToAggregate)
      ? parameters.fieldsToAggregate.fieldToAggregate
      : undefined;
    if (
      !Array.isArray(configured) ||
      !configured.length ||
      configured.length > valueFlowLimits.fields
    )
      return unresolved("aggregate_fields_unresolved");
    const mappings: {
      output: string[];
      input: string[];
      literalInput: string;
    }[] = [];
    const runtimeKeys = new Set<string | undefined>();
    for (const field of configured) {
      if (
        !isObject(field) ||
        typeof field.fieldToAggregate !== "string" ||
        !field.fieldToAggregate ||
        field.fieldToAggregate.startsWith("=") ||
        (field.renameField !== undefined &&
          typeof field.renameField !== "boolean") ||
        (field.outputFieldName !== undefined &&
          typeof field.outputFieldName !== "string")
      )
        return unresolved("aggregate_fields_unresolved");
      const runtimeKey =
        field.renameField === true
          ? field.outputFieldName
          : field.fieldToAggregate;
      if (runtimeKeys.has(runtimeKey))
        return unresolved("aggregate_duplicate_field_unresolved");
      runtimeKeys.add(runtimeKey);
      const input =
        options.disableDotNotation === true
          ? [field.fieldToAggregate]
          : field.fieldToAggregate.split(".");
      const outputName = field.outputFieldName || input.at(-1)!;
      if (typeof outputName !== "string" || outputName.startsWith("="))
        return unresolved("aggregate_fields_unresolved");
      const output =
        options.disableDotNotation === true
          ? [outputName]
          : outputName.split(".");
      if (
        !safeParts(input) ||
        !safeParts(output) ||
        [...input, ...output].some((part) => /[\[\]]/.test(part)) ||
        mappings.some(
          (entry) =>
            pointer(entry.output) === pointer(output) ||
            pointer(entry.output).startsWith(pointer(output) + "/") ||
            pointer(output).startsWith(pointer(entry.output) + "/"),
        )
      )
        return unresolved("aggregate_fields_unresolved");
      mappings.push({ input, output, literalInput: field.fieldToAggregate });
    }
    const fields: Record<string, AbstractValue> = Object.create(null);
    for (const entry of mappings) {
      const read = (tail: string[]): AbstractValue => {
        const nested = this.input(
          node.key,
          [...entry.input, ...tail],
          depth + 1,
        );
        // lodash.get prefers an existing literal dotted key before treating
        // the name as a nested path. Unknown item shapes can contain either.
        return entry.input.length > 1
          ? this.unknown(
              node.key,
              "aggregate_dotted_key_resolution_unverified",
              [
                nested,
                this.input(node.key, [entry.literalInput, ...tail], depth + 1),
              ],
            )
          : nested;
      };
      const value = read([]);
      const descendants = candidateSubtree(value);
      fields[pointer(entry.output)] = collection(descendants);
      if (pointer(path).startsWith(pointer(entry.output) + "/")) {
        const tail = path.slice(entry.output.length);
        if (!/^(?:0|[1-9]\d*)$/.test(tail[0]!))
          return unresolved("aggregate_array_property_unresolved");
        const element =
          options.mergeLists === true
            ? this.unknown(node.key, "aggregate_flatten_shape_unverified", [
                descendants,
                read(tail.slice(1)),
                read(["0", ...tail.slice(1)]),
              ])
            : options.keepMissing !== true &&
                tail.length > 1 &&
                /^(?:0|[1-9]\d*)$/.test(tail[1]!)
              ? this.unknown(
                  node.key,
                  "aggregate_null_filter_alignment_unverified",
                  [descendants, read(tail.slice(1))],
                )
              : read(tail.slice(1));
        return {
          ...collection(candidateSubtree(element)),
          fullObject: element.fullObject,
        };
      }
    }
    const value = {
      ...join(Object.values(fields), node.key),
      constant: undefined,
      fullObject: true,
      fields,
      fieldsComplete: true,
      guards: [],
    };
    return this.project(value, path, node.key, depth + 1);
  }

  private setValue(
    node: NormalizedNode,
    path: string[],
    depth: number,
  ): AbstractValue {
    const parameters = node.parameters;
    const options = isObject(parameters.options) ? parameters.options : {};
    if (
      (options.dotNotation !== undefined &&
        typeof options.dotNotation !== "boolean") ||
      (options.ignoreConversionErrors !== undefined &&
        typeof options.ignoreConversionErrors !== "boolean")
    )
      return this.unknown(node.key, "set_options_unresolved");
    let include: unknown = "all";
    if (node.typeVersion < 3) {
      if (
        parameters.keepOnlySet !== undefined &&
        typeof parameters.keepOnlySet !== "boolean"
      )
        return this.unknown(node.key, "set_include_unresolved");
      include = parameters.keepOnlySet === true ? "none" : "all";
    } else if (node.typeVersion < 3.3) include = parameters.include ?? "all";
    else {
      if (
        parameters.includeOtherFields !== undefined &&
        typeof parameters.includeOtherFields !== "boolean"
      )
        return this.unknown(node.key, "set_include_unresolved");
      include =
        parameters.includeOtherFields === true
          ? (parameters.include ?? "all")
          : "none";
    }
    if (
      typeof include !== "string" ||
      !["all", "none", "selected", "except"].includes(include)
    )
      return this.unknown(node.key, "set_include_unresolved");
    const nameParts = (name: string): string[] | undefined =>
      setFieldPath(name, options.dotNotation);
    const inherited = (selection = path): AbstractValue => {
      if (include === "none")
        return selection.length
          ? empty(node.key, undefined, true)
          : this.literal(node.key, {});
      if (include === "all") return this.input(node.key, selection, depth + 1);
      const configured =
        include === "selected"
          ? parameters.includeFields
          : parameters.excludeFields;
      if (typeof configured !== "string" || configured.startsWith("="))
        return this.unknown(node.key, "set_include_fields_unresolved");
      const names = configured
        .split(",")
        .map((name) => name.trim())
        .filter(Boolean);
      const listed = names.map(nameParts);
      if (listed.some((entry) => !entry))
        return this.unknown(node.key, "set_include_fields_unresolved");
      if (include === "selected") {
        const fields = new Map<string, AbstractValue>();
        for (const [index, entry] of listed.entries()) {
          const name = names[index]!;
          const output =
            options.dotNotation !== false && name.includes(".")
              ? nameParts(name.split(".").at(-1)!)
              : entry!;
          if (!output)
            return this.unknown(node.key, "set_include_fields_unresolved");
          fields.set(pointer(output), this.input(node.key, entry!, depth + 1));
        }
        const value = {
          ...join([...fields.values()], node.key),
          constant: undefined,
          fullObject: true,
          fields: Object.fromEntries(fields),
          fieldsComplete: true,
        };
        return this.project(value, selection, node.key, depth + 1);
      }
      if (!selection.length)
        return this.unknown(node.key, "set_exclusion_whole_object_partial", [
          this.input(node.key, selection, depth + 1),
        ]);
      const matched = listed.some(
        (entry) =>
          pointer(selection) === pointer(entry!) ||
          pointer(selection).startsWith(pointer(entry!) + "/"),
      );
      return !matched
        ? this.input(node.key, selection, depth + 1)
        : empty(node.key, undefined, true);
    };
    if (node.typeVersion >= 3 && parameters.mode === "raw") {
      let value: AbstractValue;
      if (typeof parameters.jsonOutput !== "string")
        return this.unknown(node.key, "set_raw_json_unavailable");
      if (parameters.jsonOutput.startsWith("="))
        value = this.resolveValue(
          node.key,
          parameters.jsonOutput,
          {},
          depth + 1,
        );
      else {
        try {
          value = this.literal(
            node.key,
            JSON.parse(parameters.jsonOutput),
            "",
            depth + 1,
          );
        } catch {
          return this.unknown(node.key, "set_raw_json_unavailable");
        }
      }
      const selected = this.project(value, path, node.key, depth + 1);
      return selected.presence === "absent"
        ? inherited()
        : path.length === 0 && include !== "none"
          ? join([inherited(), selected], node.key, "set_raw_merge_partial")
          : selected;
    }
    if (
      node.typeVersion >= 3 &&
      parameters.mode !== undefined &&
      parameters.mode !== "manual"
    )
      return this.unknown(node.key, "set_mode_unsupported");
    const assignments: { name: unknown; value: unknown; type: unknown }[] = [];
    if (node.typeVersion < 3) {
      const values = isObject(parameters.values) ? parameters.values : {};
      for (const type of ["boolean", "number", "string"]) {
        const entries = values[type] ?? [];
        if (!Array.isArray(entries))
          return this.unknown(node.key, "set_assignments_unresolved");
        for (const entry of entries)
          if (isObject(entry))
            assignments.push({ name: entry.name, value: entry.value, type });
          else return this.unknown(node.key, "set_assignments_unresolved");
      }
    } else if (node.typeVersion < 3.3) {
      const entries = isObject(parameters.fields)
        ? (parameters.fields.values ?? [])
        : [];
      if (!Array.isArray(entries))
        return this.unknown(node.key, "set_assignments_unresolved");
      for (const entry of entries)
        if (isObject(entry) && typeof entry.type === "string")
          assignments.push({
            name: entry.name,
            value: entry[entry.type],
            type: entry.type.replace(/Value$/, ""),
          });
        else return this.unknown(node.key, "set_assignments_unresolved");
    } else {
      const entries = isObject(parameters.assignments)
        ? (parameters.assignments.assignments ?? [])
        : [];
      if (!Array.isArray(entries))
        return this.unknown(node.key, "set_assignments_unresolved");
      for (const entry of entries)
        if (isObject(entry)) {
          assignments.push({
            name: entry.name,
            value: entry.value,
            type: entry.type,
          });
        } else return this.unknown(node.key, "set_assignments_unresolved");
    }
    if (assignments.length > valueFlowLimits.fields)
      return {
        ...this.unknown(node.key, "flow_field_limit", [inherited()]),
        presence: "unknown",
      };
    const resolvedAssignments: {
      name: string;
      path: string;
      binary: boolean;
      value: AbstractValue;
    }[] = [];
    for (const [index, assignment] of assignments.entries()) {
      const name =
        typeof assignment.name === "string" ? assignment.name : undefined;
      const target = name === undefined ? undefined : nameParts(name);
      if (name === undefined || !target || !safeParts(target))
        return this.unknown(node.key, "set_dynamic_field_unresolved", [
          inherited(),
          this.input(node.key, [], depth + 1),
          ...resolvedAssignments.map(({ value }) => value),
        ]);
      if (
        ![
          "string",
          "number",
          "boolean",
          "object",
          "array",
          "dateTime",
          "binary",
        ].includes(typeof assignment.type === "string" ? assignment.type : "")
      )
        return this.unknown(node.key, "set_assignment_type_unresolved", [
          this.input(node.key, [], depth + 1),
          ...resolvedAssignments.map(({ value }) => value),
        ]);
      let value = this.resolveValue(
        node.key,
        assignment.value,
        { fieldName: target.at(-1) },
        depth + 1,
      );
      if (
        assignment.type === "string" &&
        this.options.sourceAnnotations?.some(
          (annotation) =>
            annotation.nodeKey === node.key &&
            annotation.setAssignmentIndex === index &&
            annotation.provenance === "detector" &&
            annotation.sensitivity === "pii_candidate",
        )
      ) {
        const classes = unique<Sensitivity>([
          ...value.sensitivityClasses,
          "pii_candidate",
        ]).sort((a, b) => severity(b) - severity(a));
        value = {
          ...value,
          sensitivity: classes[0]!,
          sensitivityClasses: classes,
          sensitivityBasis: unique([
            ...value.sensitivityBasis,
            "detector_literal_candidate",
          ]),
        };
      }
      if (
        assignment.type === "number" &&
        node.typeVersion >= 3 &&
        options.ignoreConversionErrors !== true
      )
        value = this.transform(node.key, [value], "numeric_conversion");
      const inferred = this.classify(target.at(-1) ?? "");
      if (
        inferred.sensitivity !== "unknown" &&
        !value.sensitivityClasses.includes(inferred.sensitivity) &&
        !(
          value.sensitivityBasis.includes("credential_placeholder_inference") &&
          typeof value.constant === "string" &&
          isCredentialPlaceholder(value.constant)
        ) &&
        !value.sensitivityBasis.some((basis) => basis.startsWith("trusted_"))
      )
        value = {
          ...value,
          sensitivity:
            severity(inferred.sensitivity) > severity(value.sensitivity)
              ? inferred.sensitivity
              : value.sensitivity,
          sensitivityClasses: unique([
            ...value.sensitivityClasses,
            inferred.sensitivity,
          ]),
          sensitivityBasis: unique([
            ...value.sensitivityBasis,
            ...inferred.basis,
          ]),
        };
      resolvedAssignments.push({
        name,
        path: pointer(target),
        binary: assignment.type === "binary",
        value,
      });
    }
    const order =
      node.typeVersion >= 3.3 ? setAssignmentOrder(assignments) : undefined;
    const mapped = new Map<string, AbstractValue>();
    for (const assignment of order
      ? order.map((index) => resolvedAssignments[index]!)
      : resolvedAssignments) {
      let { path: target, value } = assignment;
      const literalTarget = pointer([assignment.name]);
      if (target !== literalTarget) {
        const literal =
          mapped.get(literalTarget) ??
          (include === "all" || include === "none"
            ? inherited([assignment.name])
            : undefined);
        if (literal?.presence === "present") target = literalTarget;
        else if (literal?.presence !== "absent") {
          const requested = pointer(path);
          if (
            !path.length ||
            [target, literalTarget].some(
              (candidate) =>
                candidate === requested ||
                candidate.startsWith(requested + "/") ||
                requested.startsWith(candidate + "/"),
            )
          )
            return this.unknown(
              node.key,
              "set_literal_key_resolution_unverified",
              [inherited(), ...resolvedAssignments.map((entry) => entry.value)],
            );
        }
      }
      if (assignment.binary) {
        const replaced = [...mapped].filter(
          ([key]) =>
            key === target ||
            key.startsWith(target + "/") ||
            target.startsWith(key + "/"),
        );
        value = this.unknown(
          node.key,
          "set_binary_json_assignment_unverified",
          [
            value,
            this.input(node.key, [], depth + 1),
            inherited(parts(target)),
            ...replaced.map(([, prior]) => prior),
          ],
        );
      }
      for (const key of mapped.keys())
        if (key.startsWith(target + "/")) mapped.delete(key);
      mapped.delete(target);
      mapped.set(target, value);
    }
    if (!path.length) {
      const base = inherited();
      if (
        [...mapped.keys()].some((name) =>
          [...mapped.keys(), ...Object.keys(base.fields ?? {})].some(
            (other) =>
              other !== name &&
              (other.startsWith(name + "/") || name.startsWith(other + "/")),
          ),
        )
      )
        return this.unknown(node.key, "set_nested_overwrite_unresolved", [
          base,
          ...mapped.values(),
        ]);
      const fields = { ...(base.fields ?? {}), ...Object.fromEntries(mapped) };
      const values =
        include === "none" ? [...mapped.values()] : [base, ...mapped.values()];
      if (!values.length) return this.literal(node.key, {});
      return {
        ...join(values, node.key),
        constant: undefined,
        presence: "present",
        fullObject: true,
        fields,
        fieldsComplete: include === "none",
        valueId: hash([
          "set",
          [...mapped].map(([name, value]) => [name, value.valueId]),
          base.valueId,
        ]),
      };
    }
    const target = pointer(path);
    const laterChildren: [string, AbstractValue][] = [];
    for (const [name, value] of [...mapped].reverse()) {
      if (name.startsWith(target + "/")) laterChildren.unshift([name, value]);
      if (name === target || target.startsWith(name + "/")) {
        const base = this.project(
          value,
          path.slice(parts(name).length),
          node.key,
          depth + 1,
        );
        if (!laterChildren.length) return base;
        return this.unknown(node.key, "set_nested_overwrite_unresolved", [
          base,
          ...laterChildren.map(([, child]) => child),
        ]);
      }
    }
    const nested = [...mapped].filter(([name]) =>
      name.startsWith(target + "/"),
    );
    if (nested.length)
      return {
        ...join(
          [
            ...(include === "none" ? [] : [inherited()]),
            ...nested.map(([, value]) => value),
          ],
          node.key,
        ),
        constant: undefined,
        fullObject: true,
        fields: Object.fromEntries(
          nested.map(([name, value]) => [name.slice(target.length), value]),
        ),
      };
    return inherited();
  }

  private branchValue(
    node: NormalizedNode,
    path: string[],
    port: number,
    depth: number,
    observed?: AbstractValue,
  ): AbstractValue {
    let filter: unknown;
    let passed = port === 0;
    const options = isObject(node.parameters.options)
      ? node.parameters.options
      : {};
    if (node.type === prefix + "if") {
      if (port > 1) return this.unknown(node.key, "branch_output_unavailable");
      filter = node.parameters.conditions;
    } else {
      const unresolvedRoute = (code: string): AbstractValue => ({
        ...this.unknown(node.key, code, [
          this.input(node.key, path, depth + 1),
        ]),
        guards: [],
      });
      if (
        node.parameters.options !== undefined &&
        !isObject(node.parameters.options)
      )
        return unresolvedRoute("switch_options_unresolved");
      if ((node.parameters.mode ?? "rules") !== "rules")
        return this.unknown(node.key, "switch_expression_mode_unresolved", [
          this.input(node.key, path, depth + 1),
        ]);
      const rules = isObject(node.parameters.rules)
        ? node.parameters.rules.values
        : undefined;
      if (!Array.isArray(rules))
        return this.unknown(node.key, "switch_rules_unavailable");
      const fallback = options.fallbackOutput;
      const fallbackIndex =
        typeof fallback === "number"
          ? fallback
          : typeof fallback === "string" && /^(?:0|[1-9]\d*)$/.test(fallback)
            ? Number(fallback)
            : undefined;
      const staticOutput =
        fallbackIndex !== undefined &&
        Number.isSafeInteger(fallbackIndex) &&
        fallbackIndex >= 0 &&
        fallbackIndex < rules.length;
      if (
        fallback !== undefined &&
        fallback !== "none" &&
        fallback !== "extra" &&
        !staticOutput
      )
        return unresolvedRoute("switch_fallback_selector_unresolved");
      if (port === rules.length && fallback === "extra")
        return this.input(node.key, path, depth + 1);
      if (port >= rules.length)
        return this.unknown(node.key, "branch_output_unavailable");
      if (fallbackIndex === port)
        return unresolvedRoute("switch_fallback_reuses_output");
      filter = isObject(rules[port]) ? rules[port].conditions : undefined;
      passed = true;
    }
    const result = observed
      ? { ...observed, guards: [...observed.guards] }
      : this.input(node.key, path, depth + 1);
    const loose =
      node.typeVersion >= (node.type === prefix + "if" ? 2.1 : 3.1)
        ? node.parameters.looseTypeValidation
        : options.looseTypeValidation;
    if (loose !== undefined && loose !== false)
      return this.unknown(node.key, "branch_type_validation_unresolved", [
        result,
      ]);
    if (
      !isObject(filter) ||
      !Array.isArray(filter.conditions) ||
      !isObject(filter.options) ||
      filter.options.typeValidation !== "strict" ||
      ![1, 2, 3].includes(Number(filter.options.version ?? 1)) ||
      (filter.options.version !== undefined &&
        typeof filter.options.version !== "number")
    )
      return this.unknown(node.key, "branch_guard_semantics_unresolved", [
        result,
      ]);
    const conditions = filter.conditions;
    if (
      conditions.length > 1 &&
      !(
        (passed && filter.combinator === "and") ||
        (!passed && filter.combinator === "or")
      )
    )
      return this.unknown(node.key, "branch_guard_disjunction", [result]);
    const inheritedProofs = new Set(
      result.guards.filter((guard) => guardAppliesToIdentity(result, guard)),
    );
    for (const condition of conditions) {
      if (!isObject(condition) || !isObject(condition.operator)) continue;
      const left = this.resolveValue(
        node.key,
        condition.leftValue,
        {},
        depth + 1,
      );
      if (
        left.status !== "resolved" ||
        left.presence === "absent" ||
        !left.origins.length ||
        left.valueId !== result.valueId
      )
        continue;
      const type = condition.operator.type,
        operation = condition.operator.operation;
      if (typeof operation !== "string") continue;
      // Every filter version accepts null/undefined before strict type
      // validation; v3 additionally normalizes empty strings/arrays to null.
      // Only finite-number equality excludes all these non-number inputs.
      const finiteNumberProof =
        (operation === "equals" && passed) ||
        (operation === "notEquals" && !passed);
      if (
        type === "number" &&
        ["equals", "notEquals", "gt", "gte", "lt", "lte"].includes(operation) &&
        typeof condition.rightValue === "number" &&
        Number.isFinite(condition.rightValue) &&
        finiteNumberProof
      )
        result.guards.push({
          nodeKey: node.key,
          outputs: [port],
          kind: "number_type",
          valueId: left.valueId,
          operator: "strict_number",
          origins: left.origins,
        });
      const literal = condition.rightValue;
      const literalAllowed =
        (type === "string" &&
          typeof literal === "string" &&
          !literal.startsWith("=")) ||
        (type === "number" &&
          typeof literal === "number" &&
          Number.isFinite(literal)) ||
        (type === "boolean" && typeof literal === "boolean");
      if (
        literalAllowed &&
        ["number", "string", "boolean"].includes(String(type)) &&
        ["equals", "notEquals"].includes(operation) &&
        (type !== "string" || filter.options.caseSensitive === true)
      ) {
        const equal = (operation === "equals") === passed;
        result.guards.push({
          nodeKey: node.key,
          outputs: [port],
          kind: equal ? "equals_literal" : "not_equals_literal",
          valueId: left.valueId,
          operator: operation,
          literal,
          origins: left.origins,
        });
      }
    }
    return attachFacts(
      {
        ...result,
        guards: result.guards.map((guard) =>
          inheritedProofs.has(guard)
            ? { ...guard, identity: undefined }
            : guard,
        ),
      },
      node.key,
      this.options.callContext,
    );
  }

  private mergeValue(
    node: NormalizedNode,
    path: string[],
    depth: number,
  ): AbstractValue {
    const mode = node.parameters.mode ?? "append";
    if (mode === "append") return this.input(node.key, path, depth + 1);
    if (mode === "chooseBranch") {
      if ((node.parameters.chooseBranchMode ?? "waitForAll") !== "waitForAll")
        return this.unknown(node.key, "merge_branch_mode_unsupported");
      if (node.parameters.output === "empty")
        return path.length
          ? empty(node.key, undefined, true)
          : this.literal(node.key, {});
      if ((node.parameters.output ?? "specifiedInput") !== "specifiedInput")
        return this.unknown(node.key, "merge_output_unresolved");
      const selected = node.parameters.useDataOfInput ?? 1;
      if (
        typeof selected !== "number" ||
        !Number.isInteger(selected) ||
        selected < 1 ||
        selected > 64
      )
        return this.unknown(node.key, "merge_input_selection_unresolved");
      return this.input(node.key, path, depth + 1, selected - 1);
    }
    if (
      mode === "combine" &&
      ["combineByPosition", "combineByFields", "combineAll"].includes(
        String(node.parameters.combineBy),
      )
    ) {
      const options = isObject(node.parameters.options)
        ? node.parameters.options
        : {};
      const clash =
        isObject(options.clashHandling) &&
        isObject(options.clashHandling.values)
          ? options.clashHandling.values
          : {};
      const inputs = [
        ...new Set(
          this.context.edges
            .filter((edge) => edge.to === node.key)
            .map((edge) => edge.input),
        ),
      ].sort((left, right) => left - right);
      const matching = node.parameters.combineBy === "combineByFields";
      const joinMode = node.parameters.joinMode ?? "keepMatches";
      const outputFrom = node.parameters.outputDataFrom ?? "both";
      // keepNonMatches appends original rows; saved clash settings are inactive.
      const mergesRows = !matching || joinMode !== "keepNonMatches";
      const suffixActive = mergesRows && clash.resolveClash === "addSuffix";
      const keys =
        typeof node.parameters.fieldsToMatchString === "string"
          ? node.parameters.fieldsToMatchString
              .split(",")
              .map((key) => key.trim())
          : [];
      if (
        matching &&
        (node.parameters.advanced === true ||
          !keys.length ||
          keys.some(
            (key) => !key || key.startsWith("=") || !safeParts(parts(key)),
          ) ||
          options.fuzzyCompare === true ||
          ![
            "keepMatches",
            "keepNonMatches",
            "keepEverything",
            "enrichInput1",
            "enrichInput2",
          ].includes(String(joinMode)))
      )
        return this.unknown(node.key, "merge_matching_semantics_unresolved", [
          this.input(node.key, path, depth + 1),
        ]);
      if (
        matching &&
        joinMode === "keepMatches" &&
        [undefined, false, true].includes(
          options.disableDotNotation as boolean | undefined,
        ) &&
        keys.some((key) =>
          inputs.some((input) => {
            // Lodash get first checks an exact own key, even with dots enabled.
            // Only a proven absent literal key permits nested-path reasoning.
            const literal = this.input(node.key, [key], depth + 1, input);
            if (literal.presence !== "absent") return false;
            if (options.disableDotNotation === true) return true;
            // Brackets, quoting and other Lodash path syntax are not modeled
            // here: preserve partial candidates instead of proving no match.
            if (!/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/.test(key))
              return false;
            return (
              this.input(node.key, key.split("."), depth + 1, input)
                .presence === "absent"
            );
          }),
        )
      )
        return empty(node.key, undefined, true);
      if (
        matching &&
        ["keepMatches", "keepNonMatches"].includes(String(joinMode)) &&
        ["input1", "input2"].includes(String(outputFrom))
      ) {
        const selected = this.input(
          node.key,
          path,
          depth + 1,
          outputFrom === "input1" ? 0 : 1,
        );
        return preserveValueShape(
          this.unknown(node.key, "merge_match_cardinality_unresolved", [
            selected,
          ]),
          selected,
        );
      }
      if (
        suffixActive &&
        path.length &&
        (matching ||
          ["combineByPosition", "combineAll"].includes(
            String(node.parameters.combineBy),
          ))
      ) {
        const suffix = /_(\d+)$/.exec(path[0]!);
        if (suffix && inputs.includes(Number(suffix[1]) - 1)) {
          let selected = this.input(
            node.key,
            [path[0]!.slice(0, suffix.index), ...path.slice(1)],
            depth + 1,
            Number(suffix[1]) - 1,
          );
          // Pinned position mode captures `preferred` before suffixing the
          // input arrays, then merges that original JSON last. Its literal
          // key can therefore collide with a generated suffix key.
          if (node.parameters.combineBy === "combineByPosition") {
            const original = this.input(
              node.key,
              path,
              depth + 1,
              inputs.at(-1),
            );
            if (
              original.presence === "present" &&
              path.length === 1 &&
              !original.fullObject &&
              options.includeUnpaired !== true
            ) {
              if (
                clash.overrideEmpty !== true ||
                !["deepMerge", "shallowMerge"].includes(
                  String(clash.mergeMode),
                ) ||
                (original.constant !== undefined &&
                  original.constant !== null &&
                  original.constant !== "")
              )
                selected = original;
              else if (original.constant !== null && original.constant !== "")
                selected = join(
                  [selected, original],
                  node.key,
                  undefined,
                  true,
                );
            } else if (original.presence !== "absent")
              selected = join([selected, original], node.key, undefined, true);
          }
          return preserveValueShape(
            this.unknown(node.key, "merge_item_alignment_unverified", [
              selected,
            ]),
            selected,
          );
        }
      }
      const values = inputs.map((input) =>
        this.input(node.key, suffixActive ? [] : path, depth + 1, input),
      );
      if (
        matching &&
        joinMode === "keepNonMatches" &&
        outputFrom === "both" &&
        path[0] === "_source"
      ) {
        const sources = [0, 1].map((input) =>
          this.singleItemWebhookSource(node.key, input, depth + 1),
        );
        // n8n returns the original fields when one input is empty. Only
        // discard those candidates when both inputs must have the same item.
        const bothPopulated = sources[0] && sources[0] === sources[1];
        const labels = ["input1", "input2"].map((label) =>
          this.project(
            this.literal(node.key, label, "", depth + 1),
            path.slice(1),
            node.key,
            depth + 1,
          ),
        );
        return this.unknown(node.key, "merge_match_cardinality_unresolved", [
          ...labels,
          ...(bothPopulated ? [] : values),
        ]);
      }
      let value = join(values, node.key, undefined, true);
      // At the pinned v3 implementation, shallow writes prefer the selected
      // input (last by default); missing fields do not overwrite existing ones.
      // An unknown field, deep merge or empty-value override keeps both origins.
      const preferred =
        clash.resolveClash === "preferInput1"
          ? 0
          : typeof clash.resolveClash === "string" &&
              /^preferInput\d+$/.test(clash.resolveClash)
            ? Number(clash.resolveClash.slice(11)) - 1
            : inputs.at(-1);
      if (
        path.length &&
        mergesRows &&
        options.includeUnpaired !== true &&
        clash.mergeMode === "shallowMerge" &&
        clash.overrideEmpty !== true &&
        (clash.resolveClash === undefined ||
          clash.resolveClash === "preferLast" ||
          /^preferInput\d+$/.test(String(clash.resolveClash))) &&
        (!matching || joinMode === "keepMatches")
      ) {
        // A shallow merge chooses the owner of the top-level property,
        // even when the selected object's requested descendant is absent.
        const order = [
          preferred,
          ...[...inputs].reverse().filter((input) => input !== preferred),
        ];
        for (const input of order) {
          if (input === undefined) continue;
          const top =
            path.length === 1
              ? values[inputs.indexOf(input)]
              : this.input(node.key, [path[0]!], depth + 1, input);
          if (top?.presence === "present") {
            value = values[inputs.indexOf(input)]!;
            break;
          }
          if (top?.presence !== "absent") break;
        }
      }
      const result = this.unknown(
        node.key,
        suffixActive
          ? "merge_suffix_fields_unresolved"
          : matching
            ? "merge_match_cardinality_unresolved"
            : "merge_item_alignment_unverified",
        [value],
      );
      result.guards = [];
      // Proven field absence must not trigger the generic unknown-node fallback
      // that reattaches all inputs and revives an overwritten descendant.
      if (value.presence === "absent") {
        result.presence = "absent";
        result.status = "partial";
      }
      return result;
    }
    return this.unknown(node.key, "merge_mode_unsupported", [
      this.input(node.key, [], depth + 1),
    ]);
  }

  private singleItemWebhookSource(
    nodeKey: string,
    input: number,
    depth: number,
  ): string | undefined {
    const visited = new Set<string>();
    let current = nodeKey;
    while (visited.size < valueFlowLimits.recursion && !visited.has(current)) {
      visited.add(current);
      const incoming = this.context.edges.filter(
        (edge) => edge.to === current && edge.input === input,
      );
      if (incoming.length !== 1) return;
      const edge = incoming[0]!;
      const node = this.context.nodeByKey.get(edge.from);
      if (
        !node ||
        this.nodeValue(node.key, [], edge.output, depth).status !== "resolved"
      )
        return;
      if (node.type === prefix + "webhook")
        return JSON.stringify([node.key, edge.output]);
      const preservesCount =
        node.type === prefix + "set" ||
        (node.type === prefix + "noOp" && node.typeVersion === 1);
      if (!preservesCount || edge.output !== 0) return;
      current = node.key;
      input = 0;
    }
  }

  private project(
    value: AbstractValue,
    path: string[],
    nodeKey: string,
    depth: number,
  ): AbstractValue {
    const field = this.projectValue(value, path, nodeKey, depth);
    const projected =
      path.length && value.diagnosticCodes.includes("item_order_unverified")
        ? applyValueUncertainty(field, ["item_order_unverified"])
        : field;
    // Reconstructing an origin field does not select a different n8n item.
    // A mapped child with its own scope keeps that more specific metadata.
    if (!projected.itemContext && value.itemContext)
      return { ...projected, itemContext: structuredClone(value.itemContext) };
    return projected;
  }

  private projectValue(
    value: AbstractValue,
    path: string[],
    nodeKey: string,
    depth: number,
  ): AbstractValue {
    if (!path.length) return value;
    // An explicit mapped field overrides older structural alternatives only
    // for that field. Other paths still project through the original choices.
    const mapped = value.fields?.[pointer([path[0]!])];
    const alternatives =
      (mapped ? undefined : value.projectionAlternatives) ??
      (value.projectionDependencies?.length
        ? [
            {
              ...value,
              projectionDependencies: undefined,
              projectionAlternatives: undefined,
            },
          ]
        : undefined);
    if (alternatives) {
      if (!this.bounded(nodeKey, depth))
        return this.unknown(nodeKey, "flow_budget_exceeded", [value]);
      const projected = join(
        alternatives.map((alternative) =>
          alternative.fields ||
          alternative.representativeElement ||
          alternative.projectionAlternatives ||
          alternative.origins.some(
            (origin) => origin.descendantPath && !origin.projectionUnknown,
          )
            ? this.project(alternative, path, nodeKey, depth + 1)
            : unknownProjection(
                this.unknown(nodeKey, "field_projection_partial", [
                  alternative,
                ]),
              ),
        ),
        nodeKey,
        "field_projection_partial",
        true,
      );
      const dependencies = value.projectionDependencies ?? [];
      if (!dependencies.length) return projected;
      if (!projectionShapeFits([projected, ...dependencies]))
        return this.unknown(nodeKey, "code_value_shape_limit", [
          projected,
          ...dependencies,
        ]);
      return {
        ...join([projected, ...dependencies], nodeKey),
        projectionAlternatives: projected.projectionAlternatives,
        projectionDependencies: projected.projectionAlternatives
          ? dependencies
          : undefined,
        fieldsComplete: false,
        guards: [],
      };
    }
    const selectedElement = (
      selected: AbstractValue,
      identity: unknown,
    ): AbstractValue => {
      const origins = selected.origins.map((origin) =>
        origin.kind === "literal"
          ? origin
          : {
              ...origin,
              includesDescendants: true as const,
              descendantPath: origin.descendantPath ?? [],
            },
      );
      return {
        ...preserveValueShape(
          this.unknown(nodeKey, "code_collection_index_unverified", [selected]),
          selected,
        ),
        origins,
        constant: undefined,
        guards: [],
        presence: "unknown",
        representativeSelection: true,
        valueId: hash([
          "code_collection_selection",
          selected.valueId,
          origins,
          identity,
        ]),
      };
    };
    if (value.representativeElement && /^(?:0|[1-9]\d*)$/.test(path[0]!)) {
      // The source wildcard is already part of the representative. Consume the
      // requested output index without appending it to the source path again.
      return selectedElement(
        this.project(
          value.representativeElement,
          path.slice(1),
          nodeKey,
          depth + 1,
        ),
        [value.valueId, path],
      );
    }
    if (value.representativeSelection) {
      const unmarked = { ...value };
      delete unmarked.representativeSelection;
      return selectedElement(this.project(unmarked, path, nodeKey, depth + 1), [
        value.valueId,
        path,
      ]);
    }
    const unresolved = (): AbstractValue => {
      const result: AbstractValue = {
        ...this.unknown(nodeKey, "field_projection_partial", [value]),
        presence: "unknown",
        guards: [],
        valueId: hash(["unresolved_projection", value.valueId, path]),
      };
      result.origins = result.origins.map((origin) =>
        origin.includesDescendants &&
        origin.descendantPath &&
        !origin.projectionUnknown
          ? { ...origin, descendantPath: [...origin.descendantPath, ...path] }
          : origin,
      );
      const candidates = result.origins.filter(
        (origin) => origin.kind !== "literal",
      );
      if (
        candidates.length &&
        candidates.every(
          (origin) => origin.includesDescendants && origin.descendantPath,
        ) &&
        value.sensitivityBasis.some((basis) => basis.startsWith("trusted_")) &&
        value.sensitivityBasis.every(
          (basis) =>
            basis.startsWith("trusted_") || basis === "literal_definition",
        )
      ) {
        // Source annotations are initially aggregated into a whole collection.
        // Re-select them after a known member read so a secret sibling does not
        // contaminate a selected ordinary field. Non-annotation candidates are
        // never removed here, and unresolved contents remain explicitly unknown.
        const annotations = (this.options.sourceAnnotations ?? [])
          .slice(0, valueFlowLimits.annotations)
          .filter((annotation) =>
            candidates.some(
              (origin) =>
                annotation.nodeKey === origin.nodeKey &&
                safeParts(parts(annotation.fieldPath)) &&
                originIncludesField(
                  origin,
                  pointer(parts(annotation.fieldPath)),
                ),
            ),
          );
        result.sensitivityClasses = unique<Sensitivity>([
          "unknown",
          ...value.sensitivityClasses.filter(
            (kind) => kind === "public_literal",
          ),
          ...annotations.map((annotation) => annotation.sensitivity),
        ]).sort((a, b) => severity(b) - severity(a));
        result.sensitivity = result.sensitivityClasses[0]!;
        result.sensitivityBasis = unique([
          ...value.sensitivityBasis.filter(
            (basis) => basis === "literal_definition",
          ),
          ...annotations.map(
            (annotation) => "trusted_" + annotation.provenance + "_annotation",
          ),
        ]);
      }
      return result;
    };
    const runtimeShapeOnly =
      value.status === "partial" &&
      value.fullObject &&
      !value.fields &&
      value.transforms.length === 0 &&
      value.origins.length > 0 &&
      value.origins.every(
        (origin) => origin.kind !== "literal" && !origin.projectionUnknown,
      ) &&
      value.diagnosticCodes.length > 0 &&
      value.diagnosticCodes.every((code) =>
        runtimeOnlyShapeDiagnostics.has(code),
      );
    if (value.fieldsComplete === false && !value.fields && !runtimeShapeOnly)
      return unresolved();
    if (value.fields) {
      // A bounded prefix does not establish absence, and a later expression
      // property may overwrite an earlier key. Preserve the aggregate's known
      // classifications and limit diagnostics rather than inventing a value.
      if (
        value.fieldsComplete === false &&
        value.diagnosticCodes.includes("flow_field_limit")
      )
        return unresolved();
      const exact = value.fields[pointer(path)];
      if (exact) return exact;
      for (let length = path.length - 1; length > 0; length--) {
        const parent = value.fields[pointer(path.slice(0, length))];
        if (parent)
          return this.project(parent, path.slice(length), nodeKey, depth + 1);
      }
      const nested = Object.entries(value.fields).filter(([name]) =>
        name.startsWith(pointer(path) + "/"),
      );
      if (nested.length)
        return {
          ...join(
            nested.map(([, child]) => child),
            nodeKey,
          ),
          constant: undefined,
          fullObject: true,
          fields: Object.fromEntries(
            nested.map(([name, child]) => [
              name.slice(pointer(path).length),
              child,
            ]),
          ),
        };
      if (value.fieldsComplete === true) return empty(nodeKey, undefined, true);
    }
    const lineageOnly =
      value.status === "partial" &&
      value.diagnosticCodes.length > 0 &&
      value.diagnosticCodes.every((code) =>
        [
          "item_lineage_unresolved",
          "item_order_unverified",
          "subworkflow_argument_flow_budget_exceeded",
          "subworkflow_argument_cycle_unresolved",
        ].includes(code),
      );
    if (value.status !== "resolved" && !lineageOnly && !runtimeShapeOnly)
      return unresolved();
    if (typeof value.constant === "string") {
      const key = path[0]!;
      const index = /^(?:0|[1-9]\d*)$/.test(key) ? Number(key) : -1;
      const member =
        key === "length" ? value.constant.length : value.constant[index];
      if (path.length === 1 && member !== undefined) {
        const literal = this.literal(nodeKey, member, "", depth + 1);
        return key === "length"
          ? literal
          : {
              ...literal,
              origins: value.origins,
              sensitivity: value.sensitivity,
              sensitivityClasses: value.sensitivityClasses,
              sensitivityBasis: value.sensitivityBasis,
              trust: value.trust,
            };
      }
      if (path.length > 1 && typeof member === "string")
        return this.project(
          { ...value, constant: member, guards: [] },
          path.slice(1),
          nodeKey,
          depth + 1,
        );
      return empty(nodeKey, undefined, true);
    }
    if (value.transforms.length)
      return this.unknown(nodeKey, "transformed_field_projection_unresolved", [
        value,
      ]);
    if (
      !value.fullObject &&
      !value.fields &&
      value.origins.length > 0 &&
      value.origins.every((origin) => origin.kind === "literal")
    ) {
      if (
        value.constant === undefined &&
        (path[0] === "length" || /^(?:0|[1-9]\d*)$/.test(path[0]!))
      )
        return unresolved();
      return empty(nodeKey, undefined, true);
    }
    const projected = value.origins.map((origin) => {
      return (
        this.projectOrigin(origin, path) ??
        this.unknown(nodeKey, "origin_projection_unresolved", [
          { ...value, origins: [origin] },
        ])
      );
    });
    const result = join(
      projected,
      nodeKey,
      value.status !== "resolved" && !runtimeShapeOnly
        ? "field_projection_partial"
        : undefined,
      true,
    );
    const runtimeClasses = runtimeShapeOnly
      ? unique([
          ...result.sensitivityClasses,
          ...value.sensitivityClasses,
        ]).sort((a, b) => severity(b) - severity(a))
      : result.sensitivityClasses;
    const combinedPaths = unique([...result.paths, ...value.paths]);
    const pathLimitExceeded =
      combinedPaths.length > valueFlowLimits.alternatives;
    const boundedPaths = (() => {
      if (!pathLimitExceeded) return combinedPaths;
      const isDisabledPath = (entry: string[]) =>
        entry.some((key) => this.context.nodeByKey.get(key)?.disabled);
      const disabledPaths = combinedPaths.filter(isDisabledPath);
      const activePaths = combinedPaths.filter(
        (entry) => !isDisabledPath(entry),
      );
      if (!disabledPaths.length || !activePaths.length)
        return combinedPaths.slice(0, valueFlowLimits.alternatives);
      const disabledCap = Math.min(
        disabledPaths.length,
        Math.floor(valueFlowLimits.alternatives / 2),
      );
      return [
        ...disabledPaths.slice(0, disabledCap),
        ...activePaths.slice(0, valueFlowLimits.alternatives - disabledCap),
      ];
    })();
    return {
      ...result,
      ...(runtimeShapeOnly
        ? {
            status: "partial" as const,
            presence: "unknown" as const,
            trust: value.trust === "external" ? value.trust : result.trust,
            sensitivity: runtimeClasses[0]!,
            sensitivityClasses: runtimeClasses,
            sensitivityBasis: unique([
              ...result.sensitivityBasis,
              ...value.sensitivityBasis,
            ]),
            guards: [],
          }
        : {}),
      paths: boundedPaths,
      diagnosticCodes: unique([
        ...result.diagnosticCodes,
        ...value.diagnosticCodes,
        ...(pathLimitExceeded ? ["flow_alternative_limit"] : []),
      ]),
    };
  }

  private codeValue(
    node: NormalizedNode,
    path: string[],
    depth: number,
  ): AbstractValue {
    const cached = this.codeOutputs.get(node.key);
    if (cached) {
      this.replayTouches(this.codeOutputTouches.get(node.key));
      return this.project(structuredClone(cached), path, node.key, depth + 1);
    }
    const source = node.parameters.jsCode;
    if (
      (node.typeVersion >= 2 &&
        (node.parameters.language ?? "javaScript") !== "javaScript") ||
      typeof source !== "string"
    )
      return this.simpleCodeValue(node, path, depth);
    const codeFrame = new Set<string>();
    this.pushTouches(codeFrame);
    try {
      const host = this.codeHost(node, depth);
      const finish = (output: AbstractValue): AbstractValue => {
        this.codeOutputs.set(node.key, structuredClone(output));
        this.codeOutputTouches.set(node.key, new Set(codeFrame));
        return this.project(output, path, node.key, depth + 1);
      };
      if (
        !["runOnceForAllItems", "runOnceForEachItem"].includes(
          String(node.parameters.mode ?? "runOnceForAllItems"),
        )
      )
        return finish(
          observeInvalidCode(
            source,
            host,
            source.length > valueFlowLimits.expressionCharacters
              ? "code_source_size_limit"
              : "code_item_mode_unresolved",
          ),
        );
      if (source.length > valueFlowLimits.expressionCharacters)
        return finish(
          observeInvalidCode(source, host, "code_source_size_limit"),
        );
      const simple = this.simpleCodeValue(node, path, depth);
      if (
        typeof source === "string" &&
        simple.diagnosticCodes.includes("code_parse_unavailable")
      )
        return finish(
          observeInvalidCode(source, host, "code_parse_unavailable", [simple]),
        );
      if (!simple.diagnosticCodes.includes("code_mapping_unsupported"))
        return simple;
      try {
        if (
          typeof source !== "string" ||
          source.length > valueFlowLimits.expressionCharacters
        )
          return this.unknown(node.key, "code_source_size_limit", [simple]);
        const ast = parse(source, {
          ecmaVersion: "latest",
          allowReturnOutsideFunction: true,
          allowAwaitOutsideFunction: true,
        }) as unknown;
        if (!isObject(ast)) return simple;
        const output = analyzeBoundedCode(ast, host);
        // The fallback reports its actual bounded transfer limitations instead
        // of retaining the fast profile's generic mapping rejection.
        for (let index = this.diagnostics.length - 1; index >= 0; index--)
          if (
            this.diagnostics[index]!.nodeKey === node.key &&
            this.diagnostics[index]!.code === "code_mapping_unsupported"
          )
            this.diagnostics.splice(index, 1);
        return finish(output);
      } catch {
        return typeof source === "string"
          ? finish(
              observeInvalidCode(source, host, "code_parse_unavailable", [
                simple,
              ]),
            )
          : this.unknown(node.key, "code_parse_unavailable", [simple]);
      }
    } finally {
      this.popTouches();
    }
  }

  private codeHost(node: NormalizedNode, depth: number): BoundedCodeHost {
    return {
      evaluate: (value) => this.astValue(node.key, value, depth + 1),
      literal: (value) => this.literal(node.key, value, "", depth + 1),
      union: (values) => join(values, node.key, undefined, true),
      project: (value, selected) =>
        safeParts(selected)
          ? this.project(value, selected, node.key, depth + 1)
          : this.unknown(node.key, "unsafe_field_reference", [value]),
      unknown: (code, values) => this.unknown(node.key, code, values),
      input: () => this.input(node.key, [], depth + 1),
      bounded: () => this.bounded(node.key, depth + 1),
    };
  }

  private simpleCodeValue(
    node: NormalizedNode,
    path: string[],
    depth: number,
  ): AbstractValue {
    const cached = this.codeOutputs.get(node.key);
    if (cached) {
      this.replayTouches(this.codeOutputTouches.get(node.key));
      return this.project(structuredClone(cached), path, node.key, depth + 1);
    }
    if (
      (node.typeVersion >= 2 &&
        (node.parameters.language ?? "javaScript") !== "javaScript") ||
      typeof node.parameters.jsCode !== "string"
    )
      return this.unknown(node.key, "code_language_unresolved");
    if (
      !["runOnceForAllItems", "runOnceForEachItem"].includes(
        String(node.parameters.mode ?? "runOnceForAllItems"),
      )
    )
      return this.unknown(node.key, "code_item_mode_unresolved");
    const simpleFrame = new Set<string>();
    this.pushTouches(simpleFrame);
    try {
      const ast = parse(node.parameters.jsCode, {
        ecmaVersion: "latest",
        allowReturnOutsideFunction: true,
        allowAwaitOutsideFunction: true,
      }) as unknown;
      if (
        !isObject(ast) ||
        !Array.isArray(ast.body) ||
        ast.body.length === 0 ||
        ast.body.length > valueFlowLimits.fields
      )
        return this.unknown(node.key, "code_mapping_unsupported");
      // Interpret only immutable local declarations followed by a single
      // return. Calls, mutation, branches, loops and declarations outside this
      // grammar remain opaque; no submitted JavaScript is evaluated.
      const locals = new Map<string, Record<string, unknown>>();
      const roots = new Set([
        "$json",
        "$input",
        "$node",
        "$env",
        "$credentials",
        "$",
        "JSON",
        "Number",
        "parseInt",
        "parseFloat",
        "encodeURIComponent",
        "$now",
        "$today",
        "Date",
        "undefined",
      ]);
      const literalOptions = (item: unknown): boolean => {
        if (!isObject(item)) return false;
        if (item.type === "Literal")
          return !isObject(item.value) && !item.regex;
        if (item.type === "Identifier") return item.name === "undefined";
        if (
          item.type === "ObjectExpression" &&
          Array.isArray(item.properties) &&
          item.properties.length <= 16
        )
          return item.properties.every(
            (property) =>
              isObject(property) &&
              property.type === "Property" &&
              property.kind === "init" &&
              property.computed !== true &&
              isObject(property.value) &&
              property.value.type === "Literal" &&
              !isObject(property.value.value),
          );
        return false;
      };
      const expand = (
        item: Record<string, unknown>,
        level: number,
      ): Record<string, unknown> | undefined => {
        if (!this.bounded(node.key, level)) return;
        if (item.type === "Literal") return item;
        if (item.type === "ChainExpression" && isObject(item.expression)) {
          const expression = expand(item.expression, level + 1);
          return expression ? { ...item, expression } : undefined;
        }
        if (
          item.type === "LogicalExpression" &&
          ["||", "??"].includes(String(item.operator)) &&
          isObject(item.left) &&
          isObject(item.right)
        ) {
          const left = expand(item.left, level + 1);
          const right = expand(item.right, level + 1);
          return left && right ? { ...item, left, right } : undefined;
        }
        if (item.type === "Identifier") {
          if (typeof item.name !== "string") return;
          return (
            locals.get(item.name) ?? (roots.has(item.name) ? item : undefined)
          );
        }
        if (
          item.type === "CallExpression" &&
          isObject(item.callee) &&
          item.callee.type === "MemberExpression" &&
          item.callee.computed !== true &&
          isObject(item.callee.property) &&
          isObject(item.callee.object) &&
          Array.isArray(item.arguments)
        ) {
          const receiver = item.callee.object;
          const method = item.callee.property.name;
          const nativeClock =
            receiver.type === "NewExpression" &&
            isObject(receiver.callee) &&
            receiver.callee.type === "Identifier" &&
            receiver.callee.name === "Date" &&
            Array.isArray(receiver.arguments) &&
            receiver.arguments.length === 0 &&
            typeof method === "string" &&
            [
              "toDateString",
              "toISOString",
              "toUTCString",
              "toJSON",
              "toLocaleDateString",
              "toLocaleString",
              "toLocaleTimeString",
            ].includes(method);
          const n8nClock =
            receiver.type === "Identifier" &&
            ["$now", "$today"].includes(String(receiver.name)) &&
            typeof method === "string" &&
            ["toFormat", "toISO", "toISODate", "toLocaleString"].includes(
              method,
            );
          if ((nativeClock || n8nClock) && item.arguments.every(literalOptions))
            return {
              type: "Literal",
              value: "clock_" + hash([node.key, item]),
              boundedClock: true,
              boundedClockArguments: item.arguments.filter(
                (argument) =>
                  !(
                    isObject(argument) &&
                    argument.type === "Identifier" &&
                    argument.name === "undefined"
                  ),
              ),
            };
        }
        if (
          item.type === "ObjectExpression" &&
          Array.isArray(item.properties)
        ) {
          const properties = [];
          for (const property of item.properties.slice(
            0,
            valueFlowLimits.fields + 1,
          )) {
            if (
              !isObject(property) ||
              property.type !== "Property" ||
              property.kind !== "init" ||
              property.computed === true ||
              !isObject(property.value)
            )
              return;
            const value = expand(property.value, level + 1);
            if (!value) return;
            properties.push({ ...property, value });
          }
          return { ...item, properties };
        }
        if (item.type === "ArrayExpression" && Array.isArray(item.elements)) {
          const elements = [];
          for (const element of item.elements.slice(
            0,
            valueFlowLimits.fields + 1,
          )) {
            if (element === null) {
              elements.push(null);
              continue;
            }
            if (!isObject(element)) return;
            const value = expand(element, level + 1);
            if (!value) return;
            elements.push(value);
          }
          return { ...item, elements };
        }
        if (
          item.type === "TemplateLiteral" &&
          Array.isArray(item.expressions)
        ) {
          const expressions = item.expressions.map((child) =>
            isObject(child) ? expand(child, level + 1) : undefined,
          );
          return expressions.every(Boolean)
            ? { ...item, expressions }
            : undefined;
        }
        if (
          item.type === "BinaryExpression" &&
          item.operator === "+" &&
          isObject(item.left) &&
          isObject(item.right)
        ) {
          const left = expand(item.left, level + 1),
            right = expand(item.right, level + 1);
          return left && right ? { ...item, left, right } : undefined;
        }
        if (
          item.type === "MemberExpression" &&
          isObject(item.object) &&
          isObject(item.property)
        ) {
          const object = expand(item.object, level + 1);
          const property =
            item.computed === true
              ? expand(item.property, level + 1)
              : item.property;
          return object && property ? { ...item, object, property } : undefined;
        }
        if (
          item.type === "CallExpression" &&
          isObject(item.callee) &&
          Array.isArray(item.arguments)
        ) {
          const callee = item.callee;
          const simple =
            callee.type === "Identifier" &&
            [
              "Number",
              "parseInt",
              "parseFloat",
              "encodeURIComponent",
              "$",
            ].includes(String(callee.name)) &&
            item.arguments.length === 1;
          const stringify =
            callee.type === "MemberExpression" &&
            callee.computed !== true &&
            isObject(callee.object) &&
            callee.object.type === "Identifier" &&
            callee.object.name === "JSON" &&
            isObject(callee.property) &&
            callee.property.name === "stringify" &&
            item.arguments.length === 1;
          const selection =
            callee.type === "MemberExpression" &&
            callee.computed !== true &&
            isObject(callee.property) &&
            ["first", "last", "all"].includes(String(callee.property.name)) &&
            isObject(callee.object) &&
            ((callee.object.type === "Identifier" &&
              callee.object.name === "$input") ||
              (callee.object.type === "CallExpression" &&
                isObject(callee.object.callee) &&
                callee.object.callee.name === "$")) &&
            item.arguments.length === 0;
          if (!simple && !stringify && !selection) return;
          const expandedCallee = expand(callee, level + 1);
          const args = item.arguments.map((child) =>
            isObject(child) ? expand(child, level + 1) : undefined,
          );
          return expandedCallee && args.every(Boolean)
            ? { ...item, callee: expandedCallee, arguments: args }
            : undefined;
        }
        return;
      };
      for (const statement of ast.body.slice(0, -1)) {
        if (
          !isObject(statement) ||
          statement.type !== "VariableDeclaration" ||
          statement.kind !== "const" ||
          !Array.isArray(statement.declarations)
        )
          return this.unknown(node.key, "code_mapping_unsupported");
        for (const declaration of statement.declarations) {
          if (
            !isObject(declaration) ||
            !isObject(declaration.id) ||
            declaration.id.type !== "Identifier" ||
            typeof declaration.id.name !== "string" ||
            roots.has(declaration.id.name) ||
            locals.has(declaration.id.name) ||
            !isObject(declaration.init) ||
            locals.size >= valueFlowLimits.fields
          )
            return this.unknown(node.key, "code_mapping_unsupported");
          const value = expand(declaration.init, depth + 1);
          if (!value) return this.unknown(node.key, "code_mapping_unsupported");
          locals.set(declaration.id.name, value);
        }
      }
      const final = ast.body.at(-1);
      if (
        !isObject(final) ||
        final.type !== "ReturnStatement" ||
        !isObject(final.argument)
      )
        return this.unknown(node.key, "code_mapping_unsupported");
      const returned = expand(final.argument, depth + 1);
      if (!returned) return this.unknown(node.key, "code_mapping_unsupported");
      if (
        returned.type === "CallExpression" &&
        isObject(returned.callee) &&
        returned.callee.type === "MemberExpression" &&
        isObject(returned.callee.object) &&
        returned.callee.object.name === "$input" &&
        isObject(returned.callee.property) &&
        returned.callee.property.name === "all" &&
        Array.isArray(returned.arguments) &&
        returned.arguments.length === 0
      )
        return this.input(node.key, path, depth + 1);
      const object =
        returned.type === "ObjectExpression"
          ? returned
          : returned.type === "ArrayExpression" &&
              Array.isArray(returned.elements) &&
              returned.elements.length === 1 &&
              isObject(returned.elements[0])
            ? returned.elements[0]
            : undefined;
      if (
        !object ||
        object.type !== "ObjectExpression" ||
        !Array.isArray(object.properties) ||
        object.properties.length !== 1 ||
        !isObject(object.properties[0])
      )
        return this.unknown(node.key, "code_mapping_unsupported");
      const property = object.properties[0];
      if (
        property.type !== "Property" ||
        property.computed === true ||
        !isObject(property.key) ||
        (property.key.name ?? property.key.value) !== "json" ||
        !isObject(property.value)
      )
        return this.unknown(node.key, "code_mapping_unsupported");
      const output = this.astValue(node.key, property.value, depth + 1);
      this.codeOutputs.set(node.key, structuredClone(output));
      this.codeOutputTouches.set(node.key, new Set(simpleFrame));
      return this.project(output, path, node.key, depth + 1);
    } catch {
      return this.unknown(node.key, "code_parse_unavailable");
    } finally {
      this.popTouches();
    }
  }
}
