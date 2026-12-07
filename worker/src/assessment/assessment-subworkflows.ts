import { parse } from "acorn";
import { createContext, isObject } from "../workflow/static-context.js";
import type { Context } from "../workflow/static-context.js";
import { locationFor } from "../contracts/static-contract.js";
import { sha256 } from "../runtime/worker-io.js";
import { assessmentLimits } from "../contracts/assessment-contract.js";
import type { SubworkflowLink } from "../contracts/assessment-contract.js";
import type { AssessmentEvidence } from "./assessment-evidence.js";
import {
  buildValueFlow,
  applyValueUncertainty,
  mappedValue,
  incompleteArgumentValue,
  boundedArgumentSummary,
  modelGeneratedValue,
  partialValue,
  unionValues,
  type AbstractValue,
  type SourceAnnotation,
  type ValueFlow,
} from "../workflow/value-flow.js";
import { containsFromAi } from "../workflow/execution-effects.js";
import {
  isSelfWorkflowReference,
  parameterTemplate,
} from "../workflow/parameter-template.js";
import { rebindCall } from "../workflow/item-proofs.js";
export { isSelfWorkflowReference };
import type { NormalizedNode } from "../workflow/n8n.js";

export interface AssessmentInput {
  bytes: Buffer;
  context: Context;
  inputSha256: string;
  analysisKey: string;
  parentAnalysisKey: string | null;
  caller: SubworkflowLink["caller"] | null;
  depth: number;
  ancestors: string[];
}

const workflowToolType = "@n8n/n8n-nodes-langchain.toolWorkflow";
const isWorkflowTool = (node: NormalizedNode) => node.type === workflowToolType;
const workflowToolVersions = [2, 2.1, 2.2];

/** No database, URL, file path or expression is resolved by the worker. */
export function planSubworkflows(
  bytes: Buffer,
  evidence?: AssessmentEvidence,
): { inputs: AssessmentInput[]; links: SubworkflowLink[] } {
  const inputSha256 = sha256(bytes);
  const root: AssessmentInput = {
    bytes,
    context: createContext(bytes),
    inputSha256,
    analysisKey: sha256(Buffer.from(`root:${inputSha256}`)),
    parentAnalysisKey: null,
    caller: null,
    depth: 0,
    ancestors: [inputSha256],
  };
  const inputs = [root];
  const links: SubworkflowLink[] = [];
  for (const parent of inputs) {
    for (const node of parent.context.nodes.filter(
      (node) =>
        node.type === "n8n-nodes-base.executeWorkflow" || isWorkflowTool(node),
    )) {
      const link: SubworkflowLink = {
        parentAnalysisKey: parent.analysisKey,
        caller: locationFor(node, "/parameters"),
        source: "unavailable",
        status: "unresolved",
        childAnalysisKey: null,
        childInputSha256: null,
        codes: [],
      };
      links.push(link);
      if (
        !(
          isWorkflowTool(node) ? workflowToolVersions : [1, 1.1, 1.2, 1.3, 1.4]
        ).includes(node.typeVersion)
      ) {
        link.codes = ["subworkflow_profile_unsupported"];
        continue;
      }
      const source = node.parameters.source ?? "database";
      let content: string | undefined;
      if (source === "parameter") {
        const inline = node.parameters.workflowJson;
        if (typeof inline === "string" && !inline.trimStart().startsWith("=")) {
          content = inline;
          link.source = "inline_definition";
        } else link.codes = ["subworkflow_inline_expression_unresolved"];
      } else if (source === "database") {
        const locator = node.parameters.workflowId;
        const reference = isObject(locator)
          ? locator.value
          : isWorkflowTool(node)
            ? undefined
            : locator;
        if (isSelfWorkflowReference(reference, parent.context)) {
          const hasActiveTrigger = parent.context.nodes.some(
            (candidate) =>
              !candidate.disabled &&
              candidate.type === "n8n-nodes-base.executeWorkflowTrigger",
          );
          link.source = "inline_definition";
          link.status = "cycle";
          link.childAnalysisKey = null;
          link.childInputSha256 = parent.inputSha256;
          link.codes = hasActiveTrigger
            ? [
                "subworkflow_self_reentry_static_only",
                "subworkflow_self_reentry_unverified",
              ]
            : ["subworkflow_self_trigger_missing"];
          continue;
        }
        if (
          typeof reference !== "string" ||
          !reference ||
          reference.startsWith("=")
        )
          link.codes = ["subworkflow_reference_dynamic_or_missing"];
        else {
          const matches =
            evidence?.subworkflows.filter(
              (child) =>
                child.parentInputSha256 === parent.inputSha256 &&
                child.callerNodeKey === node.key &&
                child.reference === reference,
            ) ?? [];
          if (matches.length === 1) {
            content = matches[0]!.content;
            link.source = "supplied_definition";
          } else
            link.codes = [
              matches.length
                ? "subworkflow_definition_ambiguous"
                : "subworkflow_definition_not_supplied",
            ];
        }
      } else link.codes = ["subworkflow_external_source_not_fetched"];
      if (content === undefined) continue;
      const childBytes = Buffer.from(content);
      const childHash = sha256(childBytes);
      link.childInputSha256 = childHash;
      if (parent.ancestors.includes(childHash)) {
        link.status = "cycle";
        link.codes = ["subworkflow_cycle_unresolved"];
        continue;
      }
      if (
        inputs.length >= assessmentLimits.children + 1 ||
        parent.depth >= assessmentLimits.depth
      ) {
        link.status = "limit";
        link.codes = ["subworkflow_analysis_limit"];
        continue;
      }
      let context: Context;
      try {
        context = createContext(childBytes);
      } catch {
        link.status = "invalid";
        link.codes = ["subworkflow_definition_invalid"];
        continue;
      }
      const analysisKey = sha256(
        Buffer.from(JSON.stringify([parent.analysisKey, node.key, childHash])),
      );
      inputs.push({
        bytes: childBytes,
        context,
        inputSha256: childHash,
        analysisKey,
        parentAnalysisKey: parent.analysisKey,
        caller: link.caller,
        depth: parent.depth + 1,
        ancestors: [...parent.ancestors, childHash],
      });
      link.status = "definition_analyzed";
      link.childAnalysisKey = analysisKey;
      link.codes = [
        "subworkflow_definition_static_only",
        "subworkflow_argument_and_return_flow_unresolved",
      ];
    }
  }
  return { inputs, links };
}

/** Node-scoped root assertions do not automatically describe nodes in another file. */
export function evidenceForInput(
  input: AssessmentInput,
  evidence: AssessmentEvidence | undefined,
): AssessmentEvidence | undefined {
  if (!evidence || input.depth === 0) return evidence;
  return {
    ...evidence,
    inputSha256: input.inputSha256,
    provenance: undefined,
    classifications: [],
    aiApprovals: [],
    declaredApprovalBindings: undefined,
    declaredApprovalAttempts: undefined,
    effectPolicies: evidence.effectPolicies ? [] : undefined,
    publicationReview:
      evidence.publicationReview?.inputSha256 === input.inputSha256
        ? evidence.publicationReview
        : undefined,
    runtime: evidence.runtime
      ? {
          ...evidence.runtime,
          credentialScopes: [],
          upstreamAuthentication: [],
        }
      : undefined,
    packages: evidence.packages.map((entry) => ({ ...entry, nodeKeys: [] })),
    policy: evidence.policy
      ? {
          ...evidence.policy,
          egress: [],
          exceptions: evidence.policy.exceptions.filter(
            (entry) => entry.inputSha256 === input.inputSha256,
          ),
        }
      : undefined,
  };
}

const fieldPointer = (name: string): string =>
  "/" + name.replace(/~/g, "~0").replace(/\//g, "~1");
const safeName = (name: string): boolean =>
  name.length > 0 &&
  name.length <= 256 &&
  !["__proto__", "prototype", "constructor"].includes(name);

/** Bounded definition-only dependencies; undefined means any input field. */
const inputFieldDependencies = (raw: unknown): Set<string> | undefined => {
  const dependencies = new Set<string>();
  let remaining = 512;
  const values: unknown[] = [raw];
  while (values.length) {
    const value = values.pop();
    if (--remaining < 0) return;
    if (Array.isArray(value)) {
      values.push(...value.slice(0, 513));
      if (value.length > 512) return;
      continue;
    }
    if (isObject(value)) {
      const parts = Object.values(value);
      if (parts.length > 512) return;
      values.push(...parts);
      continue;
    }
    if (typeof value !== "string" || !value.startsWith("=")) continue;
    if (value.length > 8192) return;
    const template = parameterTemplate(value);
    if (template.malformed || template.holes.length > 32) return;
    for (const hole of template.holes) {
      let program: unknown;
      try {
        program = parse(hole.expression.slice(2, -2), {
          ecmaVersion: "latest",
        });
      } catch {
        return;
      }
      if (
        !isObject(program) ||
        !Array.isArray(program.body) ||
        program.body.length !== 1 ||
        !isObject(program.body[0]) ||
        program.body[0].type !== "ExpressionStatement"
      )
        return;
      const pending: unknown[] = [program.body[0].expression];
      while (pending.length) {
        const part = pending.pop();
        if (!isObject(part)) continue;
        if (--remaining < 0) return;
        if (part.type === "MemberExpression") {
          let base = part;
          const names: (string | undefined)[] = [];
          while (
            base.type === "MemberExpression" &&
            isObject(base.property) &&
            isObject(base.object)
          ) {
            if (--remaining < 0) return;
            names.unshift(
              base.computed === true
                ? typeof base.property.value === "string" ||
                  typeof base.property.value === "number"
                  ? String(base.property.value)
                  : undefined
                : typeof base.property.name === "string"
                  ? base.property.name
                  : undefined,
            );
            if (base.computed === true) pending.push(base.property);
            base = base.object;
          }
          if (base.type === "Identifier" && base.name === "$json") {
            if (names[0] === undefined) return;
            dependencies.add(fieldPointer(names[0]));
            continue;
          }
        }
        if (
          part.type === "Identifier" &&
          ["$json", "$input", "$node", "$"].includes(String(part.name))
        )
          return;
        for (const [name, child] of Object.entries(part)) {
          if (
            (part.type === "MemberExpression" &&
              name === "property" &&
              part.computed !== true) ||
            (part.type === "Property" &&
              name === "key" &&
              part.computed !== true)
          )
            continue;
          if (Array.isArray(child)) pending.push(...child);
          else if (isObject(child)) pending.push(child);
        }
      }
    }
  }
  return dependencies;
};

// Compare bounded provenance/shape facts, excluding revision-dependent IDs
// and transform histories that grow on each symbolic reentry.
const bindingSourceKey = (
  value: AbstractValue | undefined,
): string | undefined => {
  let visits = 0;
  let limited = false;
  const facts = new Set<string>();
  const visit = (item: AbstractValue, path: string[] = [], depth = 0): void => {
    if (++visits > 512 || depth > 32) {
      limited = true;
      return;
    }
    const children = Object.entries(item.fields ?? {});
    for (const [name, field] of children)
      visit(field, [...path, name], depth + 1);
    if (item.representativeElement)
      visit(item.representativeElement, [...path, "[]"], depth + 1);
    for (const part of item.projectionAlternatives ?? [])
      visit(part, path, depth + 1);
    if (
      !children.length &&
      !item.representativeElement &&
      !item.projectionAlternatives?.length
    )
      facts.add(
        JSON.stringify([
          path,
          item.presence,
          [...item.sensitivityClasses].sort(),
          item.origins.map((origin) => JSON.stringify(origin)).sort(),
        ]),
      );
  };
  if (value) visit(value);
  return limited ? undefined : JSON.stringify([...facts].sort());
};

/** Calls use supplied, hash-bound definitions only; no workflow is executed. */
export function buildSubworkflowFlows(
  inputs: AssessmentInput[],
  links: SubworkflowLink[],
  annotationsFor: (input: AssessmentInput) => SourceAnnotation[],
): { getFlow(input: AssessmentInput): ValueFlow } {
  const flows = new Map<string, ValueFlow>();
  type BindingCell = {
    value?: AbstractValue;
    entry?: AbstractValue;
    selfPrepared?: boolean;
    generation?: number;
    immediate?: AbstractValue;
    revision: number;
    valueRevision: number;
    codes: string[];
  };
  const cells = new Map<string, BindingCell>();
  const dependencies = new Map<string, Set<string>>();
  const cellFor = (key: string): BindingCell => {
    let cell = cells.get(key);
    if (!cell) {
      cell = { revision: 0, valueRevision: 0, codes: [] };
      cells.set(key, cell);
    }
    return cell;
  };
  const readBinding = (
    key: string,
    immediate = false,
  ): AbstractValue | undefined => {
    const cell = cellFor(key),
      value = immediate ? cell.immediate : cell.value;
    return value && applyValueUncertainty(value, cell.codes);
  };
  const markBindingPartial = (key: string, code: string) => {
    const cell = cellFor(key);
    if (!cell.codes.includes(code)) {
      cell.codes.push(code);
      cell.revision++;
    }
  };
  const stateCells = (key: string): BindingCell[] => {
    const visited = new Set<string>();
    const visit = (current: string) => {
      if (visited.has(current)) return;
      visited.add(current);
      for (const child of dependencies.get(current) ?? []) visit(child);
    };
    visit(key);
    return [...visited].flatMap((id) =>
      cells.has(id) ? [cells.get(id)!] : [],
    );
  };
  const stateCodes = (key: string) => [
    ...new Set(stateCells(key).flatMap((cell) => cell.codes)),
  ];
  const preparing = new Set<string>();
  const selfPreparing = new Set<string>();
  const cyclicBindings = new Set<string>();
  const mappingFlows = new Map<string, Map<string, ValueFlow>>();
  const outputs = new Map<string, AbstractValue>();
  const active = new Set<string>();
  const invalidateDescendants = (root: string) => {
    const descendants = new Set<string>([root]);
    for (const input of inputs)
      if (input.parentAnalysisKey && descendants.has(input.parentAnalysisKey))
        descendants.add(input.analysisKey);
    descendants.delete(root);
    for (const id of descendants) {
      const cell = cellFor(id);
      cell.value = cell.entry = cell.immediate = undefined;
      cell.selfPrepared = false;
      cell.generation = (cell.generation ?? 0) + 1;
      cell.revision++;
      cell.valueRevision++;
      flows.delete(id);
      outputs.delete(id);
      mappingFlows.delete(id);
      for (const scope of mappingFlows.values()) scope.delete(id);
    }
  };
  const gap = (link: SubworkflowLink, code: string): void => {
    const summary = link.callSummary;
    if (summary && !summary.gaps.includes(code) && summary.gaps.length < 16)
      summary.gaps.push(code);
    if (!link.codes.includes(code) && link.codes.length < 8)
      link.codes.push(code);
  };
  const syncMappingBudget = (scope: Map<string, ValueFlow>) => {
    if (
      ![...scope.values()].some((flow) =>
        flow.diagnostics.some(
          (diagnostic) => diagnostic.code === "flow_budget_exceeded",
        ),
      )
    )
      return;
    const entry = [...mappingFlows].find(
      ([, candidate]) => candidate === scope,
    );
    if (!entry) return;
    const [childKey] = entry;
    const link = links.find(
      (candidate) => candidate.childAnalysisKey === childKey,
    );
    if (!link) return;
    const code = "subworkflow_argument_flow_budget_exceeded";
    gap(link, code);
    markBindingPartial(childKey, code);
  };
  // Shared by ordinary calls and same-file reentry: explicit mapper values
  // are evaluated at the caller and retain the same bounds and partial flags.
  const mapExplicitInput = (
    node: NormalizedNode,
    original: AbstractValue,
    mapper: unknown,
    resolveArgument: (raw: unknown, name: string) => AbstractValue,
    link: SubworkflowLink,
    initial: AbstractValue,
    removedFields: Set<string>,
    preTriggerPartialCodes: string[],
  ): { input: AbstractValue; exactExplicitFields: boolean } => {
    let input = initial;
    let exactExplicitFields = true;
    if (mapper !== undefined && node.typeVersion >= 1.2) {
      if (
        !isObject(mapper) ||
        (mapper.mappingMode !== undefined &&
          mapper.mappingMode !== "defineBelow") ||
        (mapper.value !== null &&
          mapper.value !== undefined &&
          !isObject(mapper.value))
      ) {
        gap(link, "subworkflow_argument_mapping_unresolved");
        exactExplicitFields = false;
        const raw = isObject(mapper) ? mapper.value : mapper;
        const possible = boundedArgumentSummary(
          node.key,
          isObject(raw) ? Object.values(raw) : [raw],
          (value) => resolveArgument(value, "unknown"),
          "subworkflow_argument_mapping_unresolved",
        );
        input = incompleteArgumentValue(
          unionValues([original, possible], node.key),
          "subworkflow_argument_mapping_unresolved",
        );
        if (
          possible.diagnosticCodes.includes(
            "subworkflow_argument_summary_limit",
          )
        )
          gap(link, "subworkflow_argument_summary_limit");
      } else {
        const removed = Array.isArray(mapper.schema)
          ? mapper.schema
              .filter(isObject)
              .filter(
                (field) =>
                  field.removed === true &&
                  typeof field.displayName === "string",
              )
              .map((field) => fieldPointer(String(field.displayName)))
          : [];
        removed.forEach((name) => removedFields.add(name));
        const entries = Object.entries(
          isObject(mapper.value) ? mapper.value : {},
        ).filter(([name]) => !removedFields.has(fieldPointer(name)));
        const fields: Record<string, AbstractValue> = Object.fromEntries(
          Object.entries(original.fields ?? {}).filter(
            ([name]) => !removedFields.has(name),
          ),
        );
        const remainder: AbstractValue[] = original.fieldsComplete
          ? []
          : [
              incompleteArgumentValue(
                original,
                "subworkflow_inherited_input_shape_unresolved",
              ),
            ];
        const overflow: unknown[] = [];
        for (const [index, [name, raw]] of entries.entries()) {
          if (index >= 128 || !safeName(name)) {
            overflow.push(raw);
            if (!safeName(name))
              gap(link, "subworkflow_argument_key_unresolved");
            continue;
          }
          fields[fieldPointer(name)] = resolveArgument(raw, name);
        }
        if (overflow.length) {
          gap(link, "subworkflow_binding_limit");
          exactExplicitFields = false;
          const summary = boundedArgumentSummary(
            node.key,
            overflow,
            (value) => resolveArgument(value, "overflow"),
            "subworkflow_binding_limit",
          );
          remainder.push(summary);
          if (
            summary.diagnosticCodes.includes(
              "subworkflow_argument_summary_limit",
            )
          )
            gap(link, "subworkflow_argument_summary_limit");
        }
        input = mappedValue(
          fields,
          node.key,
          remainder.length
            ? incompleteArgumentValue(
                unionValues(remainder, node.key),
                "subworkflow_argument_remainder_unresolved",
              )
            : undefined,
        );
        if (link.callSummary)
          link.callSummary.inputBindingCount = Math.min(128, entries.length);
        if (overflow.length)
          input = {
            ...partialValue(input, "subworkflow_binding_limit"),
            fieldsComplete: false,
          };
        if (removed.length && !original.fieldsComplete)
          gap(link, "subworkflow_removed_input_shape_unresolved");
        if (
          mapper.attemptToConvertTypes === true ||
          mapper.convertFieldsToString === true
        ) {
          gap(link, "subworkflow_type_conversion_unresolved");
          preTriggerPartialCodes.push("subworkflow_type_conversion_unresolved");
          input = partialValue(input, "subworkflow_type_conversion_unresolved");
        }
      }
    }
    return { input, exactExplicitFields };
  };
  const normalizeTriggerInput = (
    child: AssessmentInput,
    input: AbstractValue,
    node: NormalizedNode,
    flow: ValueFlow,
    original: AbstractValue,
    link: SubworkflowLink,
    removedFields: Set<string>,
    preTriggerPartialCodes: string[],
    exactExplicitFields: boolean,
  ): AbstractValue => {
    const triggers = child.context.nodes.filter(
      (candidate) => candidate.type === "n8n-nodes-base.executeWorkflowTrigger",
    );
    if (
      triggers.length !== 1 ||
      ![1, 1.1, 1.2, 1.3].includes(triggers[0]!.typeVersion)
    ) {
      gap(link, "subworkflow_trigger_contract_unresolved");
      input = partialValue(input, "subworkflow_trigger_contract_unresolved");
    } else {
      const trigger = triggers[0]!;
      const inputSource = trigger.parameters.inputSource ?? "passthrough";
      if (inputSource === "workflowInputs") {
        const declaration = trigger.parameters.workflowInputs;
        const values = isObject(declaration) ? declaration.values : undefined;
        if (
          (declaration !== undefined && !isObject(declaration)) ||
          (values !== undefined && !Array.isArray(values))
        ) {
          gap(link, "subworkflow_trigger_schema_unresolved");
          return partialValue(input, "subworkflow_trigger_schema_unresolved");
        }
        const schema = Array.isArray(values) ? values : [];
        const beforeTrigger = input;
        const fields: Record<string, AbstractValue> = {};
        const requested = (entry: unknown): AbstractValue => {
          if (
            !isObject(entry) ||
            typeof entry.name !== "string" ||
            !safeName(entry.name)
          ) {
            gap(link, "subworkflow_trigger_schema_unresolved");
            return incompleteArgumentValue(
              beforeTrigger,
              "subworkflow_trigger_schema_unresolved",
            );
          }
          const name = fieldPointer(entry.name);
          const bound = beforeTrigger.fields?.[name];
          const value = removedFields.has(name)
            ? flow.resolve(node.key, null)
            : bound
              ? applyValueUncertainty(bound, preTriggerPartialCodes)
              : beforeTrigger.fieldsComplete
                ? flow.resolve(node.key, null)
                : (() => {
                    const inherited = applyValueUncertainty(
                      flow.selectValue(node.key, original, [entry.name]),
                      preTriggerPartialCodes,
                    );
                    return exactExplicitFields
                      ? inherited
                      : incompleteArgumentValue(
                          unionValues([inherited, beforeTrigger], node.key),
                          "subworkflow_missing_argument_unresolved",
                        );
                  })();
          return { ...value, guards: [] };
        };
        const overflow: AbstractValue[] = [];
        for (const [index, entry] of schema.entries()) {
          const value = requested(entry);
          if (
            index < 128 &&
            isObject(entry) &&
            typeof entry.name === "string" &&
            safeName(entry.name)
          )
            fields[fieldPointer(entry.name)] = value;
          else overflow.push(value);
        }
        let remainder: AbstractValue | undefined;
        if (overflow.length) {
          gap(link, "subworkflow_binding_limit");
          remainder = boundedArgumentSummary(
            trigger.key,
            overflow,
            (value) => value,
            "subworkflow_binding_limit",
          );
          if (
            remainder.diagnosticCodes.includes(
              "subworkflow_argument_summary_limit",
            )
          )
            gap(link, "subworkflow_argument_summary_limit");
        }
        input = mappedValue(fields, trigger.key, remainder);
        if (overflow.length)
          input = {
            ...partialValue(input, "subworkflow_binding_limit"),
            fieldsComplete: false,
          };
      } else if (inputSource !== "passthrough") {
        gap(link, "subworkflow_trigger_schema_unresolved");
        input = partialValue(input, "subworkflow_trigger_schema_unresolved");
      }
    }
    return input;
  };
  const mapCallArguments = (
    parent: AssessmentInput,
    node: NormalizedNode,
    flow: ValueFlow,
    link: SubworkflowLink,
  ) => {
    const toolCall = isWorkflowTool(node);
    const mapperSchema = isObject(node.parameters.workflowInputs)
      ? node.parameters.workflowInputs.schema
      : undefined;
    const toolSchemaActive =
      Array.isArray(mapperSchema) && mapperSchema.length > 0;
    const modelQuery = modelGeneratedValue(
      node.key,
      "/query",
      parent.analysisKey,
    );
    const original = toolCall
      ? toolSchemaActive
        ? mappedValue({ "/query": modelQuery }, node.key)
        : { ...modelQuery, fullObject: true, fieldsComplete: false }
      : flow.resolveExpression(node.key, "$json");
    const mode = toolCall ? "tool_query" : (node.parameters.mode ?? "once");
    let input = original;
    const removedFields = new Set<string>();
    let exactExplicitFields = true;
    const preTriggerPartialCodes: string[] = [];
    if (toolCall) {
      gap(link, "workflow_tool_conditional_callsite_not_invocation");
      const direct = parent.context.unsupportedEdges.filter(
        (edge) => edge.from === node.key && edge.channel === "ai_tool",
      );
      const consumers = new Set(
        direct.flatMap((edge) => {
          const next = parent.context.nodeByKey.get(edge.to);
          if (next?.type === "@n8n/n8n-nodes-langchain.chatHitlTool")
            return parent.context.unsupportedEdges
              .filter(
                (child) =>
                  child.from === next.key && child.channel === "ai_tool",
              )
              .map((child) => child.to);
          return [edge.to];
        }),
      );
      if (
        [...consumers].some((key) => {
          const consumer = parent.context.nodeByKey.get(key);
          return (
            !consumer ||
            consumer.disabled ||
            consumer.type !== "@n8n/n8n-nodes-langchain.agent" ||
            consumer.typeVersion !== 2.2
          );
        })
      )
        gap(link, "workflow_tool_agent_contract_unreviewed");
      if (
        direct.some((edge) => {
          const barrier = parent.context.nodeByKey.get(edge.to);
          return (
            barrier?.type === "@n8n/n8n-nodes-langchain.chatHitlTool" &&
            (barrier.disabled || barrier.typeVersion !== 1.3)
          );
        })
      )
        gap(link, "workflow_tool_typed_route_unreviewed");
      if (consumers.size !== 1)
        gap(
          link,
          consumers.size
            ? "workflow_tool_shared_agent_context_unresolved"
            : "workflow_tool_consumer_missing",
        );
      if (
        mapperSchema !== undefined &&
        mapperSchema !== null &&
        !Array.isArray(mapperSchema)
      ) {
        gap(link, "workflow_tool_schema_enablement_unresolved");
        preTriggerPartialCodes.push(
          "workflow_tool_schema_enablement_unresolved",
        );
        input = partialValue(
          input,
          "workflow_tool_schema_enablement_unresolved",
        );
      }
    }
    // Pinned ToolWorkflow uses workflowInputs.value only when its schema is nonempty.
    const mapper =
      toolCall && !toolSchemaActive
        ? undefined
        : node.parameters.workflowInputs;
    const resolveArgument = (raw: unknown, name: string): AbstractValue => {
      const value = flow.resolve(node.key, raw);
      if (toolCall && typeof raw === "string" && containsFromAi(raw)) {
        gap(link, "workflow_tool_model_argument_unverified");
        return partialValue(
          unionValues(
            [
              value,
              modelGeneratedValue(
                node.key,
                "/parameters/workflowInputs/value" + fieldPointer(name),
                parent.analysisKey,
              ),
            ],
            node.key,
          ),
          "workflow_tool_model_argument_unverified",
        );
      }
      return value;
    };
    const mapped = mapExplicitInput(
      node,
      original,
      mapper,
      resolveArgument,
      link,
      input,
      removedFields,
      preTriggerPartialCodes,
    );
    input = mapped.input;
    exactExplicitFields &&= mapped.exactExplicitFields;
    if (
      toolCall &&
      isObject(node.parameters.fields) &&
      Array.isArray(node.parameters.fields.values) &&
      node.parameters.fields.values.length
    ) {
      exactExplicitFields = false;
      const rawValues = node.parameters.fields.values.flatMap((entry) =>
        isObject(entry)
          ? Object.entries(entry)
              .filter(([key]) => key !== "name" && key !== "type")
              .map(([, raw]) => raw)
          : [],
      );
      const possible = boundedArgumentSummary(
        node.key,
        rawValues,
        (value) => resolveArgument(value, "legacy"),
        "workflow_tool_legacy_fields_mapping_unresolved",
      );
      gap(link, "workflow_tool_legacy_fields_mapping_unresolved");
      input = incompleteArgumentValue(
        unionValues([input, possible], node.key),
        "workflow_tool_legacy_fields_mapping_unresolved",
      );
      if (
        possible.diagnosticCodes.includes("subworkflow_argument_summary_limit")
      )
        gap(link, "subworkflow_argument_summary_limit");
      if (node.parameters.fields.values.length > 128)
        gap(link, "subworkflow_binding_limit");
    }
    if (!toolCall && mode !== "once" && mode !== "each") {
      gap(link, "subworkflow_item_mode_unresolved");
      preTriggerPartialCodes.push("subworkflow_item_mode_unresolved");
      input = partialValue(input, "subworkflow_item_mode_unresolved");
    }
    return {
      input,
      original,
      removedFields,
      preTriggerPartialCodes,
      exactExplicitFields,
    };
  };
  const prepare = (
    parent: AssessmentInput,
    node: NormalizedNode,
    child: AssessmentInput,
    link: SubworkflowLink,
  ): AbstractValue => {
    const cached = readBinding(child.analysisKey);
    if (cached) return cached;
    if (preparing.has(child.analysisKey)) {
      cyclicBindings.add(child.analysisKey);
      gap(link, "subworkflow_argument_cycle_unresolved");
      return incompleteArgumentValue(
        mappedValue({}, node.key),
        "subworkflow_argument_cycle_unresolved",
      );
    }
    preparing.add(child.analysisKey);
    const generation = cellFor(child.analysisKey).generation ?? 0;
    try {
      // A call has one bounded mapping budget, independent of ordinary sinks and
      // other calls. Keep lazy materialization after ordinary sink inspection.
      const scope = new Map<string, ValueFlow>();
      mappingFlows.set(child.analysisKey, scope);
      const flow = getFlow(parent, scope);
      const toolCall = isWorkflowTool(node);
      const mode = toolCall ? "tool_query" : (node.parameters.mode ?? "once");
      const wait = toolCall
        ? true
        : isObject(node.parameters.options)
          ? (node.parameters.options.waitForSubWorkflow ?? true)
          : node.parameters.options === undefined
            ? true
            : "unknown";
      link.callSummary = {
        schemaVersion: "1.0.0",
        contextKey: child.analysisKey,
        mode:
          mode === "once"
            ? "all_items"
            : mode === "each"
              ? "each_item"
              : "unknown",
        waitsForCompletion: typeof wait === "boolean" ? wait : "unknown",
        inputBindingCount: 0,
        returnStatus: "unresolved",
        effectFindingCount: 0,
        evidenceLevel: "static_possible",
        gaps: [],
      };
      link.codes = link.codes.filter(
        (code) => code !== "subworkflow_argument_and_return_flow_unresolved",
      );
      const bound = mapCallArguments(parent, node, flow, link);
      let input = bound.input;
      const {
        original,
        removedFields,
        preTriggerPartialCodes,
        exactExplicitFields,
      } = bound;
      cellFor(child.analysisKey).immediate = input;
      cellFor(child.analysisKey).revision++;
      cellFor(child.analysisKey).valueRevision++;
      input = normalizeTriggerInput(
        child,
        input,
        node,
        flow,
        original,
        link,
        removedFields,
        preTriggerPartialCodes,
        exactExplicitFields,
      );
      const mappingDiagnostics = [...scope.values()].flatMap(
        (mappingFlow) => mappingFlow.diagnostics,
      );
      for (const diagnostic of mappingDiagnostics) {
        const parentDiagnostics = getFlow(parent).diagnostics;
        if (
          parentDiagnostics.length < 256 &&
          !parentDiagnostics.some(
            (existing) =>
              existing.nodeKey === diagnostic.nodeKey &&
              existing.code === diagnostic.code,
          )
        )
          parentDiagnostics.push(diagnostic);
      }
      if (
        mappingDiagnostics.some(
          (diagnostic) => diagnostic.code === "flow_budget_exceeded",
        )
      ) {
        gap(link, "subworkflow_argument_flow_budget_exceeded");
        markBindingPartial(
          child.analysisKey,
          "subworkflow_argument_flow_budget_exceeded",
        );
      }
      if (cyclicBindings.has(child.analysisKey)) {
        gap(link, "subworkflow_argument_cycle_unresolved");
        markBindingPartial(
          child.analysisKey,
          "subworkflow_argument_cycle_unresolved",
        );
      }
      const cell = cellFor(child.analysisKey);
      // Resolving the caller can finish a self binding and invalidate this
      // temporary preparation. Recompute against its finalized input.
      if ((cell.generation ?? 0) !== generation) {
        preparing.delete(child.analysisKey);
        return prepare(parent, node, child, link);
      }
      cell.value = rebindCall(input, child.analysisKey);
      cell.entry = cell.value;
      cell.selfPrepared = false;
      cell.revision++;
      cell.valueRevision++;
      return readBinding(child.analysisKey)!;
    } finally {
      preparing.delete(child.analysisKey);
    }
  };
  const outputFor = (
    parent: AssessmentInput,
    nodeKey: string,
  ): AbstractValue | undefined => {
    const link = links.find(
      (item) =>
        item.parentAnalysisKey === parent.analysisKey &&
        item.caller.nodeKey === nodeKey,
    );
    const child = inputs.find(
      (item) => item.analysisKey === link?.childAnalysisKey,
    );
    const node = parent.context.nodeByKey.get(nodeKey);
    if (!link || !child || !node) return;
    const used = dependencies.get(parent.analysisKey) ?? new Set<string>();
    used.add(child.analysisKey);
    dependencies.set(parent.analysisKey, used);
    const cached = outputs.get(child.analysisKey);
    if (cached)
      return applyValueUncertainty(cached, stateCodes(child.analysisKey));
    // Do not cache a child flow from an in-progress, incomplete argument binding.
    if (preparing.has(child.analysisKey))
      return prepare(parent, node, child, link);
    const input = prepare(parent, node, child, link);
    if (active.has(child.analysisKey)) {
      gap(link, "subworkflow_cycle_unresolved");
      return partialValue(input, "subworkflow_cycle_unresolved");
    }
    active.add(child.analysisKey);
    try {
      const childFlow = getFlow(child);
      if (link.callSummary!.waitsForCompletion === false) {
        link.callSummary!.returnStatus = "detached";
        // Pinned ExecuteWorkflow returns its input immediately when wait=false.
        const value = rebindCall(
          readBinding(child.analysisKey, true) ?? input,
          parent.analysisKey,
        );
        outputs.set(child.analysisKey, value);
        return applyValueUncertainty(value, stateCodes(child.analysisKey));
      }
      const reachable = new Set(
        child.context.nodes
          .filter(
            (candidate) =>
              candidate.type === "n8n-nodes-base.executeWorkflowTrigger",
          )
          .map((candidate) => candidate.key),
      );
      for (
        let iteration = 0;
        iteration < child.context.nodes.length;
        iteration++
      ) {
        const size = reachable.size;
        for (const edge of child.context.edges)
          if (reachable.has(edge.from)) reachable.add(edge.to);
        if (size === reachable.size) break;
      }
      const terminals = child.context.nodes.filter(
        (candidate) =>
          reachable.has(candidate.key) &&
          !child.context.edges.some((edge) => edge.from === candidate.key),
      );
      const candidates = terminals
        .slice(0, 64)
        .map((terminal) => childFlow.output(terminal.key, ""));
      if (terminals.length > 64) {
        gap(link, "subworkflow_terminal_limit");
        const tail = terminals
          .slice(64)
          .map((terminal) => childFlow.output(terminal.key, ""));
        candidates.push(
          boundedArgumentSummary(
            nodeKey,
            tail,
            (value) => value,
            "subworkflow_return_summary_unresolved",
          ),
        );
      }
      // A bounded join must not spend its origin slots on public decoration before a known candidate.
      const rank = (value: AbstractValue) =>
        value.sensitivityClasses.includes("secret_candidate")
          ? 2
          : value.sensitivityClasses.includes("pii_candidate")
            ? 1
            : 0;
      candidates.sort((left, right) => rank(right) - rank(left));
      let value = candidates.length
        ? unionValues(candidates, nodeKey)
        : partialValue(input, "subworkflow_return_unresolved");
      if (
        terminals.length !== 1 ||
        terminals.some((terminal) => terminal.disabled) ||
        link.callSummary!.waitsForCompletion !== true ||
        child.context.unsupportedEdges.length
      ) {
        gap(link, "subworkflow_terminal_semantics_unresolved");
        value = partialValue(
          link.callSummary!.waitsForCompletion === "unknown"
            ? unionValues(
                [value, readBinding(child.analysisKey, true) ?? input],
                nodeKey,
              )
            : value,
          "subworkflow_terminal_semantics_unresolved",
        );
      } else if (!isWorkflowTool(node))
        link.callSummary!.returnStatus = "connected";
      if (isWorkflowTool(node)) {
        gap(link, "workflow_tool_result_representation_unresolved");
        value = partialValue(
          value,
          "workflow_tool_result_representation_unresolved",
        );
      }
      value = rebindCall(value, child.analysisKey);
      outputs.set(child.analysisKey, value);
      return applyValueUncertainty(value, stateCodes(child.analysisKey));
    } finally {
      active.delete(child.analysisKey);
    }
  };
  const getFlow = (
    input: AssessmentInput,
    scope: Map<string, ValueFlow> = flows,
  ): ValueFlow => {
    let binding = readBinding(input.analysisKey);
    if (input.parentAnalysisKey && !binding) {
      const parent = inputs.find(
        (candidate) => candidate.analysisKey === input.parentAnalysisKey,
      )!;
      const link = links.find(
        (candidate) => candidate.childAnalysisKey === input.analysisKey,
      )!;
      const node = parent.context.nodeByKey.get(input.caller!.nodeKey!)!;
      binding = prepare(parent, node, input, link);
    }
    const cached = scope.get(input.analysisKey);
    if (cached) return cached;
    const selfLinks = links.filter(
      (item) =>
        item.parentAnalysisKey === input.analysisKey &&
        item.codes.includes("subworkflow_self_reentry_static_only") &&
        !input.context.nodeByKey.get(item.caller.nodeKey ?? "")?.disabled,
    );
    const flow = buildValueFlow(input.context, {
      sourceAnnotations: annotationsFor(input),
      callContext: input.analysisKey,
      inputBindingState: {
        revision: () =>
          stateCells(input.analysisKey).reduce(
            (revision, cell) => revision + cell.revision,
            0,
          ),
        valueRevision: () =>
          stateCells(input.analysisKey).reduce(
            (revision, cell) => revision + cell.valueRevision,
            0,
          ),
        get: (key) => {
          if (
            input.context.nodeByKey.get(key)?.type !==
            "n8n-nodes-base.executeWorkflowTrigger"
          )
            return undefined;
          const cell = cellFor(input.analysisKey);
          if (
            input.parentAnalysisKey &&
            !cell.value &&
            !preparing.has(input.analysisKey)
          ) {
            const parent = inputs.find(
              (candidate) => candidate.analysisKey === input.parentAnalysisKey,
            )!;
            const link = links.find(
              (candidate) => candidate.childAnalysisKey === input.analysisKey,
            )!;
            prepare(
              parent,
              parent.context.nodeByKey.get(input.caller!.nodeKey!)!,
              input,
              link,
            );
          }
          if (
            !cell.selfPrepared &&
            selfLinks.length &&
            !selfPreparing.has(input.analysisKey)
          ) {
            selfPreparing.add(input.analysisKey);
            try {
              let settled = false;
              for (let round = 0; round < 4; round++) {
                const prior = bindingSourceKey(cell.value ?? cell.entry);
                const callerInputs = selfLinks.flatMap((link) => {
                  // Each call has its own bounded analyzer. An earlier mapping
                  // cannot consume later calls' or ordinary sinks' budgets.
                  const selfScope = new Map<string, ValueFlow>();
                  const callerFlow = getFlow(input, selfScope);
                  const caller = input.context.nodeByKey.get(
                    link.caller.nodeKey ?? "",
                  );
                  if (!caller) return [];
                  const mapped = mapCallArguments(
                    input,
                    caller,
                    callerFlow,
                    link,
                  );
                  const normalized = normalizeTriggerInput(
                    input,
                    mapped.input,
                    caller,
                    callerFlow,
                    mapped.original,
                    link,
                    mapped.removedFields,
                    mapped.preTriggerPartialCodes,
                    mapped.exactExplicitFields,
                  );
                  for (const diagnostic of [...selfScope.values()].flatMap(
                    (mapping) => mapping.diagnostics,
                  )) {
                    if (
                      flow.diagnostics.length < 256 &&
                      !flow.diagnostics.some(
                        (existing) =>
                          existing.nodeKey === diagnostic.nodeKey &&
                          existing.code === diagnostic.code,
                      )
                    )
                      flow.diagnostics.push(diagnostic);
                  }
                  if (
                    [...selfScope.values()].some((mapping) =>
                      mapping.diagnostics.some(
                        (diagnostic) =>
                          diagnostic.code === "flow_budget_exceeded",
                      ),
                    )
                  ) {
                    const code = "subworkflow_argument_flow_budget_exceeded";
                    gap(link, code);
                    markBindingPartial(input.analysisKey, code);
                  }
                  return [normalized];
                });
                const possible = [
                  ...(cell.entry ? [cell.entry] : []),
                  ...callerInputs,
                ];
                const combined = possible.length
                  ? unionValues(possible, key)
                  : mappedValue({}, key);
                cell.value = rebindCall(
                  // Future recursive values cannot prove constants/guards.
                  // Explicit mapper/Trigger field sets remain static shapes.
                  applyValueUncertainty(
                    combined,
                    [
                      "subworkflow_self_reentry_unverified",
                      ...(!cell.entry
                        ? ["subworkflow_argument_context_unresolved"]
                        : []),
                    ],
                    true,
                  ),
                  input.analysisKey,
                );
                cell.revision++;
                cell.valueRevision++;
                invalidateDescendants(input.analysisKey);
                if (
                  prior !== undefined &&
                  prior === bindingSourceKey(cell.value)
                ) {
                  settled = true;
                  break;
                }
              }
              if (!settled && cell.value) {
                // Preserve confirmed fields while closing possible named
                // input dependencies beyond the bounded transfer rounds.
                const names = new Set<string>();
                const pending = [cell.value];
                let visits = 0;
                while (pending.length && visits++ < 512) {
                  const value = pending.pop()!;
                  for (const name of Object.keys(value.fields ?? {}))
                    if (names.size < 128) names.add(name);
                  pending.push(...(value.projectionAlternatives ?? []));
                }
                const projection = getFlow(input, new Map<string, ValueFlow>());
                const fields: Record<string, AbstractValue> =
                  Object.create(null);
                for (const name of names)
                  fields[name] = projection.selectValue(key, cell.value, [
                    name.slice(1).replace(/~1/g, "/").replace(/~0/g, "~"),
                  ]);
                const dependencies = new Map(
                  [...names].map((name) => [name, new Set([name])]),
                );
                const dependencyContext =
                  "self_input_dependencies:" + input.analysisKey;
                const symbolicFields = Object.fromEntries(
                  [...names].map((name) => [
                    name,
                    {
                      ...incompleteArgumentValue(
                        unionValues([], key),
                        "subworkflow_self_reentry_unverified",
                      ),
                      origins: [
                        {
                          kind: "subworkflow" as const,
                          contextId: dependencyContext,
                          nodeKey: key,
                          fieldPath: name,
                          includesDescendants: true as const,
                          descendantPath: [],
                        },
                      ],
                      valueId: sha256(Buffer.from(dependencyContext + name)),
                      fullObject: true,
                    },
                  ]),
                );
                const symbolicInput = mappedValue(symbolicFields, key);
                const symbolicBindings = new Map(
                  input.context.nodes
                    .filter(
                      (node) =>
                        node.type === "n8n-nodes-base.executeWorkflowTrigger",
                    )
                    .map((node) => [node.key, symbolicInput]),
                );
                for (const link of selfLinks) {
                  const caller = input.context.nodeByKey.get(
                    link.caller.nodeKey ?? "",
                  );
                  if (!caller || !isObject(caller.parameters.workflowInputs))
                    continue;
                  const mapper = caller.parameters.workflowInputs;
                  if (
                    isWorkflowTool(caller) &&
                    (!Array.isArray(mapper.schema) || !mapper.schema.length)
                  )
                    continue;
                  if (!isObject(mapper.value)) continue;
                  const removed = new Set(
                    Array.isArray(mapper.schema)
                      ? mapper.schema
                          .filter(isObject)
                          .filter(
                            (entry) =>
                              entry.removed === true &&
                              typeof entry.displayName === "string",
                          )
                          .map((entry) =>
                            fieldPointer(String(entry.displayName)),
                          )
                      : [],
                  );
                  const entries = Object.entries(mapper.value).filter(
                    ([name]) =>
                      names.has(fieldPointer(name)) &&
                      !removed.has(fieldPointer(name)),
                  );
                  // Resolve through the caller's real predecessor graph using
                  // symbolic Trigger fields, rather than assuming $json names
                  // still denote the same Trigger fields after Set/Code nodes.
                  const dependencyFlow = buildValueFlow(input.context, {
                    inputBindings: symbolicBindings,
                  });
                  for (const [name, raw] of entries.slice(0, 128)) {
                    const field = fieldPointer(name);
                    const direct = inputFieldDependencies(raw);
                    const resolved = dependencyFlow.resolve(caller.key, raw, {
                      fieldName: name,
                    });
                    const limited = resolved.diagnosticCodes.some(
                      (code) =>
                        /budget|limit|unsupported|unresolved/.test(code) &&
                        code !== "subworkflow_self_reentry_unverified",
                    );
                    const inferred = resolved.origins
                      .filter(
                        (origin) => origin.contextId === dependencyContext,
                      )
                      .map((origin) => origin.fieldPath);
                    for (const dependency of direct === undefined || limited
                      ? names
                      : inferred)
                      dependencies.get(field)!.add(dependency);
                  }
                  if (
                    dependencyFlow.diagnostics.some(
                      (diagnostic) =>
                        diagnostic.code === "flow_budget_exceeded",
                    )
                  ) {
                    gap(link, "subworkflow_argument_flow_budget_exceeded");
                    markBindingPartial(
                      input.analysisKey,
                      "subworkflow_argument_flow_budget_exceeded",
                    );
                  }
                }
                const widened: Record<string, AbstractValue> =
                  Object.create(null);
                for (const name of names) {
                  let work = 0;
                  const seen = new Set<string>();
                  const queue = [name];
                  while (queue.length && work++ < 16384) {
                    const next = queue.pop()!;
                    if (seen.has(next)) continue;
                    seen.add(next);
                    queue.push(...(dependencies.get(next) ?? []));
                  }
                  const sources = queue.length
                    ? Object.values(fields)
                    : [...seen].flatMap((part) =>
                        fields[part] ? [fields[part]!] : [],
                      );
                  widened[name] =
                    seen.size > 1 || queue.length
                      ? incompleteArgumentValue(
                          unionValues(sources, key),
                          "subworkflow_self_reentry_unverified",
                        )
                      : applyValueUncertainty(
                          fields[name]!,
                          ["subworkflow_self_reentry_unverified"],
                          true,
                        );
                }
                cell.value = rebindCall(
                  applyValueUncertainty(
                    {
                      ...cell.value,
                      fields: { ...cell.value.fields, ...widened },
                      valueId: sha256(
                        Buffer.from(
                          JSON.stringify([
                            "self_input_dependencies",
                            cell.value.valueId,
                            Object.entries(widened).map(([name, value]) => [
                              name,
                              value.valueId,
                            ]),
                          ]),
                        ),
                      ),
                    },
                    ["subworkflow_self_reentry_unverified"],
                    true,
                  ),
                  input.analysisKey,
                );
                if (
                  projection.diagnostics.some(
                    (diagnostic) => diagnostic.code === "flow_budget_exceeded",
                  )
                ) {
                  for (const link of selfLinks)
                    gap(link, "subworkflow_argument_flow_budget_exceeded");
                  markBindingPartial(
                    input.analysisKey,
                    "subworkflow_argument_flow_budget_exceeded",
                  );
                }
              }
              cell.selfPrepared = true;
              if (!cell.codes.includes("subworkflow_self_reentry_unverified"))
                cell.codes.push("subworkflow_self_reentry_unverified");
              cell.revision++;
              cell.valueRevision++;
              invalidateDescendants(input.analysisKey);
            } finally {
              selfPreparing.delete(input.analysisKey);
            }
          }
          return cell.value;
        },
        diagnosticCodes: () => [...cellFor(input.analysisKey).codes],
        subworkflowDiagnosticCodes: (nodeKey) => {
          const link = links.find(
            (item) =>
              item.parentAnalysisKey === input.analysisKey &&
              item.caller.nodeKey === nodeKey,
          );
          return link?.childAnalysisKey
            ? stateCodes(link.childAnalysisKey)
            : [];
        },
      },
      resolveForeignOrigin: (origin, path) => {
        const owner = inputs.find(
          (candidate) => candidate.analysisKey === origin.contextId,
        );
        if (!owner || owner.analysisKey === input.analysisKey) return;
        const projectionScope =
          scope === flows
            ? (mappingFlows.get(input.analysisKey) ?? scope)
            : scope;
        const projected = getFlow(owner, projectionScope).projectOrigin(
          origin,
          path,
        );
        syncMappingBudget(projectionScope);
        return projected;
      },
      resolveSubworkflowOutput: (nodeKey) => outputFor(input, nodeKey),
    });
    scope.set(input.analysisKey, flow);
    return flow;
  };
  return { getFlow };
}
