import type { AssessmentEvidence } from "../assessment/assessment-evidence.js";
import type { NormalizedNode } from "../workflow/n8n.js";
import {
  isObject,
  safeLocation,
  type Context,
} from "../workflow/static-context.js";
import type { ValueFlow } from "../workflow/value-flow.js";
import { buildValueFlow } from "../workflow/value-flow.js";
import { transferExtentOf } from "../workflow/semantic-contract.js";
import {
  compareDeclaredApproval,
  type ApprovalAnalysisContext,
} from "../workflow/approval-binding.js";
import {
  buildExecutionEffectGraph,
  reaches,
  reviewedApprovalBarrier,
  attemptVaryingKey,
  httpEffectParameterState,
} from "../workflow/execution-effects.js";
import {
  locationFor,
  stableId,
  type RuleResult,
  type Finding,
} from "../contracts/static-contract.js";

const ai = "@n8n/n8n-nodes-langchain.";
function rule(ruleId: string): RuleResult {
  return {
    ruleId,
    category: "code_execution",
    profileVersion: "1.0.0",
    coverage: [],
    findings: [],
    diagnostics: [],
  };
}
class Scope {
  findings = new Set<string>();
  diagnostics = new Set<string>();
  constructor(
    readonly result: RuleResult,
    readonly node: NormalizedNode,
    readonly context: Context,
    readonly relatedNodes: NormalizedNode[] = [],
  ) {}
  diagnostic(code: string) {
    const location = locationFor(this.node, "/parameters"),
      id = stableId(this.result.ruleId, location, code);
    if (!this.result.diagnostics.some((d) => d.id === id))
      this.result.diagnostics.push({ id, code, location });
    this.diagnostics.add(id);
  }
  finding(
    code: string,
    pointer = "/parameters",
    severity: Finding["severity"] = "medium",
    sourceNodes: NormalizedNode[] = [],
    extra: string[] = [],
  ) {
    const location = safeLocation(this.context, this.node.pointer + pointer),
      id = stableId(this.result.ruleId, location, code);
    const touchesDisabled =
      this.node.disabled ||
      [...this.relatedNodes, ...sourceNodes].some((node) => node.disabled);
    const existing = this.result.findings.find((f) => f.id === id);
    if (existing) {
      if (
        touchesDisabled &&
        !existing.assumptions.includes("node_disabled_in_file")
      )
        existing.assumptions.push("node_disabled_in_file");
    } else
      this.result.findings.push({
        id,
        ruleId: this.result.ruleId,
        category: this.result.category,
        severity,
        claim: severity === "info" ? "configuration" : "candidate",
        location,
        evidence: [
          { code, location },
          ...extra.map((code) => ({ code, location })),
          ...sourceNodes.slice(0, 8).map((node) => ({
            code: "declared_value_origin",
            location: locationFor(node),
          })),
        ],
        assumptions: [
          "static_definition_only",
          "execution_not_observed",
          "runtime_authorization_unverified",
          ...(touchesDisabled ? ["node_disabled_in_file"] : []),
        ],
        remediation: {
          code: "review_effect_scope_and_policy",
          checks: [
            "verify_exact_arguments_and_subject",
            "verify_error_and_retry_behavior",
            "rescan_changed_file",
          ],
        },
      });
    this.findings.add(id);
  }
  finish() {
    this.result.coverage.push({
      location: locationFor(this.node),
      status: this.diagnostics.size ? "partial" : "checked",
      findingIds: [...this.findings],
      diagnosticIds: [...this.diagnostics],
    });
  }
}
function finalize(result: RuleResult) {
  if (result.findings.length > 240 || result.diagnostics.length > 240) {
    result.findings = result.findings.slice(0, 240);
    result.diagnostics = result.diagnostics.slice(0, 240);
    const location = { nodeKey: null, pointer: "" },
      code = "effect_result_budget_exceeded",
      id = stableId(result.ruleId, location, code);
    result.diagnostics.push({ id, code, location });
    const f = new Set(result.findings.map((f) => f.id)),
      d = new Set(result.diagnostics.map((d) => d.id));
    for (const c of result.coverage) {
      c.findingIds = c.findingIds.filter((id) => f.has(id));
      c.diagnosticIds = c.diagnosticIds.filter((id) => d.has(id));
      c.diagnosticIds.push(id);
      c.status = "partial";
    }
  }
  if (!result.coverage.length)
    result.coverage.push({
      location: { nodeKey: null, pointer: "" },
      status: "not_applicable",
      findingIds: [],
      diagnosticIds: [],
    });
  return result;
}

/** Argument effects and path-specific approval configuration, never actual tool execution. */
export function analyzeToolEffects(
  context: Context,
  flow: ValueFlow = buildValueFlow(context),
  evidence?: AssessmentEvidence,
  analysisContext: ApprovalAnalysisContext = {},
): RuleResult[] {
  const result = rule("N8N_TOOL_EFFECT_ARGUMENTS"),
    graph = buildExecutionEffectGraph(context, flow);
  result.profileVersion = "1.1.0";
  const associatedAttempts = new Set<string>();
  const typed = context.unsupportedEdges.filter((e) => e.channel === "ai_tool");
  for (const effect of graph.effects) {
    const tool = effect.node;
    if (!typed.some((e) => e.from === tool.key)) continue;
    const routes: { agent: NormalizedNode; barrier?: NormalizedNode }[] = [];
    for (const edge of typed.filter((e) => e.from === tool.key)) {
      const to = context.nodeByKey.get(edge.to);
      if (!to) continue;
      if ([ai + "agent", ai + "agentTool"].includes(to.type))
        routes.push({ agent: to });
      else
        for (const parent of typed.filter((e) => e.from === to.key)) {
          const agent = context.nodeByKey.get(parent.to);
          if (agent && [ai + "agent", ai + "agentTool"].includes(agent.type))
            routes.push({ agent, barrier: to });
        }
    }
    const scope = new Scope(
      result,
      tool,
      context,
      routes.flatMap((route) =>
        route.barrier ? [route.agent, route.barrier] : [route.agent],
      ),
    );
    effect.gaps.forEach((code) => scope.diagnostic(code));
    for (const arg of effect.arguments) {
      if (arg.originKind === "model_generated")
        scope.finding(
          `ai_generated_${arg.role}_effect`,
          arg.pointer,
          effect.kind === "read" && arg.role === "payload" ? "info" : "medium",
          [],
          [
            "model_influence_possible_not_proven",
            "schema_type_is_not_security_validation",
          ],
        );
      else if (arg.originKind === "workflow_value")
        scope.finding(
          "ai_workflow_argument_effect",
          arg.pointer,
          "info",
          [
            ...new Set([
              ...arg.value.origins.map((o) => o.nodeKey),
              ...arg.value.paths.flat(),
            ]),
          ]
            .map((key) => context.nodeByKey.get(key))
            .filter((n): n is NormalizedNode => !!n),
        );
      if (arg.value.status !== "resolved")
        scope.diagnostic("tool_argument_provenance_unresolved");
    }
    if (tool.type === ai + "toolCode")
      scope.finding(
        "ai_code_tool_generated_data_argument",
        "/parameters/jsCode",
        "medium",
        [],
        ["generated_data_not_generated_source_code"],
      );
    const policy = evidence?.effectPolicies?.find(
      (p) => p.nodeKey === tool.key,
    );
    for (const route of routes) {
      const declared = evidence?.aiApprovals.find(
        (a) =>
          a.nodeKey === route.agent.key && a.toolNodeKeys.includes(tool.key),
      );
      const required =
        policy?.requireApproval ??
        declared?.required ??
        evidence?.policy?.requireAiApproval;
      const supportedAgent = [2.2, 3.1].includes(route.agent.typeVersion);
      for (const attempt of evidence?.declaredApprovalAttempts ?? []) {
        const binding = evidence?.declaredApprovalBindings?.find(
          (value) => value.id === attempt.bindingId,
        );
        if (
          !binding ||
          attempt.toolNodeKey !== tool.key ||
          attempt.agentNodeKey !== route.agent.key
        )
          continue;
        associatedAttempts.add(attempt.id);
        const comparison = compareDeclaredApproval(binding, attempt, {
          ...analysisContext,
          agentNodeKey: route.agent.key,
          toolNodeKey: tool.key,
          operation: effect.operation,
          retryApproval: policy?.retryApproval,
          routeSupported:
            supportedAgent &&
            effect.gaps.length === 0 &&
            (!route.barrier || reviewedApprovalBarrier(route.barrier)),
        });
        comparison.limitations.forEach((code) => scope.diagnostic(code));
        comparison.reasonCodes.forEach((code) => scope.diagnostic(code));
        if (comparison.status === "matches")
          scope.finding(
            "tool_approval_declared_binding_matches",
            "/parameters",
            "info",
            [],
            ["opaque_argument_reference_equality_declared_only"],
          );
        else if (comparison.status === "mismatch" && required === true)
          scope.finding(
            "required_tool_declared_approval_binding_mismatch_candidate",
            "/parameters",
            "medium",
            [],
            ["approval_policy_declared", ...comparison.reasonCodes],
          );
      }
      const configured =
        supportedAgent &&
        route.barrier &&
        reviewedApprovalBarrier(route.barrier);
      if (configured) {
        scope.finding(
          "tool_approval_configured_for_original_arguments",
          "/parameters",
          "info",
          [route.agent, route.barrier!],
        );
        scope.diagnostic("approval_subject_and_runtime_enforcement_unverified");
        if (
          typeof route.barrier!.parameters.message === "string" &&
          !route.barrier!.parameters.message.includes("$tool.parameters")
        )
          scope.diagnostic("approval_message_argument_visibility_unresolved");
      } else {
        if (required === true)
          scope.finding(
            "required_tool_approval_path_bypass_candidate",
            "/parameters",
            "medium",
            [route.agent],
            ["approval_policy_declared"],
          );
        else scope.diagnostic("tool_approval_policy_or_path_unverified");
        if (route.barrier)
          scope.diagnostic("approval_barrier_profile_unresolved");
        if (!supportedAgent)
          scope.diagnostic("approval_agent_version_unresolved");
      }
      if (tool.raw.retryOnFail === true && required === true) {
        if (policy?.retryApproval === "every_attempt")
          scope.finding("tool_retry_requires_new_approval_candidate");
        else
          scope.diagnostic(
            policy?.retryApproval === "same_arguments"
              ? "retry_approval_same_argument_policy_declared"
              : "retry_approval_scope_unresolved",
          );
      }
    }
    if (!routes.length) scope.diagnostic("tool_call_context_unresolved");
    if (policy) {
      const excess = policy.grantedCapabilities.filter(
        (c) => !policy.requiredCapabilities.includes(c),
      );
      if (excess.length && policy.requiredCapabilities.length)
        scope.finding("declared_excess_capability_candidate");
      if (
        policy.requiredCapabilities.some(
          (c) => !policy.grantedCapabilities.includes(c),
        )
      )
        scope.diagnostic("declared_required_capability_unconfirmed");
    }
    scope.diagnostic("tool_effect_actual_permissions_unverified");
    scope.finish();
  }
  for (const attempt of evidence?.declaredApprovalAttempts ?? []) {
    if (associatedAttempts.has(attempt.id)) continue;
    const node = context.nodeByKey.get(attempt.toolNodeKey);
    const location = node
      ? locationFor(node, "/parameters")
      : { nodeKey: null, pointer: "" };
    const code = "declared_approval_attempt_route_unresolved";
    const id = stableId(result.ruleId, location, code);
    if (!result.diagnostics.some((value) => value.id === id)) {
      result.diagnostics.push({ id, code, location });
      result.coverage.push({
        location,
        status: "partial",
        findingIds: [],
        diagnosticIds: [id],
      });
    }
  }
  return [finalize(result)];
}

/** Declared sendAndWait + If(data.approved === true) approval gate pairs. */
function declaredApprovalGates(
  context: Context,
): { ifNode: NormalizedNode; approvalNode: NormalizedNode }[] {
  const pinned = (node: NormalizedNode) =>
    isObject(context.document.pinData) &&
    Object.hasOwn(context.document.pinData, node.name);
  const isApprovalWaitNode = (node: NormalizedNode): boolean =>
    !node.disabled &&
    !pinned(node) &&
    node.parameters.operation === "sendAndWait" &&
    (node.parameters.responseType ?? "approval") === "approval" &&
    ((node.type === "n8n-nodes-base.emailSend" &&
      node.typeVersion === 2.1 &&
      (node.parameters.resource ?? "email") === "email") ||
      (node.type === "n8n-nodes-base.gmail" &&
        [2.1, 2.2].includes(node.typeVersion) &&
        (node.parameters.resource ?? "message") === "message"));

  const approvalsByKey = new Map<string, NormalizedNode>();
  const approvalsByName = new Map<string, NormalizedNode>();
  const duplicateNames = new Set<string>();
  for (const node of context.nodes) {
    if (!isApprovalWaitNode(node)) continue;
    approvalsByKey.set(node.key, node);
    if (approvalsByName.has(node.name)) duplicateNames.add(node.name);
    else approvalsByName.set(node.name, node);
  }
  if (!approvalsByKey.size) return [];

  const gates: { ifNode: NormalizedNode; approvalNode: NormalizedNode }[] = [];
  for (const node of context.nodes) {
    if (
      node.disabled ||
      pinned(node) ||
      node.type !== "n8n-nodes-base.if" ||
      ![2, 2.1, 2.2].includes(node.typeVersion) ||
      node.raw.alwaysOutputData === true ||
      node.raw.continueOnFail === true ||
      (node.raw.onError !== undefined && node.raw.onError !== "stopWorkflow") ||
      context.unsupportedEdges.some((edge) => edge.to === node.key)
    )
      continue;
    const conditions = node.parameters.conditions;
    if (!isObject(conditions) || !Array.isArray(conditions.conditions))
      continue;
    if (conditions.conditions.length !== 1 && conditions.combinator !== "and")
      continue;
    for (const entry of conditions.conditions) {
      if (
        !isObject(entry) ||
        !isObject(entry.operator) ||
        entry.operator.type !== "boolean" ||
        entry.operator.operation !== "true" ||
        typeof entry.leftValue !== "string"
      )
        continue;
      if (
        /^=\s*\{\{\s*\$json\.data\.approved\s*\}\}\s*$/.test(entry.leftValue)
      ) {
        const incoming = context.edges.filter((edge) => edge.to === node.key);
        if (
          incoming.length >= 1 &&
          incoming.every((edge) => approvalsByKey.has(edge.from))
        ) {
          gates.push({
            ifNode: node,
            approvalNode: approvalsByKey.get(incoming[0]!.from)!,
          });
          break;
        }
      }
      const refMatch =
        /^=\s*\{\{\s*\$\(\s*(['"])([^'"]+)\1\s*\)\.(?:item|first\(\))\.json\.data\.approved\s*\}\}\s*$/.exec(
          entry.leftValue,
        );
      if (refMatch && !duplicateNames.has(refMatch[2]!)) {
        const referenced = approvalsByName.get(refMatch[2]!);
        if (referenced && reaches(context, referenced.key, node.key)) {
          gates.push({ ifNode: node, approvalNode: referenced });
          break;
        }
      }
    }
  }
  return gates;
}

function isGatedByApprovalIfTrueBranch(
  context: Context,
  ifNode: NormalizedNode,
  targetKey: string,
): boolean {
  if (
    targetKey === ifNode.key ||
    context.unsupportedEdges.some((edge) => edge.to === targetKey)
  )
    return false;
  const target = context.nodeByKey.get(targetKey);
  if (!target || target.disabled) return false;

  const entryKeys = context.nodes
    .filter(
      (candidate) =>
        !context.edges.some((edge) => edge.to === candidate.key) ||
        context.unsupportedEdges.some((edge) => edge.to === candidate.key),
    )
    .map((candidate) => candidate.key);
  if (entryKeys.includes(targetKey)) return false;

  const bfs = (starts: string[], skipTrueBranchOfIf: boolean): Set<string> => {
    const visited = new Set<string>();
    const queue = [...starts];
    while (queue.length && visited.size <= 512) {
      const current = queue.pop()!;
      if (visited.has(current)) continue;
      visited.add(current);
      for (const edge of context.edges) {
        if (edge.from !== current) continue;
        if (skipTrueBranchOfIf && edge.from === ifNode.key && edge.output === 0)
          continue;
        if (!visited.has(edge.to)) queue.push(edge.to);
      }
    }
    return visited;
  };

  const trueBranchStarts = context.edges
    .filter((edge) => edge.from === ifNode.key && edge.output === 0)
    .map((edge) => edge.to);
  if (!trueBranchStarts.length) return false;
  const fromTrue = bfs(trueBranchStarts, false);
  if (!fromTrue.has(targetKey)) return false;
  const withoutTrue = bfs(entryKeys, true);
  return !withoutTrue.has(targetKey);
}

/** Error/retry/session/cycle candidates have concrete effects; graph existence alone is not a violation. */
export function analyzeExecutionEffects(
  context: Context,
  flow: ValueFlow = buildValueFlow(context),
  evidence?: AssessmentEvidence,
): RuleResult[] {
  const result = rule("N8N_EXECUTION_EFFECT_PATHS"),
    graph = buildExecutionEffectGraph(context, flow);
  const approvalGates = declaredApprovalGates(context);
  for (const node of context.nodes) {
    const effect = graph.effects.find((e) => e.node.key === node.key);
    const isMemory = node.type.startsWith(ai + "memory");
    const code =
      node.type === "n8n-nodes-base.code" &&
      [1, 2].includes(node.typeVersion) &&
      (node.parameters.language ?? "javaScript") === "javaScript" &&
      typeof node.parameters.jsCode === "string";
    if (!effect && !isMemory && !code) continue;
    const scope = new Scope(result, node, context);
    const policy = evidence?.effectPolicies?.find(
      (p) => p.nodeKey === node.key,
    );
    if (effect) {
      effect.gaps.forEach((code) => scope.diagnostic(code));
      const mutating = ["write", "send", "execute", "subcall"].includes(
        effect.kind,
      );
      if (mutating) {
        for (const gate of approvalGates) {
          if (isGatedByApprovalIfTrueBranch(context, gate.ifNode, node.key)) {
            scope.finding(
              "approval_gate_branch_declared",
              "/parameters",
              "info",
              [gate.ifNode, gate.approvalNode],
            );
            scope.diagnostic(
              "approval_subject_and_runtime_enforcement_unverified",
            );
          }
        }
      }
      if (node.raw.retryOnFail === true && effect.kind === "unknown")
        scope.diagnostic("retry_effect_operation_unresolved");
      if (node.raw.retryOnFail === true && mutating) {
        const tries = node.raw.maxTries ?? 3;
        if (
          typeof tries !== "number" ||
          !Number.isInteger(tries) ||
          tries < 1 ||
          tries > 5
        )
          scope.diagnostic("retry_settings_unresolved");
        // 고정 n8n 실행기는 retryOnFail=true에서 최소 두 번을 허용한다.
        const effectiveTries =
          typeof tries === "number" && Number.isFinite(tries)
            ? Math.min(5, Math.max(2, tries || 3))
            : undefined;
        if (effectiveTries === undefined || effectiveTries > 1) {
          scope.finding(
            "retry_non_idempotent_effect_candidate",
            "/parameters",
            "medium",
            [],
            [
              "response_failure_after_effect_possible",
              "duplicate_execution_not_observed",
            ],
          );
          const headers =
            httpEffectParameterState(
              node,
              "/parameters/headerParameters",
              flow,
            ) !== "inactive" &&
            isObject(node.parameters.headerParameters) &&
            Array.isArray(node.parameters.headerParameters.parameters)
              ? node.parameters.headerParameters.parameters
              : [];
          const keyName = (
            policy?.idempotency?.headerName ?? "idempotency-key"
          ).toLowerCase();
          const matchingHeaders = new Map<string, unknown[]>();
          const legacyHeaderReduction = [3, 4, 4.1, 4.2].includes(
            node.typeVersion,
          );
          const options = node.parameters.options;
          const lowercase = isObject(options)
            ? options.lowercaseHeaders
            : undefined;
          const normalizeNames =
            lowercase === undefined
              ? options === undefined || isObject(options)
                ? true
                : undefined
              : typeof lowercase === "string" && lowercase.startsWith("=")
                ? flow.resolve(node.key, lowercase).constant
                : lowercase;
          let unknownHeaderName = false;
          for (const header of headers) {
            if (!isObject(header) || typeof header.name !== "string") {
              unknownHeaderName = true;
              continue;
            }
            const name = header.name.startsWith("=")
              ? flow.resolve(node.key, header.name).constant
              : header.name;
            if (typeof name !== "string") unknownHeaderName = true;
            else if (name.toLowerCase() === keyName) {
              const previous = matchingHeaders.get(name);
              if (legacyHeaderReduction || !previous)
                matchingHeaders.set(name, [header.value]);
              else previous.push(header.value);
            }
          }
          // n8n reduces each raw key first, then lowercases the object in
          // insertion order. Updating an existing raw key does not move it.
          const activeValues =
            !unknownHeaderName &&
            (normalizeNames === true ||
              (normalizeNames === false && matchingHeaders.size === 1))
              ? [...matchingHeaders.values()].at(-1)
              : undefined;
          const header =
            activeValues?.length === 1 ? activeValues[0] : undefined;
          if (typeof header === "string") {
            const key = flow.resolve(node.key, header);
            if (key.constant !== undefined)
              scope.finding("idempotency_constant_key_collision_candidate");
            else if (attemptVaryingKey(header))
              scope.finding("retry_idempotency_key_may_change_candidate");
            else if (
              policy?.idempotency &&
              ["tenant", "destination", "operation"].every((s) =>
                policy.idempotency!.scope.includes(
                  s as "tenant" | "destination" | "operation",
                ),
              ) &&
              key.origins.length
            ) {
              scope.finding(
                "idempotency_scope_and_key_declared",
                "/parameters",
                "info",
              );
              scope.diagnostic("idempotency_server_enforcement_unverified");
            } else
              scope.diagnostic(
                "idempotency_scope_or_server_contract_unverified",
              );
          } else
            scope.diagnostic("idempotency_scope_or_server_contract_unverified");
        }
      }
      if (mutating && reaches(context, node.key, node.key)) {
        scope.finding(
          "repeated_external_effect_path_candidate",
          "/parameters",
          "medium",
          [],
          ["iteration_count_not_observed"],
        );
        scope.diagnostic("execution_cycle_limit_unverified");
      }
      for (const edge of graph.edges.filter(
        (e) => e.to === node.key && e.kind === "handled_error",
      ))
        if (edge.dataShape === "provider_error_unknown")
          scope.diagnostic("provider_error_payload_shape_unresolved");
    }
    if (code) {
      const observed = flow.inspectCodeLogs(
        node.key,
        String(node.parameters.jsCode),
      );
      for (const thrown of observed.throws ?? []) {
        const sources = [
          ...new Set([
            ...thrown.origins.map((o) => o.nodeKey),
            ...thrown.paths.flat(),
          ]),
        ]
          .map((key) => context.nodeByKey.get(key))
          .filter((n): n is NormalizedNode => !!n);
        if (thrown.sensitivityClasses.includes("secret_candidate"))
          scope.finding(
            "secret_candidate_in_custom_error",
            "/parameters/jsCode",
            "medium",
            sources,
          );
        if (thrown.sensitivityClasses.includes("pii_candidate"))
          scope.finding(
            "personal_candidate_in_custom_error",
            "/parameters/jsCode",
            "medium",
            sources,
          );
        const wholeOrigin = transferExtentOf(thrown).kind === "whole_origin";
        if (wholeOrigin)
          scope.finding(
            "whole_input_in_custom_error",
            "/parameters/jsCode",
            "medium",
            sources,
          );
        if (
          thrown.sensitivityClasses.some(
            (s) => s === "secret_candidate" || s === "pii_candidate",
          ) ||
          wholeOrigin
        )
          scope.diagnostic("error_catch_and_storage_scope_unverified");
      }
      if (node.raw.onError === "continueErrorOutput")
        scope.diagnostic("custom_error_output_completion_unresolved");
    }
    if (isMemory) {
      if (![1, 1.1, 1.2, 1.3].includes(node.typeVersion))
        scope.diagnostic("effect_node_version_unresolved");
      const key = node.parameters.sessionKey;
      if (
        node.parameters.sessionIdType === "customKey" &&
        typeof key === "string" &&
        !key.startsWith("=") &&
        key.length
      ) {
        if (policy?.sessionScope === "shared")
          scope.finding(
            "shared_memory_policy_declared",
            "/parameters/sessionKey",
            "info",
          );
        else
          scope.finding(
            "memory_cross_subject_key_candidate",
            "/parameters/sessionKey",
            "medium",
            [],
            ["cross_subject_access_not_observed"],
          );
      }
      scope.diagnostic("memory_subject_boundary_unverified");
    }
    if (scope.findings.size || scope.diagnostics.size) scope.finish();
  }
  return [finalize(result)];
}
