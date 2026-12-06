import { parseExpressionAt } from "acorn";
import type { NormalizedNode } from "./n8n.js";
import { isObject, type Context } from "./static-context.js";
import { parameterTemplate } from "./parameter-template.js";
import type { AbstractValue, ValueFlow } from "./value-flow.js";
import type { AnalysisObligation } from "./semantic-contract.js";
import { inspectSqlOperation } from "./sql-semantics.js";

export type EffectKind =
  "read" | "write" | "send" | "execute" | "subcall" | "unknown";
export type EffectArgument = {
  pointer: string;
  role:
    | "destination"
    | "payload"
    | "query"
    | "source_code"
    | "recipient"
    | "resource";
  originKind: "constant" | "workflow_value" | "model_generated" | "unknown";
  value: AbstractValue;
};
export type NodeEffect = {
  node: NormalizedNode;
  kind: EffectKind;
  operation: string;
  arguments: EffectArgument[];
  evidenceLevel: "static_possible";
  gaps: string[];
};
export type EffectEdge = {
  from: string;
  to: string;
  kind:
    | "success"
    | "handled_error"
    | "terminal_failure"
    | "retry"
    | "subcall"
    | "detached_subcall"
    | "approval_deny";
  dataShape:
    "normal" | "custom_error_candidate" | "provider_error_unknown" | "none";
};
export type ExecutionEffectGraph = {
  effects: NodeEffect[];
  edges: EffectEdge[];
  obligations: AnalysisObligation[];
  omittedArguments: number;
};
const ai = "@n8n/n8n-nodes-langchain.";

/** HTTP V3 selectors choose the transmitted fields; saved inactive values are metadata. */
export function httpEffectParameterState(
  node: NormalizedNode,
  path: string,
  flow: ValueFlow,
): "active" | "inactive" | "unknown" | "binary" {
  if (
    !["n8n-nodes-base.httpRequest", "n8n-nodes-base.httpRequestTool"].includes(
      node.type,
    )
  )
    return "active";
  if (![3, 4, 4.1, 4.2, 4.3, 4.4, 4.5].includes(node.typeVersion))
    return "unknown";
  const field = /^\/parameters\/([^/]+)/.exec(path)?.[1];
  const selector = (key: string, fallback: unknown): unknown => {
    const raw = node.parameters[key] ?? fallback;
    return typeof raw === "string" && raw.startsWith("=")
      ? flow.resolve(node.key, raw).constant
      : raw;
  };
  for (const [flag, mode, pairs, json] of [
    ["sendHeaders", "specifyHeaders", "headerParameters", "jsonHeaders"],
    ["sendQuery", "specifyQuery", "queryParameters", "jsonQuery"],
  ] as const) {
    if (field !== pairs && field !== json) continue;
    const enabled = selector(flag, false);
    if (enabled === false) return "inactive";
    if (enabled !== true) return "unknown";
    const selected = selector(mode, "keypair");
    if (selected !== "keypair" && selected !== "json") return "unknown";
    return field === (selected === "keypair" ? pairs : json)
      ? "active"
      : "inactive";
  }
  if (
    !["bodyParameters", "body", "jsonBody", "inputDataFieldName"].includes(
      field ?? "",
    )
  )
    return "active";
  const enabled = selector("sendBody", false);
  if (enabled === false) return "inactive";
  if (enabled !== true) return "unknown";
  const content = selector("contentType", "json"),
    mode = selector("specifyBody", "keypair");
  const selected =
    content === "binaryData"
      ? "inputDataFieldName"
      : content === "raw" ||
          (content === "form-urlencoded" && mode === "string")
        ? "body"
        : content === "json" && mode === "json"
          ? "jsonBody"
          : content === "multipart-form-data" ||
              ((content === "json" || content === "form-urlencoded") &&
                mode === "keypair")
            ? "bodyParameters"
            : undefined;
  if (content === "multipart-form-data" && field === "bodyParameters") {
    const member =
      /^\/parameters\/bodyParameters\/parameters\/(\d+)\/(value|inputDataFieldName)$/.exec(
        path,
      );
    const index = member?.[1];
    if (index !== undefined) {
      const collection = node.parameters.bodyParameters;
      const entry =
        isObject(collection) && Array.isArray(collection.parameters)
          ? collection.parameters[Number(index)]
          : undefined;
      const raw = isObject(entry)
        ? (entry.parameterType ?? "formData")
        : undefined;
      const type =
        typeof raw === "string" && raw.startsWith("=")
          ? flow.resolve(node.key, raw).constant
          : raw;
      if (type === "formBinaryData") return "binary";
      if (type !== "formData") return "unknown";
      if (member?.[2] === "inputDataFieldName") return "inactive";
    }
  }
  if (content === "binaryData" && field === "inputDataFieldName")
    return "binary";
  return selected === undefined
    ? "unknown"
    : field === selected
      ? "active"
      : "inactive";
}

/** A lexical marker inside a comment/literal is not a model-generated value. */
export function containsFromAi(value: string): boolean {
  const template = parameterTemplate(value);
  if (template.malformed) return false;
  for (const hole of template.holes) {
    try {
      const ast = parseExpressionAt(hole.expression.slice(2, -2), 0, {
        ecmaVersion: "latest",
      });
      const pending: unknown[] = [ast];
      let budget = 2048;
      while (pending.length && budget-- > 0) {
        const n = pending.pop();
        if (!isObject(n)) continue;
        if (
          n.type === "CallExpression" &&
          isObject(n.callee) &&
          n.callee.type === "Identifier" &&
          n.callee.name === "$fromAI"
        )
          return true;
        for (const child of Object.values(n))
          if (Array.isArray(child)) pending.push(...child);
          else if (isObject(child)) pending.push(child);
      }
    } catch {
      /* Invalid syntax remains an analysis gap at its consumer. */
    }
  }
  return false;
}

export function reviewedApprovalBarrier(node: NormalizedNode): boolean {
  // Pinned generated HITL profile + native round-trip fixture (chat 1.3).
  return (
    !node.disabled &&
    node.type === ai + "chatHitlTool" &&
    node.typeVersion === 1.3 &&
    (node.parameters.operation === undefined ||
      node.parameters.operation === "sendAndWait") &&
    (node.parameters.responseType === undefined ||
      node.parameters.responseType === "approval") &&
    (node.raw.onError === undefined || node.raw.onError === "stopWorkflow") &&
    node.raw.continueOnFail !== true
  );
}

/** A changing clock/random value must be an AST operation, not a word in a
 * literal or a user field named uuid. Unknown helpers are never key proofs. */
export function attemptVaryingKey(value: string): boolean {
  const parsed = parameterTemplate(value);
  if (parsed.malformed) return false;
  for (const hole of parsed.holes)
    try {
      const ast = parseExpressionAt(hole.expression.slice(2, -2), 0, {
        ecmaVersion: "latest",
      });
      const pending: unknown[] = [ast];
      let budget = 2048;
      while (pending.length && budget-- > 0) {
        const n = pending.pop();
        if (!isObject(n)) continue;
        if (
          ["ArrowFunctionExpression", "FunctionExpression"].includes(
            String(n.type),
          )
        )
          continue;
        if (
          n.type === "MemberExpression" &&
          isObject(n.object) &&
          n.object.type === "Identifier" &&
          n.object.name === "$now"
        )
          return true;
        if (
          n.type === "NewExpression" &&
          isObject(n.callee) &&
          n.callee.type === "Identifier" &&
          n.callee.name === "Date" &&
          Array.isArray(n.arguments) &&
          n.arguments.length === 0
        )
          return true;
        if (
          n.type === "CallExpression" &&
          isObject(n.callee) &&
          n.callee.type === "MemberExpression" &&
          isObject(n.callee.object) &&
          isObject(n.callee.property)
        ) {
          const member = n.callee.computed
            ? n.callee.property.value
            : n.callee.property.name;
          const objectName =
            n.callee.object.type === "Identifier"
              ? n.callee.object.name
              : undefined;
          if (
            [
              ["Date", "now"],
              ["Math", "random"],
              ["crypto", "randomUUID"],
            ].some(([object, key]) => object === objectName && key === member)
          )
            return true;
        }
        for (const child of Object.values(n))
          if (Array.isArray(child)) pending.push(...child);
          else if (isObject(child)) pending.push(child);
      }
    } catch {
      /* Unknown expression: caller retains unresolved contract. */
    }
  return false;
}

function effectProfile(
  node: NormalizedNode,
  flow: ValueFlow,
):
  | { kind: EffectKind; operation: string; paths: RegExp; gaps: string[] }
  | undefined {
  const p = node.parameters,
    type = node.type;
  if (
    [
      "n8n-nodes-base.httpRequest",
      "n8n-nodes-base.httpRequestTool",
      ai + "toolHttpRequest",
    ].includes(type)
  ) {
    const method =
      typeof p.method === "string" ? p.method.toUpperCase() : "GET";
    const supported =
      type === ai + "toolHttpRequest"
        ? [1, 1.1].includes(node.typeVersion)
        : [3, 4, 4.1, 4.2, 4.3, 4.4, 4.5].includes(node.typeVersion);
    const kind = ["GET", "HEAD", "OPTIONS"].includes(method)
      ? "read"
      : ["POST", "PUT", "PATCH", "DELETE"].includes(method)
        ? "write"
        : "unknown";
    return {
      kind,
      operation: kind === "unknown" ? "unknown" : method,
      paths:
        /\/(?:url|body|jsonBody|jsonHeaders|jsonQuery|value|inputDataFieldName|query|path)$/,
      gaps: [
        ...(supported ? [] : ["effect_node_version_unresolved"]),
        ...(kind === "unknown" ? ["effect_operation_unresolved"] : []),
      ],
    };
  }
  if (
    ["n8n-nodes-base.postgres", "n8n-nodes-base.postgresTool"].includes(type)
  ) {
    const query = typeof p.query === "string" ? p.query : "";
    const selectedOperation = p.operation ?? "insert";
    const operation =
      selectedOperation === "executeQuery"
        ? inspectSqlOperation(query.replace(/^=/, ""))
        : undefined;
    const kind =
      selectedOperation === "select"
        ? "read"
        : ["insert", "update", "upsert", "deleteTable"].includes(
              typeof selectedOperation === "string" ? selectedOperation : "",
            )
          ? "write"
          : operation?.status === "parsed" &&
              operation.operations.every((o) => o === "select")
            ? "read"
            : operation?.status === "parsed"
              ? "write"
              : "unknown";
    const mappedWrite = ["insert", "update", "upsert"].includes(
      typeof selectedOperation === "string" ? selectedOperation : "",
    );
    const legacyMapping = node.typeVersion < 2.2;
    const legacyMatchValue =
      legacyMapping &&
      (selectedOperation === "update" || selectedOperation === "upsert");
    const rawMapping = legacyMapping
      ? p.dataMode === undefined
        ? "autoMapInputData"
        : p.dataMode
      : isObject(p.columns)
        ? p.columns.mappingMode
        : undefined;
    const mapping =
      mappedWrite &&
      typeof rawMapping === "string" &&
      rawMapping.startsWith("=")
        ? flow.resolve(node.key, rawMapping).constant
        : rawMapping;
    const mappingUnknown =
      mappedWrite &&
      mapping !== "defineBelow" &&
      mapping !== "autoMapInputData";
    return {
      kind,
      operation: "sql",
      paths:
        selectedOperation === "executeQuery" || kind === "unknown"
          ? /\/parameters\/(?:query|options\/queryReplacement)$/
          : mappedWrite && mapping !== "autoMapInputData"
            ? legacyMapping
              ? legacyMatchValue
                ? /\/parameters\/(?:valueToMatchOn$|valuesToSend\/values\/\d+\/value(?:\/|$))/
                : /\/parameters\/valuesToSend\/values\/\d+\/value(?:\/|$)/
              : /\/parameters\/columns\/value(?:\/|$)/
            : /^$/,
      gaps: [
        ...(mappingUnknown ? ["effect_argument_activation_unresolved"] : []),
        ...([2, 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8].includes(
          node.typeVersion,
        )
          ? []
          : ["effect_node_version_unresolved"]),
        ...(kind === "unknown" ? ["effect_query_operation_unresolved"] : []),
      ],
    };
  }
  if (type === "n8n-nodes-base.executeWorkflow" || type === ai + "toolWorkflow")
    return {
      kind: "subcall",
      operation: "workflow",
      paths: /\/workflowInputs\/value\/.+|\/workflowId(?:\/value)?$/,
      gaps: (type === ai + "toolWorkflow"
        ? [2, 2.1, 2.2]
        : [1, 1.1, 1.2, 1.3]
      ).includes(node.typeVersion)
        ? []
        : ["effect_node_version_unresolved"],
    };
  if (type === ai + "toolCode")
    return {
      kind: "execute",
      operation: "code",
      paths: /\/(?:jsCode|pythonCode)$/,
      gaps: [
        "model_code_argument_effects_partial",
        ...([1, 1.1, 1.2, 1.3].includes(node.typeVersion)
          ? []
          : ["effect_node_version_unresolved"]),
      ],
    };
  if (
    type === "n8n-nodes-base.emailSend" ||
    (type === "n8n-nodes-base.gmail" &&
      (p.resource ?? "message") === "message" &&
      (!p.operation ||
        p.operation === "send" ||
        p.operation === "sendAndWait")) ||
    type === "n8n-nodes-base.slack" ||
    type === "n8n-nodes-base.telegram"
  ) {
    const operation = typeof p.operation === "string" ? p.operation : "send";
    const supportedMail =
      (type === "n8n-nodes-base.emailSend" &&
        (p.resource ?? "email") === "email" &&
        ["send", "sendAndWait"].includes(operation)) ||
      (type === "n8n-nodes-base.gmail" &&
        (p.resource ?? "message") === "message" &&
        ["send", "sendAndWait"].includes(operation));
    return {
      kind: "send",
      operation,
      paths:
        /\/(?:toEmail|toRecipients|sendTo|channel|channelId|chatId|text|html|message|subject)$/,
      gaps: supportedMail ? [] : ["effect_service_operation_unresolved"],
    };
  }
  return;
}

export function buildExecutionEffectGraph(
  context: Context,
  flow: ValueFlow,
): ExecutionEffectGraph {
  const graph: ExecutionEffectGraph = {
    effects: [],
    edges: [],
    obligations: [],
    omittedArguments: 0,
  };
  for (const node of [...context.nodes].sort((a, b) =>
    a.key.localeCompare(b.key),
  )) {
    const profile = effectProfile(node, flow);
    if (!profile) continue;
    const effect: NodeEffect = {
      node,
      kind: profile.kind,
      operation: profile.operation,
      arguments: [],
      evidenceLevel: "static_possible",
      gaps: [...profile.gaps],
    };
    const fields = context.fields
      .filter(
        (f) =>
          f.kind === "value" &&
          f.location.nodeKey === node.key &&
          f.pointer.startsWith(node.pointer + "/parameters/") &&
          profile.paths.test(f.pointer),
      )
      .sort((a, b) => a.pointer.localeCompare(b.pointer));
    for (const field of fields) {
      if (
        node.type === ai + "toolWorkflow" &&
        [2, 2.1, 2.2].includes(node.typeVersion) &&
        field.pointer.startsWith(
          node.pointer + "/parameters/workflowInputs/value/",
        ) &&
        (node.parameters.workflowInputs === undefined ||
          (isObject(node.parameters.workflowInputs) &&
            (node.parameters.workflowInputs.schema === undefined ||
              (Array.isArray(node.parameters.workflowInputs.schema) &&
                node.parameters.workflowInputs.schema.length === 0))))
      )
        continue;
      const activation = httpEffectParameterState(
        node,
        field.pointer.slice(node.pointer.length),
        flow,
      );
      if (activation === "inactive") continue;
      if (activation === "binary") {
        if (!effect.gaps.includes("binary_payload_unavailable"))
          effect.gaps.push("binary_payload_unavailable");
        continue;
      }
      if (
        activation === "unknown" &&
        !effect.gaps.includes("effect_argument_activation_unresolved")
      )
        effect.gaps.push("effect_argument_activation_unresolved");
      if (graph.obligations.length >= 512) {
        graph.omittedArguments++;
        if (!effect.gaps.includes("effect_argument_budget_exceeded"))
          effect.gaps.push("effect_argument_budget_exceeded");
        continue;
      }
      const mappedPostgresPayload =
        ["n8n-nodes-base.postgres", "n8n-nodes-base.postgresTool"].includes(
          node.type,
        ) &&
        /\/parameters\/(?:columns\/value|valuesToSend\/values)\//.test(
          field.pointer,
        );
      const role: EffectArgument["role"] = mappedPostgresPayload
        ? "payload"
        : /\/(url|path)$/.test(field.pointer)
          ? "destination"
          : /\/(query|queryReplacement)$/.test(field.pointer)
            ? "query"
            : /\/(jsCode|pythonCode)$/.test(field.pointer)
              ? "source_code"
              : /\/(toEmail|toRecipients|channel|channelId|chatId)$/.test(
                    field.pointer,
                  )
                ? "recipient"
                : field.pointer.includes("workflowId")
                  ? "resource"
                  : "payload";
      const value =
        role === "source_code"
          ? flow.resolve(node.key, field.value, { expressionMode: "n8n" })
          : flow.resolve(node.key, field.value);
      const generated =
        role !== "source_code" &&
        containsFromAi(field.value) &&
        ((node.type.endsWith("Tool") && !node.type.includes("toolCode")) ||
          (node.type === ai + "toolWorkflow" && node.typeVersion >= 2));
      effect.arguments.push({
        pointer: field.pointer.slice(node.pointer.length),
        role,
        originKind: generated
          ? "model_generated"
          : !field.value.startsWith("=") || value.constant !== undefined
            ? "constant"
            : value.origins.length
              ? "workflow_value"
              : "unknown",
        value,
      });
      graph.obligations.push({
        sinkNodeKey: node.key,
        ruleId: "N8N_TOOL_EFFECT_ARGUMENTS",
        identity: value.identity,
        status: value.status === "resolved" ? "analyzed" : "unresolved",
        reasonCodes: value.diagnosticCodes,
      });
    }
    graph.effects.push(effect);
    if (node.raw.retryOnFail === true)
      graph.edges.push({
        from: node.key,
        to: node.key,
        kind: "retry",
        dataShape: "normal",
      });
    if (profile.kind === "subcall")
      graph.edges.push({
        from: node.key,
        to: node.key,
        kind:
          isObject(node.parameters.options) &&
          node.parameters.options.waitForSubWorkflow === false
            ? "detached_subcall"
            : "subcall",
        dataShape: "normal",
      });
  }
  for (const edge of context.edges) {
    const from = context.nodeByKey.get(edge.from);
    const handled =
      from?.raw.onError === "continueErrorOutput" && edge.output === 1;
    graph.edges.push({
      from: edge.from,
      to: edge.to,
      kind: handled ? "handled_error" : "success",
      dataShape: handled
        ? from?.type === "n8n-nodes-base.code"
          ? "custom_error_candidate"
          : "provider_error_unknown"
        : "normal",
    });
    if (
      edge.output === 0 &&
      (from?.raw.onError === "continueRegularOutput" ||
        from?.raw.continueOnFail === true)
    )
      graph.edges.push({
        from: edge.from,
        to: edge.to,
        kind: "handled_error",
        dataShape:
          from?.type === "n8n-nodes-base.code"
            ? "custom_error_candidate"
            : "provider_error_unknown",
      });
  }
  return graph;
}

export function reaches(context: Context, from: string, to: string): boolean {
  const seen = new Set<string>();
  const pending = [from];
  while (pending.length && seen.size <= 128) {
    const current = pending.pop()!;
    if (seen.has(current)) continue;
    seen.add(current);
    for (const edge of context.edges.filter((e) => e.from === current)) {
      if (edge.to === to) return true;
      pending.push(edge.to);
    }
  }
  return false;
}
