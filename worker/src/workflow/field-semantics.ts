import { parse } from "acorn";
import type { NormalizedNode } from "./n8n.js";
import type { Context, ScalarField } from "./static-context.js";
import { parameterTemplate } from "./parameter-template.js";

export const fieldSemanticsVersion = "1.0.0";
export const fieldSourceRevision = "86dff76e10efba250a4d3e57760e4eb5d2bbea25";
export type FieldRole =
  | "schema_key"
  | "enum_or_selector"
  | "data_value"
  | "instruction_prose"
  | "program_literal"
  | "template_text"
  | "unknown";
export type FieldSemantics = {
  role: FieldRole;
  language: "text" | "javascript" | "python" | "sql" | "shell" | "json";
  expressionMode: "n8n" | "template" | "program";
  support: "reviewed" | "unknown";
  schemaRef: string;
  reasonCode: string;
};
export const reviewedHttpVersions = [3, 4, 4.1, 4.2, 4.3, 4.4, 4.5];
function semantics(
  role: FieldRole,
  reasonCode: string,
  language: FieldSemantics["language"] = "text",
  expressionMode: FieldSemantics["expressionMode"] = "n8n",
): FieldSemantics {
  return {
    role,
    reasonCode,
    language,
    expressionMode,
    support: role === "unknown" ? "unknown" : "reviewed",
    schemaRef: `n8n@${fieldSourceRevision}/${reasonCode}`,
  };
}

/** Roles come from a pinned node schema, never from uploaded labels or comments. */
export function classifyFieldRole(
  context: Pick<Context, "nodes">,
  field: ScalarField,
): FieldSemantics {
  if (field.kind === "key")
    return semantics("schema_key", "json_property_name");
  if (/^\/pinData(?:\/|$)/.test(field.pointer))
    return semantics("data_value", "pinned_data_value");
  if (
    /^\/(?:id|name|versionId|versionCounter|tags|connections|settings|meta)(?:\/|$)/.test(
      field.pointer,
    ) ||
    /^\/nodes\/\d+\/(?:id|name|type|typeVersion|position|credentials|webhookId|retryOnFail|onError)(?:\/|$)/.test(
      field.pointer,
    )
  )
    return semantics("schema_key", "workflow_definition_metadata");
  const node = context.nodes.find((n) =>
    field.pointer.startsWith(n.pointer + "/"),
  );
  if (!node) return semantics("unknown", "field_role_unresolved");
  const path = field.pointer.slice(node.pointer.length);
  if (
    path === "/notes" ||
    (node.type === "n8n-nodes-base.stickyNote" &&
      node.typeVersion === 1 &&
      path === "/parameters/content")
  )
    return semantics("instruction_prose", "node_instruction_text");
  if (
    node.type === "n8n-nodes-base.httpRequest" &&
    reviewedHttpVersions.includes(node.typeVersion)
  ) {
    const pair =
      /^\/parameters\/(queryParameters|headerParameters|bodyParameters)\/parameters\/\d+\/(name|value)$/.exec(
        path,
      );
    if (pair)
      return semantics(
        pair[2] === "name" && !field.value.startsWith("=")
          ? "schema_key"
          : "data_value",
        pair[2] === "name" ? "http_parameter_name" : "http_parameter_value",
      );
    if (/^\/parameters\/(url|body|jsonBody|jsonHeaders|jsonQuery)$/.test(path))
      return semantics("data_value", "http_request_data");
    if (
      path === "/parameters/method" &&
      ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].includes(
        field.value,
      )
    )
      return semantics("enum_or_selector", "http_method_enum");
  }
  if (
    node.type === "n8n-nodes-base.code" &&
    [1, 2].includes(node.typeVersion)
  ) {
    if (path === "/parameters/jsCode")
      return semantics(
        "program_literal",
        "code_javascript",
        "javascript",
        "program",
      );
    if (path === "/parameters/pythonCode")
      return semantics("program_literal", "code_python", "python", "program");
  }
  if (
    node.type === "n8n-nodes-base.postgres" &&
    [2, 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8].includes(node.typeVersion) &&
    node.parameters.operation === "executeQuery" &&
    path === "/parameters/query"
  )
    return semantics(
      "program_literal",
      "postgres_query_template",
      "sql",
      "template",
    );
  if (
    node.type === "n8n-nodes-base.executeCommand" &&
    node.typeVersion === 1 &&
    path === "/parameters/command"
  )
    return semantics(
      "program_literal",
      "command_template",
      "shell",
      "template",
    );
  if (
    node.type === "n8n-nodes-base.set" &&
    [1, 2, 3, 3.1, 3.2, 3.3, 3.4].includes(node.typeVersion)
  ) {
    if (
      /^\/parameters\/assignments\/assignments\/\d+\/(id|name|type)$/.test(path)
    )
      return semantics("schema_key", "set_assignment_schema");
    if (/\/value$/.test(path) || path === "/parameters/jsonOutput")
      return semantics("data_value", "set_output_value");
  }
  if (field.value.startsWith("="))
    return semantics("template_text", "n8n_expression_marker");
  return semantics("unknown", "field_role_unresolved");
}

export type LiteralSegment = {
  text: string;
  start: number;
  end: number;
  mapping: "exact" | "field";
};
/** AST parsing only. Decoded escapes are field-scoped rather than fictional exact spans. */
export function programLiteralSegments(source: string): {
  segments: LiteralSegment[];
  partial: boolean;
} {
  if (source.length > 65536) return { segments: [], partial: true };
  try {
    const ast = parse(source, {
      ecmaVersion: "latest",
      sourceType: "script",
      allowAwaitOutsideFunction: true,
      allowReturnOutsideFunction: true,
    });
    const pending: unknown[] = [ast];
    const segments: LiteralSegment[] = [];
    let budget = 10000;
    while (pending.length && budget-- > 0) {
      const item = pending.pop();
      if (!item || typeof item !== "object") continue;
      const n = item as Record<string, unknown>;
      if (
        n.type === "Literal" &&
        typeof n.value === "string" &&
        typeof n.start === "number" &&
        typeof n.end === "number"
      ) {
        const exact = source.slice(n.start + 1, n.end - 1) === n.value;
        segments.push({
          text: n.value,
          start: exact ? n.start + 1 : 0,
          end: exact ? n.end - 1 : source.length,
          mapping: exact ? "exact" : "field",
        });
      } else if (
        n.type === "TemplateElement" &&
        typeof n.start === "number" &&
        typeof n.end === "number" &&
        n.value &&
        typeof n.value === "object"
      ) {
        const value = n.value as { cooked?: string; raw?: string };
        if (typeof value.cooked === "string")
          segments.push({
            text: value.cooked,
            start: value.cooked === value.raw ? n.start : 0,
            end: value.cooked === value.raw ? n.end : source.length,
            mapping: value.cooked === value.raw ? "exact" : "field",
          });
      }
      for (const value of Object.values(n))
        if (Array.isArray(value)) pending.push(...value);
        else if (value && typeof value === "object") pending.push(value);
    }
    return {
      segments: segments.sort((a, b) => a.start - b.start).slice(0, 256),
      partial: pending.length > 0 || segments.length > 256,
    };
  } catch {
    return { segments: [], partial: true };
  }
}

export function templateLiteralSegments(value: string): {
  segments: LiteralSegment[];
  partial: boolean;
} {
  const parsed = parameterTemplate(value);
  const prefix = value.startsWith("=") ? 1 : 0;
  const segments: LiteralSegment[] = [];
  let offset = 0;
  for (const hole of parsed.holes) {
    if (hole.offset > offset)
      segments.push({
        text: parsed.text.slice(offset, hole.offset),
        start: offset + prefix,
        end: hole.offset + prefix,
        mapping: "exact",
      });
    offset = hole.end;
  }
  if (!parsed.malformed && offset < parsed.text.length)
    segments.push({
      text: parsed.text.slice(offset),
      start: offset + prefix,
      end: value.length,
      mapping: "exact",
    });
  return {
    segments: segments.slice(0, 256),
    partial: parsed.malformed || segments.length > 256,
  };
}

export function fieldNode(
  context: Pick<Context, "nodes">,
  field: ScalarField,
): NormalizedNode | undefined {
  return context.nodes.find((n) => field.pointer.startsWith(n.pointer + "/"));
}
