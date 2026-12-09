import { parse } from "acorn";
import type { NormalizedNode } from "./n8n.js";
import type { Context, ScalarField } from "./static-context.js";
import { parameterTemplate } from "./parameter-template.js";
import { builtinProofs } from "./js-builtin-proofs.js";
import { screenCodeEffects } from "./code-effect-screen.js";
import { isObject } from "./static-context.js";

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
    if (
      path === "/parameters/specifyBody" &&
      ["keypair", "raw", "json", "string"].includes(field.value)
    )
      return semantics("enum_or_selector", "http_body_specifier");
    if (
      (path === "/parameters/contentType" ||
        path === "/parameters/bodyContentType") &&
      [
        "json",
        "form-urlencoded",
        "multipart-form-data",
        "binaryData",
        "raw",
        "custom",
      ].includes(field.value)
    )
      return semantics("enum_or_selector", "http_content_type");
    if (
      path === "/parameters/authentication" &&
      ["none", "predefinedCredentialType", "genericCredentialType"].includes(
        field.value,
      )
    )
      return semantics("enum_or_selector", "http_authentication_mode");
    if (
      path === "/parameters/genericAuthType" &&
      [
        "httpBasicAuth",
        "httpHeaderAuth",
        "httpQueryAuth",
        "httpCustomAuth",
        "oAuth1Api",
        "oAuth2Api",
        "httpBearerAuth",
        "httpDigestAuth",
      ].includes(field.value)
    )
      return semantics("enum_or_selector", "http_generic_auth_type");
    if (
      path === "/parameters/nodeCredentialType" &&
      /^[A-Za-z][A-Za-z0-9_.-]{0,80}$/.test(field.value)
    )
      return semantics("enum_or_selector", "http_node_credential_type");
    if (
      (path === "/parameters/sendBody" ||
        path === "/parameters/sendHeaders" ||
        path === "/parameters/sendQuery") &&
      ["true", "false"].includes(field.value)
    )
      return semantics("enum_or_selector", "http_section_toggle");
    if (
      (path === "/parameters/specifyHeaders" ||
        path === "/parameters/specifyQuery") &&
      ["keypair", "json"].includes(field.value)
    )
      return semantics("enum_or_selector", "http_kv_specifier");
    if (
      path === "/parameters/options/response/response/responseFormat" &&
      ["autodetect", "file", "json", "text"].includes(field.value)
    )
      return semantics("enum_or_selector", "http_response_format");
    if (
      (path === "/parameters/options/response/response/neverError" ||
        path === "/parameters/options/response/response/fullResponse" ||
        path === "/parameters/options/allowUnauthorizedCerts") &&
      ["true", "false"].includes(field.value)
    )
      return semantics("enum_or_selector", "http_option_toggle");
  }
  if (
    node.type === "n8n-nodes-base.rssFeedRead" &&
    [1, 1.1, 1.2].includes(node.typeVersion) &&
    path === "/parameters/url"
  )
    return semantics("data_value", "rss_feed_url");
  if (
    node.type === "n8n-nodes-base.discord" &&
    [1, 2].includes(node.typeVersion)
  ) {
    if (
      path === "/parameters/authentication" &&
      ["webhook", "botToken", "oAuth2"].includes(field.value)
    )
      return semantics("enum_or_selector", "discord_authentication_mode");
    if (
      path === "/parameters/resource" &&
      ["webhook", "message", "channel", "member"].includes(field.value)
    )
      return semantics("enum_or_selector", "discord_resource_enum");
    if (
      path === "/parameters/operation" &&
      [
        "sendLegacy",
        "send",
        "get",
        "getAll",
        "deleteMessage",
        "react",
      ].includes(field.value)
    )
      return semantics("enum_or_selector", "discord_operation_enum");
    if (
      [
        "/parameters/content",
        "/parameters/text",
        "/parameters/webhookUri",
      ].includes(path)
    )
      return semantics("data_value", "discord_message_data");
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
    if (
      path === "/parameters/mode" &&
      ["runOnceForAllItems", "runOnceForEachItem"].includes(field.value)
    )
      return semantics("enum_or_selector", "code_execution_mode");
    if (
      path === "/parameters/language" &&
      ["javaScript", "python", "pythonNative"].includes(field.value)
    )
      return semantics("enum_or_selector", "code_language_selector");
  }
  if (node.type === "n8n-nodes-base.limit" && node.typeVersion === 1) {
    if (
      path === "/parameters/keep" &&
      ["firstItems", "lastItems"].includes(field.value)
    )
      return semantics("enum_or_selector", "limit_keep_mode");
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
    if (
      [3, 3.1, 3.2, 3.3, 3.4].includes(node.typeVersion) &&
      path === "/parameters/mode" &&
      ["manual", "raw"].includes(field.value)
    )
      return semantics("enum_or_selector", "set_mode_selector");
  }
  if (
    (node.type === "n8n-nodes-base.if" &&
      [1, 2, 2.1, 2.2, 2.3].includes(node.typeVersion)) ||
    (node.type === "n8n-nodes-base.switch" &&
      [1, 2, 3, 3.1, 3.2, 3.3].includes(node.typeVersion))
  ) {
    if (
      path === "/parameters/mode" &&
      ["rules", "expression"].includes(field.value)
    )
      return semantics("enum_or_selector", "branch_mode_selector");
    if (
      (path === "/parameters/fallbackOutput" ||
        path === "/parameters/options/fallbackOutput") &&
      ["none", "extra", "renameOutput"].includes(field.value)
    )
      return semantics("enum_or_selector", "switch_fallback_selector");
    if (
      (path === "/parameters/options/looseTypeValidation" ||
        path === "/parameters/looseTypeValidation") &&
      ["true", "false"].includes(field.value)
    )
      return semantics("enum_or_selector", "branch_type_validation");
  }
  if (
    node.type === "n8n-nodes-base.merge" &&
    [2, 2.1, 3, 3.1, 3.2].includes(node.typeVersion)
  ) {
    if (
      path === "/parameters/mode" &&
      [
        "append",
        "combine",
        "chooseBranch",
        "combineBySql",
        "multiplex",
      ].includes(field.value)
    )
      return semantics("enum_or_selector", "merge_mode_selector");
    if (
      path === "/parameters/combineBy" &&
      ["combineByPosition", "combineByFields", "combineAll"].includes(
        field.value,
      )
    )
      return semantics("enum_or_selector", "merge_combine_mode");
  }
  if (
    node.type === "n8n-nodes-base.webhook" &&
    [1, 1.1, 2, 2.1, 2.2].includes(node.typeVersion)
  ) {
    if (
      path === "/parameters/httpMethod" &&
      ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].includes(
        field.value,
      )
    )
      return semantics("enum_or_selector", "webhook_http_method");
    if (
      path === "/parameters/responseMode" &&
      ["onReceived", "lastNode", "responseNode", "streaming"].includes(
        field.value,
      )
    )
      return semantics("enum_or_selector", "webhook_response_mode");
    if (
      path === "/parameters/authentication" &&
      ["none", "basicAuth", "headerAuth", "jwtAuth"].includes(field.value)
    )
      return semantics("enum_or_selector", "webhook_authentication_mode");
    if (path === "/parameters/path")
      return semantics("data_value", "webhook_route_path");
  }
  if (
    node.type === "n8n-nodes-base.respondToWebhook" &&
    [1, 1.1, 1.2, 1.3, 1.4, 1.5].includes(node.typeVersion)
  ) {
    if (
      path === "/parameters/respondWith" &&
      [
        "allIncomingItems",
        "firstIncomingItem",
        "json",
        "text",
        "binary",
        "redirect",
        "noData",
        "jwt",
      ].includes(field.value)
    )
      return semantics("enum_or_selector", "webhook_respond_with");
    if (path === "/parameters/responseBody")
      return semantics("data_value", "webhook_response_body");
    const headerPair =
      /^\/parameters\/options\/responseHeaders\/entries\/\d+\/(name|value)$/.exec(
        path,
      );
    if (headerPair)
      return semantics(
        headerPair[1] === "name" && !field.value.startsWith("=")
          ? "schema_key"
          : "data_value",
        headerPair[1] === "name"
          ? "webhook_response_header_name"
          : "webhook_response_header_value",
      );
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
  context?: "js_locale_argument";
};
const localeMethodNames = new Set([
  "toLocaleString",
  "toLocaleDateString",
  "toLocaleTimeString",
]);
const intlLocaleCtors = new Set([
  "DateTimeFormat",
  "NumberFormat",
  "Collator",
  "ListFormat",
  "PluralRules",
  "RelativeTimeFormat",
]);
const bcp47LocaleTag = /^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,3}$/;

function intlConstructor(
  node: unknown,
  proofs: ReturnType<typeof builtinProofs>,
): string | undefined {
  if (
    !isObject(node) ||
    !["CallExpression", "NewExpression"].includes(String(node.type)) ||
    !isObject(node.callee) ||
    !Array.isArray(node.arguments)
  )
    return;
  const callee = node.callee;
  if (
    callee.type !== "MemberExpression" ||
    !isObject(callee.object) ||
    !isObject(callee.property)
  )
    return;
  const method =
    callee.computed === true ? callee.property.value : callee.property.name;
  const obj = callee.object;
  const intl =
    (obj.type === "Identifier" && obj.name === "Intl") ||
    (obj.type === "MemberExpression" &&
      obj.computed !== true &&
      isObject(obj.object) &&
      obj.object.type === "Identifier" &&
      obj.object.name === "globalThis" &&
      isObject(obj.property) &&
      obj.property.type === "Identifier" &&
      obj.property.name === "Intl");
  return intl &&
    proofs.isGlobal("Intl") &&
    proofs.isGlobal("globalThis") &&
    typeof method === "string" &&
    intlLocaleCtors.has(method)
    ? method
    : undefined;
}

/** Reuse the whole-program effect proof; only known Intl calls are transparent here. */
function localeEffectsKnown(
  ast: unknown,
  proofs: ReturnType<typeof builtinProofs>,
): boolean {
  let remaining = 10000;
  const normalize = (node: unknown, depth: number): unknown => {
    if (--remaining < 0 || depth > 48) throw new Error("locale_proof_limit");
    if (Array.isArray(node))
      return node.map((child) => normalize(child, depth + 1));
    if (!isObject(node)) return node;
    const callee = node.callee;
    const formatter =
      node.type === "CallExpression" &&
      isObject(callee) &&
      callee.type === "MemberExpression" &&
      callee.computed !== true &&
      isObject(callee.property) &&
      callee.property.name === "format" &&
      [
        "DateTimeFormat",
        "NumberFormat",
        "ListFormat",
        "RelativeTimeFormat",
      ].includes(intlConstructor(callee.object, proofs) ?? "");
    if (
      (intlConstructor(node, proofs) || formatter) &&
      Array.isArray(node.arguments)
    ) {
      // Keep every argument and the receiver's arguments visible to the effect proof.
      return {
        type: "ArrayExpression",
        start: node.start,
        end: node.end,
        elements: [
          ...(formatter && isObject(callee)
            ? [normalize(callee.object, depth + 1)]
            : []),
          ...node.arguments.map((arg) => normalize(arg, depth + 1)),
        ],
      };
    }
    return Object.fromEntries(
      Object.entries(node).map(([key, child]) => [
        key,
        normalize(child, depth + 1),
      ]),
    );
  };
  try {
    return screenCodeEffects(normalize(ast, 0)).pureDataOnly;
  } catch {
    return false;
  }
}

function localeArgumentLiteral(
  callNode: Record<string, unknown>,
  proofs: ReturnType<typeof builtinProofs>,
): Record<string, unknown> | undefined {
  if (proofs.hasMemberWrites) return undefined;
  if (
    (callNode.type !== "CallExpression" && callNode.type !== "NewExpression") ||
    !callNode.callee ||
    typeof callNode.callee !== "object" ||
    !Array.isArray(callNode.arguments) ||
    !callNode.arguments.length
  )
    return undefined;
  const arg0 = callNode.arguments[0] as Record<string, unknown> | undefined;
  if (
    !arg0 ||
    arg0.type !== "Literal" ||
    typeof arg0.value !== "string" ||
    !bcp47LocaleTag.test(arg0.value)
  )
    return undefined;
  const callee = callNode.callee as Record<string, unknown>;
  if (callee.type !== "MemberExpression") return undefined;
  const prop = callee.property as Record<string, unknown> | undefined;
  const method =
    callee.computed === true
      ? prop?.type === "Literal" && typeof prop.value === "string"
        ? prop.value
        : undefined
      : prop?.type === "Identifier" && typeof prop.name === "string"
        ? prop.name
        : undefined;
  if (!method) return undefined;
  const obj = callee.object as Record<string, unknown> | undefined;
  const kind = proofs.fact(obj).kind;
  if (
    callNode.type === "CallExpression" &&
    localeMethodNames.has(method) &&
    (kind === "date" || (method === "toLocaleString" && kind === "number"))
  )
    return arg0;
  if (intlConstructor(callNode, proofs)) return arg0;
  return undefined;
}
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
    const proofs = builtinProofs(ast);
    const effectsKnown = localeEffectsKnown(ast, proofs);
    const localeLiterals = new Set<Record<string, unknown>>();
    const segments: LiteralSegment[] = [];
    let budget = 10000;
    while (pending.length && budget-- > 0) {
      const item = pending.pop();
      if (!item || typeof item !== "object") continue;
      const n = item as Record<string, unknown>;
      const localeArg = effectsKnown
        ? localeArgumentLiteral(n, proofs)
        : undefined;
      if (localeArg) localeLiterals.add(localeArg);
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
          ...(localeLiterals.has(n)
            ? { context: "js_locale_argument" as const }
            : {}),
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
