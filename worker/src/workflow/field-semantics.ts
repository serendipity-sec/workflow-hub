import { parse } from "acorn";
import type { NormalizedNode } from "./n8n.js";
import type { Context, ScalarField } from "./static-context.js";
import { parameterTemplate } from "./parameter-template.js";
import { builtinProofs } from "./js-builtin-proofs.js";
import { screenCodeEffects } from "./code-effect-screen.js";
import { isObject } from "./static-context.js";

export const fieldSemanticsVersion = "1.1.0";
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

/** Top-level properties of the n8n node interface at the pinned revision. */
const nodeInterfaceProperties = new Set([
  "id",
  "name",
  "typeVersion",
  "type",
  "position",
  "disabled",
  "notes",
  "notesInFlow",
  "retryOnFail",
  "maxTries",
  "waitBetweenTries",
  "alwaysOutputData",
  "executeOnce",
  "onError",
  "continueOnFail",
  "customTelemetryTags",
  "parameters",
  "credentials",
  "webhookId",
  "extendsCredential",
  "rewireOutputLogTo",
  "forceCustomOperation",
]);

type StandardFieldRule = {
  node: (node: NormalizedNode) => boolean;
  path: RegExp;
  role: "schema_key" | "enum_or_selector" | "data_value";
  reasonCode: string;
  /** Selector values must match the pinned option list exactly. */
  values?: readonly string[];
  /** Values with a fixed generated form; any other value keeps its old role. */
  pattern?: RegExp;
};

function nodeOf(
  types: readonly string[],
  versions: readonly number[],
  when: (node: NormalizedNode) => boolean = () => true,
) {
  return (node: NormalizedNode) =>
    types.includes(node.type) &&
    versions.includes(node.typeVersion) &&
    when(node);
}

const postgresNode = nodeOf(
  ["n8n-nodes-base.postgres", "n8n-nodes-base.postgresTool"],
  [2, 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8],
);
const emailSendNode = nodeOf(["n8n-nodes-base.emailSend"], [2, 2.1]);
const ifFilterNode = nodeOf(["n8n-nodes-base.if"], [2, 2.1, 2.2, 2.3, 2.4]);
const scheduleNode = nodeOf(
  ["n8n-nodes-base.scheduleTrigger"],
  [1, 1.1, 1.2, 1.3, 1.4],
);
const formTriggerNode = nodeOf(["n8n-nodes-base.formTrigger"], [2.2, 2.3]);
const chatTriggerNode = nodeOf(
  ["@n8n/n8n-nodes-langchain.chatTrigger"],
  [1, 1.1],
);
const telegramNode = nodeOf(["n8n-nodes-base.telegram"], [1, 1.1, 1.2]);
const telegramMessageNode = nodeOf(
  ["n8n-nodes-base.telegram"],
  [1, 1.1, 1.2],
  (node) =>
    node.parameters.resource === undefined ||
    node.parameters.resource === "message",
);
const youTubeNode = nodeOf(["n8n-nodes-base.youTube"], [1]);
const youTubeVideoNode = nodeOf(
  ["n8n-nodes-base.youTube"],
  [1],
  (node) => node.parameters.resource === "video",
);
/**
 * n8n's tool generation (`convertNodeToAiTool` in
 * packages/cli/src/tool-generation/ai-tools.ts) appends `Tool` to a
 * usableAsTool node and adds `descriptionType` and `toolDescription` with one
 * definition for every type and version, so this matcher is not version-pinned.
 * At the pinned revision no n8n-nodes-base node is natively named `*Tool`.
 */
const generatedToolNode = (node: NormalizedNode) =>
  /^n8n-nodes-base\.[A-Za-z0-9]+Tool$/.test(node.type);
const filterOperandTypes = [
  "string",
  "number",
  "boolean",
  "array",
  "object",
  "dateTime",
  "any",
];
const filterOperations = [
  "exists",
  "notExists",
  "empty",
  "notEmpty",
  "equals",
  "notEquals",
  "contains",
  "notContains",
  "startsWith",
  "notStartsWith",
  "endsWith",
  "notEndsWith",
  "regex",
  "notRegex",
  "gt",
  "lt",
  "gte",
  "lte",
  "after",
  "before",
  "afterOrEquals",
  "beforeOrEquals",
  "true",
  "false",
  "lengthEquals",
  "lengthNotEquals",
  "lengthGt",
  "lengthLt",
  "lengthGte",
  "lengthLte",
];
const formFieldTypes = [
  "checkbox",
  "html",
  "date",
  "dropdown",
  "email",
  "file",
  "hiddenField",
  "number",
  "password",
  "radio",
  "text",
  "textarea",
];

/**
 * Standard fields seen in public workflows, checked against the pinned n8n
 * source. Data fields keep every recognizer; selectors only match exact options.
 */
const standardFieldRules: readonly StandardFieldRule[] = [
  {
    node: nodeOf(["n8n-nodes-base.stickyNote"], [1]),
    path: /^\/parameters\/color$/,
    role: "enum_or_selector",
    reasonCode: "sticky_note_color",
    // Presets 1-7 or a custom #RRGGBB colour.
    pattern: /^(?:[1-7]|#[0-9A-Fa-f]{6})$/,
  },
  {
    node: postgresNode,
    path: /^\/parameters\/operation$/,
    role: "enum_or_selector",
    reasonCode: "postgres_operation_enum",
    values: [
      "deleteTable",
      "executeQuery",
      "insert",
      "upsert",
      "select",
      "update",
    ],
  },
  {
    node: postgresNode,
    path: /^\/parameters\/(?:schema|table)\/mode$/,
    role: "enum_or_selector",
    reasonCode: "postgres_locator_mode",
    values: ["list", "name"],
  },
  {
    node: postgresNode,
    path: /^\/parameters\/(?:schema|table)\/(?:value|cachedResultName)$/,
    role: "data_value",
    reasonCode: "postgres_table_reference",
  },
  {
    node: postgresNode,
    path: /^\/parameters\/(?:columns\/mappingMode|dataMode)$/,
    role: "enum_or_selector",
    reasonCode: "postgres_mapping_mode",
    values: ["defineBelow", "autoMapInputData"],
  },
  {
    node: postgresNode,
    path: /^\/parameters\/options\/queryReplacement$/,
    role: "data_value",
    reasonCode: "postgres_query_parameters",
  },
  {
    node: generatedToolNode,
    path: /^\/parameters\/descriptionType$/,
    role: "enum_or_selector",
    reasonCode: "ai_tool_description_type",
    values: ["auto", "manual"],
  },
  {
    node: generatedToolNode,
    path: /^\/parameters\/toolDescription$/,
    role: "data_value",
    reasonCode: "ai_tool_description",
  },
  {
    node: emailSendNode,
    path: /^\/parameters\/operation$/,
    role: "enum_or_selector",
    reasonCode: "email_operation_enum",
    values: ["send", "sendAndWait"],
  },
  {
    node: emailSendNode,
    path: /^\/parameters\/emailFormat$/,
    role: "enum_or_selector",
    reasonCode: "email_format_enum",
    values: ["text", "html", "both"],
  },
  {
    node: emailSendNode,
    path: /^\/parameters\/(?:fromEmail|toEmail|subject|text|html|options\/ccEmail|options\/bccEmail)$/,
    role: "data_value",
    reasonCode: "email_message_data",
  },
  {
    node: ifFilterNode,
    path: /^\/parameters\/conditions\/combinator$/,
    role: "enum_or_selector",
    reasonCode: "filter_combinator",
    values: ["and", "or"],
  },
  {
    node: ifFilterNode,
    path: /^\/parameters\/conditions\/options\/typeValidation$/,
    role: "enum_or_selector",
    reasonCode: "filter_type_validation",
    values: ["strict", "loose"],
  },
  {
    node: ifFilterNode,
    path: /^\/parameters\/conditions\/conditions\/\d+\/id$/,
    role: "schema_key",
    reasonCode: "filter_condition_id",
    // n8n generates UUIDs; hand-written templates number them (condition-1).
    pattern:
      /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|condition[-_]\d{1,4})$/,
  },
  {
    node: ifFilterNode,
    path: /^\/parameters\/conditions\/conditions\/\d+\/operator\/(?:type|rightType)$/,
    role: "enum_or_selector",
    reasonCode: "filter_operand_type",
    values: filterOperandTypes,
  },
  {
    node: ifFilterNode,
    path: /^\/parameters\/conditions\/conditions\/\d+\/operator\/operation$/,
    role: "enum_or_selector",
    reasonCode: "filter_operation",
    values: filterOperations,
  },
  {
    node: ifFilterNode,
    path: /^\/parameters\/conditions\/conditions\/\d+\/(?:leftValue|rightValue)$/,
    role: "data_value",
    reasonCode: "filter_operand",
  },
  {
    node: scheduleNode,
    path: /^\/parameters\/rule\/interval\/\d+\/field$/,
    role: "enum_or_selector",
    reasonCode: "schedule_interval_unit",
    values: [
      "seconds",
      "minutes",
      "hours",
      "days",
      "weeks",
      "months",
      "cronExpression",
    ],
  },
  {
    node: scheduleNode,
    path: /^\/parameters\/rule\/interval\/\d+\/expression$/,
    role: "data_value",
    reasonCode: "schedule_cron_expression",
  },
  {
    node: formTriggerNode,
    path: /^\/parameters\/formFields\/values\/\d+\/fieldType$/,
    role: "enum_or_selector",
    reasonCode: "form_field_type",
    values: formFieldTypes,
  },
  {
    node: formTriggerNode,
    path: /^\/parameters\/responseMode$/,
    role: "enum_or_selector",
    reasonCode: "form_response_mode",
    values: ["onReceived", "lastNode"],
  },
  {
    node: formTriggerNode,
    path: /^\/parameters\/authentication$/,
    role: "enum_or_selector",
    reasonCode: "form_authentication_mode",
    values: ["basicAuth", "none"],
  },
  {
    node: formTriggerNode,
    path: /^\/parameters\/(?:formTitle|formDescription|formFields\/values\/\d+\/(?:fieldLabel|placeholder|acceptFileTypes|fieldOptions\/values\/\d+\/option))$/,
    role: "data_value",
    reasonCode: "form_definition_text",
  },
  {
    node: nodeOf(["n8n-nodes-base.form"], [1, 2.3, 2.4, 2.5]),
    path: /^\/parameters\/operation$/,
    role: "enum_or_selector",
    reasonCode: "form_page_operation",
    values: ["page", "completion"],
  },
  {
    node: chatTriggerNode,
    path: /^\/parameters\/authentication$/,
    role: "enum_or_selector",
    reasonCode: "chat_authentication_mode",
    values: ["basicAuth", "n8nUserAuth", "none"],
  },
  {
    node: chatTriggerNode,
    path: /^\/parameters\/mode$/,
    role: "enum_or_selector",
    reasonCode: "chat_trigger_mode",
    values: ["hostedChat", "webhook"],
  },
  {
    node: chatTriggerNode,
    path: /^\/parameters\/options\/responseMode$/,
    role: "enum_or_selector",
    reasonCode: "chat_response_mode",
    values: ["lastNode", "responseNode"],
  },
  {
    node: chatTriggerNode,
    path: /^\/parameters\/(?:initialMessages|options\/(?:title|subtitle|inputPlaceholder|customCss))$/,
    role: "data_value",
    reasonCode: "chat_interface_text",
  },
  {
    node: telegramNode,
    path: /^\/parameters\/resource$/,
    role: "enum_or_selector",
    reasonCode: "telegram_resource_enum",
    values: ["chat", "callback", "file", "message"],
  },
  {
    node: telegramMessageNode,
    path: /^\/parameters\/operation$/,
    role: "enum_or_selector",
    reasonCode: "telegram_message_operation",
    values: [
      "deleteMessage",
      "editMessageText",
      "pinChatMessage",
      "sendAnimation",
      "sendAudio",
      "sendChatAction",
      "sendDocument",
      "sendLocation",
      "sendMediaGroup",
      "sendMessage",
      "sendMessageDraft",
      "sendRichMessage",
      "sendRichMessageDraft",
      "sendAndWait",
      "sendPhoto",
      "sendSticker",
      "sendVideo",
      "unpinChatMessage",
    ],
  },
  {
    node: telegramNode,
    path: /^\/parameters\/(?:chatId|text|additionalFields\/[^/]+)$/,
    role: "data_value",
    reasonCode: "telegram_message_data",
  },
  {
    node: nodeOf(["@n8n/n8n-nodes-langchain.lmChatOpenAi"], [1.2]),
    path: /^\/parameters\/model\/mode$/,
    role: "enum_or_selector",
    reasonCode: "ai_model_locator_mode",
    values: ["list", "id"],
  },
  {
    node: nodeOf(["@n8n/n8n-nodes-langchain.lmChatOpenAi"], [1.2]),
    path: /^\/parameters\/model\/(?:value|cachedResultName)$/,
    role: "data_value",
    reasonCode: "ai_model_reference",
  },
  {
    node: nodeOf(["@n8n/n8n-nodes-langchain.lmChatGoogleGemini"], [1]),
    path: /^\/parameters\/modelName$/,
    role: "data_value",
    reasonCode: "ai_model_reference",
  },
  {
    node: nodeOf(["@n8n/n8n-nodes-langchain.agent"], [2, 2.1, 2.2]),
    path: /^\/parameters\/(?:text|options\/systemMessage)$/,
    role: "data_value",
    reasonCode: "ai_prompt_text",
  },
  {
    node: nodeOf(["@n8n/n8n-nodes-langchain.toolCode"], [1, 1.1, 1.2, 1.3]),
    path: /^\/parameters\/description$/,
    role: "data_value",
    reasonCode: "ai_tool_description",
  },
  {
    node: nodeOf(["n8n-nodes-base.dropbox"], [1]),
    path: /^\/parameters\/authentication$/,
    role: "enum_or_selector",
    reasonCode: "dropbox_authentication_mode",
    values: ["accessToken", "oAuth2"],
  },
  {
    node: youTubeNode,
    path: /^\/parameters\/resource$/,
    role: "enum_or_selector",
    reasonCode: "youtube_resource_enum",
    values: ["channel", "playlist", "playlistItem", "video", "videoCategory"],
  },
  {
    node: youTubeVideoNode,
    path: /^\/parameters\/operation$/,
    role: "enum_or_selector",
    reasonCode: "youtube_video_operation",
    values: ["delete", "get", "getAll", "rate", "update", "upload"],
  },
  {
    node: nodeOf(["n8n-nodes-base.httpRequest"], reviewedHttpVersions),
    path: /^\/parameters\/bodyParameters\/parameters\/\d+\/parameterType$/,
    role: "enum_or_selector",
    reasonCode: "http_multipart_parameter_type",
    values: ["formBinaryData", "formData"],
  },
  {
    node: nodeOf(["n8n-nodes-base.httpRequest"], reviewedHttpVersions),
    path: /^\/parameters\/bodyParameters\/parameters\/\d+\/inputDataFieldName$/,
    role: "data_value",
    reasonCode: "http_multipart_binary_field",
  },
];

function standardNodeFieldSemantics(
  node: NormalizedNode,
  path: string,
  value: string,
): FieldSemantics | undefined {
  // Expressions keep the template role, whatever field holds them.
  if (value.startsWith("=")) return undefined;
  for (const rule of standardFieldRules) {
    if (!rule.node(node) || !rule.path.test(path)) continue;
    if (rule.values && !rule.values.includes(value)) continue;
    if (rule.pattern && !rule.pattern.test(value)) continue;
    return semantics(rule.role, rule.reasonCode);
  }
  return undefined;
}

/**
 * These data fields were unclassified before 0.12.4 and were scanned as whole
 * text. They keep that scope even when the value parses as JSON, so object
 * keys stay visible to named-entity recognition.
 */
export const fullTextDataReasonCodes: ReadonlySet<string> = new Set([
  "webhook_route_path",
  "node_unrecognized_property",
  ...standardFieldRules
    .filter((rule) => rule.role === "data_value")
    .map((rule) => rule.reasonCode),
]);

/**
 * Roles come from a pinned node schema, never from uploaded labels or comments.
 * The only unversioned rules are the two fields n8n's tool generation adds to
 * every generated `*Tool` node (see `generatedToolNode`).
 */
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
  // n8n never reads node properties outside its node interface. Keep them as
  // data so every recognizer still runs, without reporting an unknown role.
  const nodeProperty = /^\/([^/]+)/.exec(path)?.[1];
  if (nodeProperty !== undefined && !nodeInterfaceProperties.has(nodeProperty))
    return semantics("data_value", "node_unrecognized_property");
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
      [1, 2, 2.1, 2.2, 2.3, 2.4].includes(node.typeVersion)) ||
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
  const standard = standardNodeFieldSemantics(node, path, field.value);
  if (standard) return standard;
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
