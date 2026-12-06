import type { NormalizedNode } from "./n8n.js";
import type { Context } from "./static-context.js";
import { hasExtendedSinkProfile } from "../rules/extended-sinks.js";
import { isReviewedAiNode } from "../rules/ai-flow.js";

export type BuiltinCapabilityProfile = {
  versions: ReadonlySet<number>;
  code: string;
};

const base = "n8n-nodes-base.";
const langchain = "@n8n/n8n-nodes-langchain.";

const entry = (
  name: string,
  versions: readonly number[],
  code: string,
): [string, BuiltinCapabilityProfile] => [
  base + name,
  { versions: new Set(versions), code },
];

/**
 * Single source of truth for pinned built-in node capability profiles shared
 * between `static-settings` dependency inventory and `static-flow` coverage.
 */
export const reviewedBuiltinProfiles: ReadonlyMap<
  string,
  BuiltinCapabilityProfile
> = new Map([
  entry("webhook", [2, 2.1, 2.2], "request_endpoint_capability"),
  entry(
    "httpRequest",
    [3, 4, 4.1, 4.2, 4.3, 4.4, 4.5],
    "outbound_http_capability",
  ),
  entry("postgres", [2.4, 2.5, 2.6, 2.8], "database_access_capability"),
  entry("if", [1, 2, 2.1, 2.2, 2.3, 2.4], "conditional_routing_capability"),
  entry(
    "respondToWebhook",
    [1, 1.1, 1.2, 1.3, 1.4, 1.5],
    "webhook_response_capability",
  ),
  entry("stickyNote", [1], "workflow_annotation_declared"),
  entry("manualTrigger", [1], "manual_trigger_capability"),
  entry(
    "executeWorkflowTrigger",
    [1, 1.1, 1.2, 1.3],
    "subworkflow_trigger_capability",
  ),
  entry(
    "scheduleTrigger",
    [1, 1.1, 1.2, 1.3, 1.4],
    "scheduled_trigger_capability",
  ),
  entry("errorTrigger", [1], "error_event_trigger_capability"),
  entry("noOp", [1], "pass_through_capability"),
  entry("set", [1, 2, 3, 3.1, 3.2, 3.3, 3.4, 3.5], "field_mapping_capability"),
  entry(
    "switch",
    [1, 2, 3, 3.1, 3.2, 3.3, 3.4, 3.5],
    "conditional_routing_capability",
  ),
  entry("merge", [1, 2, 2.1, 3, 3.1, 3.2], "item_merge_capability"),
  entry("wait", [1, 1.1], "execution_wait_or_resume_capability"),
  entry("aggregate", [1], "item_aggregation_capability"),
  entry(
    "extractFromFile",
    [1, 1.1, 1.2],
    "binary_content_extraction_capability",
  ),
  entry(
    "gmailTrigger",
    [1, 1.1, 1.2, 1.3, 1.4],
    "email_event_trigger_capability",
  ),
  entry(
    "telegramTrigger",
    [1, 1.1, 1.2, 1.3, 1.4, 1.5],
    "message_event_trigger_capability",
  ),
  entry("emailReadImap", [1, 2, 2.1, 2.2], "email_read_trigger_capability"),
  entry(
    "formTrigger",
    [1, 2, 2.1, 2.2, 2.3, 2.4, 2.5, 2.6],
    "form_input_trigger_capability",
  ),
  entry("gmail", [1, 2, 2.1, 2.2], "email_access_capability"),
  entry("emailSend", [1, 2, 2.1], "email_send_capability"),
  entry("telegram", [1, 1.1, 1.2], "message_access_capability"),
  entry(
    "slack",
    [1, 2, 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7],
    "message_access_capability",
  ),
  entry(
    "googleSheets",
    [1, 2, 3, 4, 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7],
    "spreadsheet_access_capability",
  ),
  entry("airtable", [1, 2, 2.1, 2.2], "record_store_access_capability"),
  entry("notion", [1, 2, 2.1, 2.2, 3], "document_store_access_capability"),
  entry("googleDocs", [1, 2], "document_access_capability"),
  entry("whatsApp", [1, 1.1], "message_access_capability"),
  entry("rssFeedRead", [1, 1.1, 1.2], "external_read_capability"),
  entry("limit", [1], "pass_through_capability"),
  entry("filter", [1, 2, 2.1, 2.2], "conditional_routing_capability"),
  entry("sort", [1], "item_aggregation_capability"),
  entry("removeDuplicates", [1, 1.1, 2], "item_aggregation_capability"),
  entry("splitOut", [1], "item_aggregation_capability"),
  entry("html", [1, 1.1, 1.2], "pass_through_capability"),
]);

const extensionReviewedExtras: ReadonlyMap<
  string,
  ReadonlySet<number>
> = new Map([
  [base + "code", new Set([1, 2])],
  [base + "executeCommand", new Set([1])],
  [base + "ssh", new Set([1])],
  [base + "readBinaryFile", new Set([1])],
  [base + "writeBinaryFile", new Set([1])],
  [base + "readWriteFile", new Set([1, 1.1])],
  [base + "executeWorkflow", new Set([1, 1.1, 1.2, 1.3, 1.4])],
  [base + "executeWorkflowTrigger", new Set([1, 1.1, 1.2, 1.3])],
  [base + "postgresTool", new Set([2.4, 2.5, 2.6, 2.8])],
  [base + "mySql", new Set([2, 2.1, 2.2, 2.3, 2.4])],
  [base + "microsoftSql", new Set([1, 1.1])],
]);

const reviewedExternalTriggerProfiles: ReadonlyMap<
  string,
  ReadonlySet<number>
> = new Map([
  [base + "gmailTrigger", new Set([1, 1.1, 1.2, 1.3, 1.4])],
  [base + "telegramTrigger", new Set([1, 1.1, 1.2, 1.3, 1.4, 1.5])],
  [base + "emailReadImap", new Set([1, 2, 2.1, 2.2])],
  [base + "formTrigger", new Set([1, 2, 2.1, 2.2, 2.3, 2.4, 2.5, 2.6])],
]);

function hasStandardExecution(node: NormalizedNode): boolean {
  return (
    node.raw.continueOnFail !== true &&
    (node.raw.onError === undefined || node.raw.onError === "stopWorkflow") &&
    node.raw.alwaysOutputData !== true &&
    node.raw.executeOnce !== true &&
    node.raw.rewireOutputLogTo === undefined
  );
}

/**
 * True only when the node's type, pinned `typeVersion`, and parameter mode are
 * covered by extension/value-flow analyzers so `static-flow` does not emit
 * redundant `opaque_node_effects` diagnostics. Local transforms (`sort`,
 * `limit`, `filter`, `removeDuplicates`, `splitOut`, `set`, `switch`, `merge`,
 * `aggregate`, `wait`, `if`, `noOp`, `stickyNote`, `stopAndError`,
 * `errorTrigger`) remain gated by `static-flow`'s `reviewedBasicEffect`.
 */
export function isExtensionReviewedNode(
  context: Context,
  node: NormalizedNode,
): boolean {
  if (hasExtendedSinkProfile(node)) return true;
  if (
    extensionReviewedExtras.get(node.type)?.has(node.typeVersion) &&
    hasStandardExecution(node)
  )
    return true;
  const hasUnsupportedEdge = context.unsupportedEdges.some(
    (edge) => edge.from === node.key || edge.to === node.key,
  );
  // A catalog response-origin profile does not inspect the request's effects.
  if (
    reviewedExternalTriggerProfiles.get(node.type)?.has(node.typeVersion) &&
    hasStandardExecution(node) &&
    !hasUnsupportedEdge
  )
    return true;
  if (node.type.startsWith(langchain) && isReviewedAiNode(context, node))
    return true;
  return false;
}
