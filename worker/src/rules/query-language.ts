import type { Context } from "../workflow/static-context.js";
import { isObject } from "../workflow/static-context.js";
import type { ValueFlow } from "../workflow/value-flow.js";
import {
  buildValueFlow,
  unionValues,
  valueFlowLimits,
} from "../workflow/value-flow.js";
import { reviewedHttpVersions } from "../workflow/field-semantics.js";
import {
  parameterTemplate,
  type ParameterTemplate,
} from "../workflow/parameter-template.js";
import { parseExpressionAt } from "acorn";
import {
  locationFor,
  stableId,
  type RuleResult,
} from "../contracts/static-contract.js";

/** Closed finite alternatives cannot carry arbitrary runtime query syntax.
 * Tests/conditions may depend on input, but every returned branch is a literal.
 * Dates are supported only when an exact global Date normalization emits ISO
 * YYYY-MM-DD inside a Visualization date literal; arbitrary formatters are gaps. */
function boundedQueryValues(
  text: string,
  template?: ParameterTemplate,
): boolean {
  const p = template ?? parameterTemplate(text);
  if (p.malformed || !p.holes.length || p.holes.length > 128) return false;
  return p.holes.every((h) => {
    try {
      const root = parseExpressionAt(h.expression.slice(2, -2), 0, {
        ecmaVersion: "latest",
      });
      let budget = 64;
      const finite = (raw: unknown): boolean => {
        if (--budget < 0 || !isObject(raw)) return false;
        if (raw.type === "Literal")
          return (
            typeof raw.value === "string" ||
            typeof raw.value === "boolean" ||
            (typeof raw.value === "number" && Number.isFinite(raw.value))
          );
        if (raw.type === "ConditionalExpression")
          return finite(raw.consequent) && finite(raw.alternate);
        if (raw.type === "BinaryExpression" && raw.operator === "+")
          return finite(raw.left) && finite(raw.right);
        return false;
      };
      if (finite(root)) return true;
      const source = h.expression.slice(2, -2).trim();
      return (
        /\bdate\s*['"]$/.test(p.text.slice(0, h.offset)) &&
        /^['"]/.test(p.text.slice(h.end)) &&
        /^new Date\(\$json(?:\.[A-Za-z_$][\w$]*)+\)\.toISOString\(\)\.slice\(0,\s*10\)$/.test(
          source,
        )
      );
    } catch {
      return false;
    }
  });
}

/** WHATWG URL parsing removes raw ASCII tabs/newlines from URL data. Preserve
 * expression source and rebuild its offsets; encoded controls stay encoded. */
const normalizeUrlData = (value: string) => value.replace(/[\t\r\n]/g, "");
function normalizeUrlLiterals(source: ParameterTemplate): ParameterTemplate {
  let text = "",
    cursor = 0;
  const holes: ParameterTemplate["holes"] = [];
  for (const hole of source.holes) {
    text += normalizeUrlData(source.text.slice(cursor, hole.offset));
    const offset = text.length;
    text += source.text.slice(hole.offset, hole.end);
    holes.push({ ...hole, offset, end: text.length });
    cursor = hole.end;
  }
  text += normalizeUrlData(source.text.slice(cursor));
  return { ...source, text, holes };
}

function isVisualizationEndpoint(raw: string): boolean {
  try {
    const endpoint = new URL(raw);
    return (
      endpoint.protocol === "https:" &&
      endpoint.hostname === "docs.google.com" &&
      /^\/(?:a\/[^/]+\/)?spreadsheets\/d\/[^/]+\/gviz\/tq\/?$/.test(
        endpoint.pathname,
      )
    );
  } catch {
    return false;
  }
}

/** Google Visualization 0.7 is not SQL; URL encoding is transport, not a guard. */
export function analyzeQueryLanguage(
  context: Context,
  flow: ValueFlow = buildValueFlow(context),
): RuleResult[] {
  const result: RuleResult = {
    ruleId: "GOOGLE_VISUALIZATION_QUERY",
    category: "sql",
    profileVersion: "1.0.0",
    coverage: [],
    findings: [],
    diagnostics: [],
  };
  for (const node of context.nodes) {
    if (node.type !== "n8n-nodes-base.httpRequest") continue;
    const p = node.parameters;
    const url = typeof p.url === "string" ? p.url : "";
    const originalTemplate = normalizeUrlLiterals(parameterTemplate(url));
    let urlTemplate = originalTemplate;
    // Resolve fixed path pieces before locating actual URL query delimiters.
    // Keep only original expression holes: braces emitted by a fixed value are
    // URL data, never a second n8n evaluation pass.
    if (
      originalTemplate.text.includes("docs.google.com") &&
      originalTemplate.holes.length
    ) {
      let view = originalTemplate.text;
      for (const hole of [...originalTemplate.holes].reverse())
        view =
          view.slice(0, hole.offset) +
          "_".repeat(hole.end - hole.offset) +
          view.slice(hole.end);
      const query = view.indexOf("?");
      const hash = view.indexOf("#");
      const fragmentOffset = hash < 0 ? view.length : hash;
      const pathEnd =
        query < 0 ? fragmentOffset : Math.min(query, fragmentOffset);
      let text = "",
        cursor = 0;
      const holes: ParameterTemplate["holes"] = [];
      for (const hole of originalTemplate.holes) {
        text += originalTemplate.text.slice(cursor, hole.offset);
        const value =
          hole.offset < fragmentOffset
            ? flow.resolveExpression(node.key, hole.expression.slice(2, -2))
            : undefined;
        if (
          value?.status === "resolved" &&
          typeof value.constant === "string" &&
          (hole.offset < pathEnd ||
            /[=&#]/.test(normalizeUrlData(value.constant))) &&
          text.length +
            value.constant.length +
            originalTemplate.text.length -
            hole.end <=
            valueFlowLimits.expressionCharacters
        )
          text += value.constant;
        else {
          const offset = text.length;
          text += originalTemplate.text.slice(hole.offset, hole.end);
          holes.push({ ...hole, offset, end: text.length });
        }
        cursor = hole.end;
      }
      text += originalTemplate.text.slice(cursor);
      urlTemplate = normalizeUrlLiterals({
        text,
        holes,
        malformed: originalTemplate.malformed,
      });
    }
    const fields: {
      pointer: string;
      value: string;
      template?: ParameterTemplate;
    }[] = [];
    // Pinned HTTP V3 execute() defaults sendQuery=false and specifyQuery=keypair.
    // Saved inactive collections do not become transmitted query parameters.
    const sendValue =
      p.sendQuery === undefined
        ? false
        : typeof p.sendQuery === "boolean"
          ? p.sendQuery
          : typeof p.sendQuery === "string" && p.sendQuery.startsWith("=")
            ? flow.resolve(node.key, p.sendQuery).constant
            : undefined;
    const modeValue =
      p.specifyQuery === undefined
        ? "keypair"
        : typeof p.specifyQuery === "string" && !p.specifyQuery.startsWith("=")
          ? p.specifyQuery
          : typeof p.specifyQuery === "string"
            ? flow.resolve(node.key, p.specifyQuery).constant
            : undefined;
    const sendKnown = typeof sendValue === "boolean";
    const modeKnown = modeValue === "keypair" || modeValue === "json";
    const dynamicJson =
      sendValue !== false &&
      (modeValue === "json" || !modeKnown) &&
      typeof p.jsonQuery === "string" &&
      p.jsonQuery.startsWith("=") &&
      typeof flow.resolve(node.key, p.jsonQuery).constant !== "string";
    let queryNameUnresolved = false;
    if (
      sendValue !== false &&
      (modeValue === "keypair" || !modeKnown) &&
      isObject(p.queryParameters) &&
      Array.isArray(p.queryParameters.parameters)
    ) {
      p.queryParameters.parameters.forEach((entry, index) => {
        if (!isObject(entry) || typeof entry.name !== "string") return;
        const name = entry.name.startsWith("=")
          ? flow.resolve(node.key, entry.name).constant
          : entry.name;
        if (name === undefined) queryNameUnresolved = true;
        if (name !== "tq") return;
        // The pinned HTTP keypair reducer overwrites the same key before v4.3.
        if ([3, 4, 4.1, 4.2].includes(node.typeVersion)) fields.length = 0;
        if (typeof entry.value !== "string") {
          queryNameUnresolved = true;
          return;
        }
        fields.push({
          pointer: `/parameters/queryParameters/parameters/${index}/value`,
          value: entry.value,
        });
      });
    }
    // 구분자는 확정된 URL 데이터에서만 읽는다. URL decoding으로
    // 새로 나타난 {{ }}를 n8n 표현식으로 만들거나 코드의 +를 바꾸지 않는다.
    let queryView = urlTemplate.text;
    for (const hole of [...urlTemplate.holes].reverse())
      queryView =
        queryView.slice(0, hole.offset) +
        "_".repeat(hole.end - hole.offset) +
        queryView.slice(hole.end);
    const queryStart = queryView.indexOf("?");
    const fragment = queryView.indexOf("#");
    let urlQueryUnresolved = urlTemplate.holes.some((hole) => {
      if (
        (queryStart >= 0 && hole.offset >= queryStart) ||
        (fragment >= 0 && hole.offset >= fragment)
      )
        return false;
      return isVisualizationEndpoint(queryView.slice(0, hole.offset));
    });
    if (
      queryStart >= 0 &&
      isVisualizationEndpoint(queryView.slice(0, queryStart))
    )
      for (const hole of urlTemplate.holes) {
        if (
          hole.offset <= queryStart ||
          (fragment >= 0 && hole.offset >= fragment)
        )
          continue;
        const segment =
          queryView
            .slice(queryStart + 1, hole.offset)
            .split("&")
            .at(-1) ?? "";
        if (segment.startsWith("tq=")) continue;
        const value = flow.resolveExpression(
          node.key,
          hole.expression.slice(2, -2),
        );
        if (
          value.status !== "resolved" ||
          !(
            value.constant === null ||
            ["string", "number", "boolean"].includes(typeof value.constant)
          )
        ) {
          urlQueryUnresolved = true;
          break;
        }
      }
    const queryText = queryView.slice(
      queryStart < 0 ? queryView.length : queryStart,
      fragment < 0 ? undefined : fragment,
    );
    if (urlTemplate.text.startsWith("https://docs.google.com/")) {
      for (const segment of queryText.matchAll(/[?&]([^&#=]+)(?=[&#]|$)/g)) {
        const start = queryStart + segment.index + 1;
        const end = start + segment[1]!.length;
        if (
          urlTemplate.holes.some(
            (hole) => hole.offset < end && hole.end > start,
          )
        ) {
          urlQueryUnresolved = true;
          break;
        }
      }
    }
    let queryNameCharacters = 0;
    const decode = (value: string) =>
      decodeURIComponent(value.replace(/\+/g, " "));
    for (const match of queryText.matchAll(/[?&]([^=&#]+)=([^&#]*)/g)) {
      const matchOffset = queryStart + match.index;
      let name: string;
      try {
        const nameStart = matchOffset + 1;
        const nameEnd = nameStart + match[1]!.length;
        const nameHoles = urlTemplate.holes.filter(
          (hole) => hole.offset < nameEnd && hole.end > nameStart,
        );
        // Normalized literals may form {{ }} data. Evaluate only original
        // holes, never parse the reconstructed query name as a new template.
        let rawName: string | undefined = "";
        const appendName = (value: string) => {
          if (rawName === undefined) return;
          if (
            rawName.length + value.length >
              valueFlowLimits.expressionCharacters ||
            queryNameCharacters + value.length >
              valueFlowLimits.expressionCharacters
          ) {
            rawName = undefined;
            return;
          }
          queryNameCharacters += value.length;
          // Charge original work before normalization, so repeated cached
          // control-only strings cannot evade the inference work budget.
          rawName += normalizeUrlData(value);
        };
        let cursor = nameStart;
        for (const hole of nameHoles) {
          if (hole.offset < nameStart || hole.end > nameEnd) {
            rawName = undefined;
            break;
          }
          const value = flow.resolveExpression(
            node.key,
            hole.expression.slice(2, -2),
          );
          if (
            value.status !== "resolved" ||
            typeof value.constant !== "string" ||
            /[=&#]/.test(normalizeUrlData(value.constant))
          ) {
            rawName = undefined;
            break;
          }
          appendName(urlTemplate.text.slice(cursor, hole.offset));
          appendName(value.constant);
          cursor = hole.end;
        }
        if (rawName !== undefined)
          appendName(urlTemplate.text.slice(cursor, nameEnd));
        if (typeof rawName !== "string") {
          queryNameUnresolved = true;
          continue;
        }
        name = decode(rawName);
      } catch {
        urlQueryUnresolved = true;
        continue;
      }
      if (name !== "tq") continue;
      const start = matchOffset + match[0].length - match[2]!.length;
      const end = start + match[2]!.length;
      const holes: ParameterTemplate["holes"] = [];
      let decoded = "",
        cursor = start;
      try {
        for (const hole of urlTemplate.holes.filter(
          (h) => h.offset >= start && h.end <= end,
        )) {
          decoded += decode(urlTemplate.text.slice(cursor, hole.offset));
          const offset = decoded.length;
          decoded += hole.expression;
          holes.push({ ...hole, offset, end: decoded.length });
          cursor = hole.end;
        }
        decoded += decode(urlTemplate.text.slice(cursor, end));
        fields.push({
          pointer: "/parameters/url",
          value: (url.startsWith("=") ? "=" : "") + decoded,
          template: { text: decoded, holes, malformed: urlTemplate.malformed },
        });
      } catch {
        urlQueryUnresolved = true;
      }
    }
    if (
      !fields.length &&
      !dynamicJson &&
      !urlQueryUnresolved &&
      !queryNameUnresolved
    )
      continue;
    const diagnosticIds: string[] = [];
    const findingIds: string[] = [];
    const diag = (code: string) => {
      const location = locationFor(node, "/parameters");
      const id = stableId(result.ruleId, location, code);
      if (!result.diagnostics.some((d) => d.id === id))
        result.diagnostics.push({ id, code, location });
      if (!diagnosticIds.includes(id)) diagnosticIds.push(id);
    };
    const pathEnd = Math.min(
      queryStart < 0 ? urlTemplate.text.length : queryStart,
      fragment < 0 ? urlTemplate.text.length : fragment,
    );
    const dynamicPath = urlTemplate.holes.some((hole) => hole.offset < pathEnd);
    let endpointText = urlTemplate.text;
    for (const hole of [...urlTemplate.holes].reverse()) {
      endpointText =
        endpointText.slice(0, hole.offset) +
        "N8N_DYNAMIC" +
        endpointText.slice(hole.end);
    }
    const fixedEndpoint = isVisualizationEndpoint(endpointText);
    if (!sendKnown || (sendValue !== false && !modeKnown))
      diag("query_language_query_activation_unresolved");
    if (dynamicJson) diag("query_language_json_mapping_unresolved");
    if (urlQueryUnresolved) diag("query_language_context_unresolved");
    if (queryNameUnresolved) diag("query_language_parameter_name_unresolved");
    if (!reviewedHttpVersions.includes(node.typeVersion))
      diag("query_language_node_version_unresolved");
    if (!fixedEndpoint || dynamicPath) {
      diag("query_language_endpoint_unresolved");
    }
    if (fixedEndpoint)
      for (const field of fields.slice(0, 128)) {
        const parsed = field.template ?? parameterTemplate(field.value);
        const parts = field.template?.holes.map((hole) =>
          flow.resolveExpression(node.key, hole.expression.slice(2, -2)),
        );
        const value = parts
          ? parts.length
            ? unionValues(parts, node.key)
            : flow.resolve(node.key, "")
          : flow.resolve(node.key, field.value);
        if (parsed.malformed) diag("query_language_context_unresolved");
        if (value.status !== "resolved")
          diag("query_language_provenance_unresolved");
        // Constants (including a finite branch resolved to one literal) cannot be
        // structurally influenced by runtime input. No generic SQL guard applies.
        if (typeof value.constant === "string" && value.status === "resolved")
          continue;
        if (
          parts?.every(
            (part) =>
              part.status === "resolved" &&
              (part.constant === null ||
                ["string", "number", "boolean"].includes(typeof part.constant)),
          )
        )
          continue;
        if (boundedQueryValues(field.value, field.template)) continue;
        if (!parsed.holes.length) continue;
        const location = locationFor(node, field.pointer);
        const code = "query_language_input_candidate";
        const id = stableId(result.ruleId, location, code);
        const extra = value.transforms.some(
          (t) => t.kind === "url_component_encoding",
        )
          ? ["query_url_encoding_is_not_protection"]
          : [];
        const evidence = [
          { code, location },
          ...extra.map((code) => ({ code, location })),
        ];
        for (const origin of value.origins.slice(0, 8)) {
          const source = context.nodeByKey.get(origin.nodeKey);
          if (source)
            evidence.push({
              code: "declared_value_origin",
              location: locationFor(source),
            });
        }
        if (!result.findings.some((f) => f.id === id))
          result.findings.push({
            id,
            ruleId: result.ruleId,
            category: "sql",
            severity: "medium",
            claim: "candidate",
            location,
            evidence,
            assumptions: [
              "static_definition_only",
              "google_query_language_not_database_sql",
              "execution_and_sheet_access_unverified",
              ...(node.disabled ? ["node_disabled_in_file"] : []),
            ],
            remediation: {
              code: "restrict_query_structure",
              checks: [
                "use_fixed_query_structure",
                "validate_allowed_values_for_query_context",
                "rescan_changed_file",
              ],
            },
          });
        if (!findingIds.includes(id)) findingIds.push(id);
      }
    if (fields.length > 128) diag("query_language_field_limit");
    result.coverage.push({
      location: locationFor(node),
      status: diagnosticIds.length ? "partial" : "checked",
      findingIds,
      diagnosticIds,
    });
  }
  if (!result.coverage.length)
    result.coverage.push({
      location: { nodeKey: null, pointer: "" },
      status: "not_applicable",
      findingIds: [],
      diagnosticIds: [],
    });
  // Several individually bounded nodes can still exceed the shared rule schema.
  // Keep known candidates and explicitly mark the truncated scope as partial.
  if (result.findings.length > 240 || result.diagnostics.length > 240) {
    result.findings = result.findings.slice(0, 240);
    result.diagnostics = result.diagnostics.slice(0, 240);
    const location = { nodeKey: null, pointer: "" };
    const code = "query_language_field_limit";
    const id = stableId(result.ruleId, location, code);
    result.diagnostics.push({ id, code, location });
    const findingIds = new Set(result.findings.map((finding) => finding.id));
    const diagnosticIds = new Set(
      result.diagnostics.map((diagnostic) => diagnostic.id),
    );
    for (const scope of result.coverage) {
      scope.findingIds = scope.findingIds.filter((key) => findingIds.has(key));
      scope.diagnosticIds = scope.diagnosticIds.filter((key) =>
        diagnosticIds.has(key),
      );
      scope.diagnosticIds.push(id);
      scope.status = "partial";
    }
  }
  return [result];
}
