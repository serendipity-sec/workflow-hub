package dev.workflowhub.workflow.service;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** 워크플로 값을 복사하지 않고 허용된 구조만 담은 새 표현을 만든다. */
@Component
public class GuideSanitizer {
  private static final Set<String> PARAMETER_NAMES =
      Set.of(
          "url",
          "method",
          "authentication",
          "resource",
          "operation",
          "options",
          "contentType",
          "sendBody",
          "sendHeaders",
          "sendQuery",
          "queryParameters",
          "headerParameters",
          "bodyParameters",
          "jsCode",
          "language");
  private static final Set<String> NODE_TYPES =
      Set.of(
          "n8n-nodes-base.webhook",
          "n8n-nodes-base.httpRequest",
          "n8n-nodes-base.code",
          "n8n-nodes-base.set",
          "n8n-nodes-base.if",
          "n8n-nodes-base.switch",
          "n8n-nodes-base.scheduleTrigger",
          "n8n-nodes-base.manualTrigger",
          "n8n-nodes-base.postgres",
          "n8n-nodes-base.googleSheets",
          "n8n-nodes-base.slack",
          "n8n-nodes-base.respondToWebhook",
          "n8n-nodes-base.merge",
          "n8n-nodes-base.noOp");
  private static final Set<String> CREDENTIAL_TYPES =
      Set.of(
          "httpBasicAuth",
          "httpHeaderAuth",
          "httpQueryAuth",
          "oAuth2Api",
          "postgres",
          "googleSheetsOAuth2Api",
          "slackApi");
  private static final Set<String> FINDING_CATEGORIES =
      Set.of(
          "secrets",
          "pii",
          "request_auth",
          "egress",
          "ssrf",
          "sql",
          "code_execution",
          "transport",
          "output",
          "dependencies");
  private static final Set<String> FINDING_SEVERITIES = Set.of("info", "low", "medium", "high");
  private final JsonMapper mapper;

  public GuideSanitizer(JsonMapper mapper) {
    this.mapper = mapper;
  }

  public String sanitize(JsonNode input, JsonNode scanWarnings) {
    List<Map<String, Object>> nodes = new ArrayList<>();
    Map<String, Integer> nodeNames = new HashMap<>();
    JsonNode sourceNodes = input.path("nodes");
    if (sourceNodes.isArray()) {
      for (JsonNode node : sourceNodes) {
        int index = nodes.size();
        if (node.path("name").isTextual()) nodeNames.put(node.path("name").asText(), index);
        String type = node.path("type").asText("");
        // 커뮤니티 노드 타입 문자열에는 임의의 비공개 데이터가 들어갈 수 있다.
        if (!NODE_TYPES.contains(type)) type = "unknown";
        List<String> parameters = new ArrayList<>();
        JsonNode p = node.path("parameters");
        if (p.isObject())
          p.propertyNames()
              .forEach(
                  name -> {
                    if (PARAMETER_NAMES.contains(name)) parameters.add(name);
                  });
        List<String> credentials = new ArrayList<>();
        JsonNode c = node.path("credentials");
        if (c.isObject())
          c.propertyNames()
              .forEach(
                  name -> {
                    if (CREDENTIAL_TYPES.contains(name)) credentials.add(name);
                  });
        nodes.add(
            Map.of(
                "id",
                index,
                "type",
                type,
                "parameterNames",
                parameters,
                "credentialTypes",
                credentials));
      }
    }
    List<Map<String, Integer>> edges = new ArrayList<>();
    JsonNode connections = input.path("connections");
    if (connections.isObject())
      connections
          .properties()
          .forEach(
              entry -> {
                Integer from = nodeNames.get(entry.getKey());
                if (from == null || !entry.getValue().isObject()) return;
                entry
                    .getValue()
                    .properties()
                    .forEach(
                        kind -> {
                          if (!kind.getValue().isArray()) return;
                          for (JsonNode output : kind.getValue())
                            if (output.isArray())
                              for (JsonNode edge : output) {
                                Integer to = nodeNames.get(edge.path("node").asText());
                                if (to != null) edges.add(Map.of("from", from, "to", to));
                              }
                        });
              });
    // 계약에 정의된 경고 범주와 심각도만 복사하고 자유 문자열은 넣지 않는다.
    Map<String, Object> warnings = new HashMap<>();
    for (String key : List.of("findingCount", "highRiskFindingCount", "analysisGapCount")) {
      JsonNode value = scanWarnings == null ? null : scanWarnings.get(key);
      if (value != null
          && value.isIntegralNumber()
          && value.canConvertToInt()
          && value.asInt() >= 0) warnings.put(key, value.asInt());
    }
    List<Map<String, String>> findings = new ArrayList<>();
    if (scanWarnings != null && scanWarnings.path("findings").isArray()) {
      for (JsonNode finding : scanWarnings.path("findings")) {
        String category = finding.path("category").asText("");
        String severity = finding.path("severity").asText("");
        if (FINDING_CATEGORIES.contains(category) && FINDING_SEVERITIES.contains(severity)) {
          findings.add(Map.of("category", category, "severity", severity));
        }
      }
    }
    warnings.put("findings", findings);
    return mapper.writeValueAsString(
        Map.of("nodes", nodes, "connections", edges, "scanWarnings", warnings));
  }
}
