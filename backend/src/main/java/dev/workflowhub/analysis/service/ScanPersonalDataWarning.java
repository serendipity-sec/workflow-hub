package dev.workflowhub.analysis.service;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;

final class ScanPersonalDataWarning {
  private static final Set<String> ASSESSMENT_STATUSES =
      Set.of("analyzed", "partial", "unsupported");
  private static final Set<String> SEVERITIES = Set.of("info", "low", "medium", "high");
  private static final Set<String> CATEGORIES =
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
  private static final String STATIC_PERSONAL_DATA_RULE = "CONTENT_PII_CANDIDATE";
  private static final String NATIVE_PERSONAL_DATA_RULE = "PRESIDIO_PII_CANDIDATES";
  private static final Set<String> PERSONAL_DATA_RULE_IDS =
      Set.of(STATIC_PERSONAL_DATA_RULE, NATIVE_PERSONAL_DATA_RULE);
  private static final Set<String> COMPLETE_COVERAGE = Set.of("checked", "not_applicable");
  private static final Set<String> CLAIMS = Set.of("configuration", "candidate", "supported_path");
  private static final Pattern FINDING_ID = Pattern.compile("[a-f0-9]{64}");
  private static final Pattern EVIDENCE_CODE = Pattern.compile("[a-z][a-z0-9_]{0,79}");
  private static final Set<String> PERSONAL_DATA_EVIDENCE =
      Set.of(
          "personal_data_candidate_transferred",
          "personal_data_candidate_in_error_payload",
          "ai_prompt_to_model_pii_candidate",
          "ai_document_to_embedding_pii_candidate",
          "ai_document_to_vector_store_pii_candidate",
          "ai_query_to_embedding_pii_candidate",
          "ai_query_to_vector_store_pii_candidate");

  private ScanPersonalDataWarning() {}

  static Boolean fromAssessment(JsonNode assessment, Integer findingCount) {
    JsonNode files = assessment.path("files");
    if (!ASSESSMENT_STATUSES.contains(assessment.path("status").stringValue(""))
        || !files.isArray()
        || files.isEmpty()) {
      return null;
    }
    boolean complete = true;
    int nonObservationCount = 0;
    for (JsonNode file : files) {
      JsonNode base = file.path("base");
      JsonNode baseRules = base.path("rules");
      JsonNode extensionRules = file.path("extensionRules");
      // The legacy and current worker contracts require both PII rules for every assessed file.
      if (!ASSESSMENT_STATUSES.contains(base.path("status").stringValue(""))
          || !containsPersonalDataRule(baseRules, STATIC_PERSONAL_DATA_RULE)
          || !containsPersonalDataRule(extensionRules, NATIVE_PERSONAL_DATA_RULE)) {
        complete = false;
      }
      // The service report counts each finding ID once per file and excludes observations.
      Set<String> findingIds = new HashSet<>();
      for (JsonNode rules : List.of(baseRules, extensionRules)) {
        if (!rules.isArray() || rules.isEmpty()) {
          complete = false;
          continue;
        }
        for (JsonNode rule : rules) {
          if (isPersonalDataRule(rule) && !hasCompleteCoverage(rule.path("coverage"))) {
            complete = false;
          }
          JsonNode findings = rule.path("findings");
          if (!findings.isArray()) {
            complete = false;
            continue;
          }
          for (JsonNode finding : findings) {
            Boolean candidate = isMediumPersonalDataCandidate(finding);
            if (Boolean.TRUE.equals(candidate)) {
              return true;
            }
            if (candidate == null) {
              complete = false;
            } else if (!"info".equals(finding.path("severity").stringValue(""))) {
              findingIds.add(finding.path("id").stringValue(""));
            }
          }
        }
      }
      nonObservationCount += findingIds.size();
    }
    if (complete && findingCount != null && nonObservationCount == findingCount) {
      return false;
    }
    return null;
  }

  private static boolean containsPersonalDataRule(JsonNode rules, String ruleId) {
    for (JsonNode rule : rules) {
      if (ruleId.equals(rule.path("ruleId").stringValue(""))
          && "pii".equals(rule.path("category").stringValue(""))) {
        return true;
      }
    }
    return false;
  }

  private static boolean isPersonalDataRule(JsonNode rule) {
    return "pii".equals(rule.path("category").stringValue(""))
        || PERSONAL_DATA_RULE_IDS.contains(rule.path("ruleId").stringValue(""));
  }

  private static boolean hasCompleteCoverage(JsonNode coverage) {
    if (!coverage.isArray() || coverage.isEmpty()) {
      return false;
    }
    for (JsonNode entry : coverage) {
      if (!COMPLETE_COVERAGE.contains(entry.path("status").stringValue(""))) {
        return false;
      }
    }
    return true;
  }

  private static Boolean isMediumPersonalDataCandidate(JsonNode finding) {
    String severity = finding.path("severity").stringValue("");
    String category = finding.path("category").stringValue("");
    String claim = finding.path("claim").stringValue("");
    JsonNode evidence = finding.path("evidence");
    if (!SEVERITIES.contains(severity)
        || !CATEGORIES.contains(category)
        || !CLAIMS.contains(claim)
        || !FINDING_ID.matcher(finding.path("id").stringValue("")).matches()
        || !evidence.isArray()
        || evidence.isEmpty()) {
      return null;
    }
    boolean personalData = "pii".equals(category) && "candidate".equals(claim);
    for (JsonNode entry : evidence) {
      String code = entry.path("code").stringValue("");
      if (!EVIDENCE_CODE.matcher(code).matches()) {
        return null;
      }
      personalData |= PERSONAL_DATA_EVIDENCE.contains(code);
    }
    return "medium".equals(severity) && personalData;
  }
}
