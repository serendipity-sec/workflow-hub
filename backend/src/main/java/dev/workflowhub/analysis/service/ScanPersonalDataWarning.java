package dev.workflowhub.analysis.service;

import java.util.List;
import java.util.Set;
import tools.jackson.databind.JsonNode;

final class ScanPersonalDataWarning {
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

  static Boolean fromAssessment(JsonNode assessment, int findingCount) {
    if (findingCount == 0) {
      return false;
    }
    JsonNode files = assessment.path("files");
    if (!files.isArray()) {
      return null;
    }
    boolean hasFindings = false;
    for (JsonNode file : files) {
      for (JsonNode rules : List.of(file.path("base").path("rules"), file.path("extensionRules"))) {
        if (!rules.isArray()) {
          continue;
        }
        for (JsonNode rule : rules) {
          JsonNode findings = rule.path("findings");
          if (findings.isArray()) {
            for (JsonNode finding : findings) {
              if (isMediumPersonalDataCandidate(finding)) {
                return true;
              }
              hasFindings |= finding.path("severity").isString();
            }
          }
        }
      }
    }
    return hasFindings ? Boolean.FALSE : null;
  }

  private static boolean isMediumPersonalDataCandidate(JsonNode finding) {
    if (!"medium".equals(finding.path("severity").stringValue(""))) {
      return false;
    }
    if ("pii".equals(finding.path("category").stringValue(""))
        && "candidate".equals(finding.path("claim").stringValue(""))) {
      return true;
    }
    for (JsonNode evidence : finding.path("evidence")) {
      if (PERSONAL_DATA_EVIDENCE.contains(evidence.path("code").stringValue(""))) {
        return true;
      }
    }
    return false;
  }
}
