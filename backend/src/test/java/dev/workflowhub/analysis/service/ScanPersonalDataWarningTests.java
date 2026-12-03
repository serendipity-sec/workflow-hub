package dev.workflowhub.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

class ScanPersonalDataWarningTests {
  private final ObjectMapper mapper = new ObjectMapper();

  @Test
  void detectsPIICategoryAndEvidenceCodesInBothRuleGroups() {
    assertThat(
            extract(
                report("medium", "pii", "candidate", "email_candidate", "[{\"findings\":[]}]"), 1))
        .isTrue();
    String extensionRule =
        "[{\"findings\":["
            + finding("medium", "egress", "supported_path", "personal_data_candidate_transferred")
            + "]}]";
    assertThat(extract(report("high", "pii", "candidate", "email_candidate", extensionRule), 2))
        .isTrue();
  }

  @Test
  void recognizesAnalyzableResultsWithoutAMediumPIICandidate() {
    assertThat(
            extract(
                report("high", "pii", "candidate", "email_candidate", "[{\"findings\":[]}]"), 1))
        .isFalse();
    assertThat(
            extract(
                report("info", "pii", "candidate", "email_candidate", "[{\"findings\":[]}]"), 0))
        .isFalse();
  }

  @Test
  void doesNotTreatMissingMalformedOrIncompleteEvidenceAsNegative() {
    assertThat(extract("{}", 0)).isNull();
    assertThat(extract("{\"status\":\"analyzed\",\"files\":[]}", 0)).isNull();
    assertThat(
            extract(
                report("unexpected", "pii", "candidate", "email_candidate", "[{\"findings\":[]}]"),
                1))
        .isNull();
    assertThat(extract(report("medium", "secrets", "candidate", "secret_candidate", "[{}]"), 1))
        .isNull();
    String nonCandidate =
        report("medium", "secrets", "candidate", "secret_candidate", "[{\"findings\":[]}]");
    assertThat(extract(nonCandidate, 2)).isNull();
    assertThat(extract(nonCandidate, null)).isNull();
  }

  @Test
  void keepsWarningUnknownWhenPersonalDataCoverageIsIncomplete() {
    String staticRule = coverageRule("CONTENT_PII_CANDIDATE", "pii", "checked", "");
    assertThat(
            extract(
                coverageReport(
                    staticRule, coverageRule("PRESIDIO_PII_CANDIDATES", "pii", "partial", "")),
                0))
        .isNull();
    assertThat(
            extract(
                coverageReport(
                    coverageRule("CONTENT_PII_CANDIDATE", "pii", "unsupported", ""),
                    coverageRule("PRESIDIO_PII_CANDIDATES", "pii", "checked", "")),
                0))
        .isNull();
    assertThat(
            extract(
                coverageReport(
                    staticRule, coverageRule("PRESIDIO_PII_CANDIDATES", "pii", "checked", "")),
                0))
        .isFalse();
    assertThat(
            extract(
                coverageReport(
                    staticRule,
                    coverageRule("CONTEXT_RUNTIME_EVIDENCE", "dependencies", "unsupported", "")
                        + ","
                        + coverageRule("PRESIDIO_PII_CANDIDATES", "pii", "checked", "")),
                0))
        .isFalse();
  }

  @Test
  void confirmsMediumCandidateEvenWhenPersonalDataCoverageIsPartial() {
    assertThat(
            extract(
                coverageReport(
                    coverageRule("CONTENT_PII_CANDIDATE", "pii", "checked", ""),
                    coverageRule(
                        "PRESIDIO_PII_CANDIDATES",
                        "pii",
                        "partial",
                        finding("medium", "pii", "candidate", "nlp_email_candidate"))),
                1))
        .isTrue();
  }

  private static String coverageReport(String baseRule, String extensionRules) {
    return """
        {"status":"partial","files":[{"base":{"status":"partial","rules":[%s]},
        "extensionRules":[%s]}]}
        """
        .formatted(baseRule, extensionRules);
  }

  private static String coverageRule(
      String ruleId, String category, String status, String findings) {
    return """
        {"ruleId":"%s","category":"%s","coverage":[{"status":"%s"}],"findings":[%s]}
        """
        .formatted(ruleId, category, status, findings);
  }

  private static String report(
      String severity, String category, String claim, String code, String extensionRules) {
    return """
        {"status":"analyzed","files":[{"base":{"status":"analyzed","rules":[{"findings":[%s]}]},
        "extensionRules":%s}]}
        """
        .formatted(finding(severity, category, claim, code), extensionRules);
  }

  private static String finding(String severity, String category, String claim, String code) {
    return """
        {"id":"%s","severity":"%s","category":"%s","claim":"%s","evidence":[{"code":"%s"}]}
        """
        .formatted(
            category.equals("egress") ? "b".repeat(64) : "a".repeat(64),
            severity,
            category,
            claim,
            code);
  }

  private Boolean extract(String assessment, Integer findingCount) {
    return ScanPersonalDataWarning.fromAssessment(mapper.readTree(assessment), findingCount);
  }
}
