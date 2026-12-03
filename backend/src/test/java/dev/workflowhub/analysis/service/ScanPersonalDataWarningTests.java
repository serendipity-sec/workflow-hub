package dev.workflowhub.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

class ScanPersonalDataWarningTests {
  private static final String STATIC_PII_CHECKED = staticPii("checked", "");
  private static final String PRESIDIO_CHECKED = presidio("checked", "");
  private static final String SECRETS_CHECKED =
      rule("CONTENT_SECRET_CANDIDATE", "secrets", "checked", "");
  private static final String DEPENDENCIES_UNSUPPORTED =
      rule("CONTEXT_RUNTIME_EVIDENCE", "dependencies", "unsupported", "");

  private final ObjectMapper mapper = new ObjectMapper();

  @Test
  void detectsPIICategoryAndEvidenceCodesInBothRuleGroups() {
    assertThat(
            extract(
                assessment(
                    file(
                        staticPii(
                            "checked", finding("medium", "pii", "candidate", "email_candidate")),
                        PRESIDIO_CHECKED)),
                1))
        .isTrue();
    String outbound =
        rule(
            "N8N_EXTENDED_OUTBOUND_DATA",
            "egress",
            "checked",
            finding("medium", "egress", "supported_path", "personal_data_candidate_transferred"));
    assertThat(extract(assessment(file(STATIC_PII_CHECKED, PRESIDIO_CHECKED + "," + outbound)), 1))
        .isTrue();
  }

  @Test
  void recognizesAnalyzableResultsWithoutAMediumPIICandidate() {
    String highPii = staticPii("checked", finding("high", "pii", "candidate", "email_candidate"));
    assertThat(extract(assessment(file(highPii, PRESIDIO_CHECKED)), 1)).isFalse();
    String piiObservation =
        staticPii("checked", finding("info", "pii", "candidate", "email_candidate"));
    assertThat(extract(assessment(file(piiObservation, PRESIDIO_CHECKED)), 0)).isFalse();
  }

  @Test
  void doesNotTreatMissingMalformedOrIncompleteEvidenceAsNegative() {
    assertThat(extract("{}", 0)).isNull();
    assertThat(extract("{\"status\":\"analyzed\",\"files\":[]}", 0)).isNull();
    String malformedPii =
        staticPii("checked", finding("unexpected", "pii", "candidate", "email_candidate"));
    assertThat(extract(assessment(file(malformedPii, PRESIDIO_CHECKED)), 1)).isNull();
    assertThat(extract(assessment(file(STATIC_PII_CHECKED, PRESIDIO_CHECKED + ",{}")), 0)).isNull();

    String secret =
        rule(
            "CONTENT_SECRET_CANDIDATE",
            "secrets",
            "checked",
            finding("medium", "secrets", "candidate", "secret_candidate"));
    String nonCandidate = assessment(file(STATIC_PII_CHECKED + "," + secret, PRESIDIO_CHECKED));
    assertThat(extract(nonCandidate, 2)).isNull();
    assertThat(extract(nonCandidate, null)).isNull();
  }

  @Test
  void keepsWarningUnknownWhenPersonalDataCoverageIsIncomplete() {
    assertThat(extract(assessment(file(STATIC_PII_CHECKED, presidio("partial", ""))), 0)).isNull();
    assertThat(extract(assessment(file(staticPii("unsupported", ""), PRESIDIO_CHECKED)), 0))
        .isNull();
    assertThat(extract(assessment(file(STATIC_PII_CHECKED, PRESIDIO_CHECKED)), 0)).isFalse();
    assertThat(
            extract(
                assessment(
                    file(STATIC_PII_CHECKED, DEPENDENCIES_UNSUPPORTED + "," + PRESIDIO_CHECKED)),
                0))
        .isFalse();
  }

  @Test
  void requiresTheExpectedPersonalDataRulesInBothGroupsForEachFile() {
    assertThat(extract(assessment(file(SECRETS_CHECKED, DEPENDENCIES_UNSUPPORTED)), 0)).isNull();
    assertThat(extract(assessment(file(SECRETS_CHECKED, PRESIDIO_CHECKED)), 0)).isNull();
    assertThat(extract(assessment(file(STATIC_PII_CHECKED, DEPENDENCIES_UNSUPPORTED)), 0)).isNull();
    assertThat(extract(assessment(file(PRESIDIO_CHECKED, STATIC_PII_CHECKED)), 0)).isNull();

    String first = file(STATIC_PII_CHECKED, PRESIDIO_CHECKED);
    String secondWithoutPresidio = file(STATIC_PII_CHECKED, DEPENDENCIES_UNSUPPORTED);
    assertThat(extract(assessment(first + "," + secondWithoutPresidio), 0)).isNull();
  }

  @Test
  void confirmsMediumCandidateEvenWhenPersonalDataCoverageIsPartialOrMissing() {
    String partial =
        presidio("partial", finding("medium", "pii", "candidate", "nlp_email_candidate"));
    assertThat(extract(assessment(file(STATIC_PII_CHECKED, partial)), 1)).isTrue();
    assertThat(extract(assessment(file(SECRETS_CHECKED, partial)), 1)).isTrue();
  }

  private static String assessment(String files) {
    return """
        {"status":"partial","files":[%s]}
        """
        .formatted(files);
  }

  private static String file(String baseRules, String extensionRules) {
    return """
        {"base":{"status":"partial","rules":[%s]},"extensionRules":[%s]}
        """
        .formatted(baseRules, extensionRules);
  }

  private static String staticPii(String status, String findings) {
    return rule("CONTENT_PII_CANDIDATE", "pii", status, findings);
  }

  private static String presidio(String status, String findings) {
    return rule("PRESIDIO_PII_CANDIDATES", "pii", status, findings);
  }

  private static String rule(String ruleId, String category, String status, String findings) {
    return """
        {"ruleId":"%s","category":"%s","coverage":[{"status":"%s"}],"findings":[%s]}
        """
        .formatted(ruleId, category, status, findings);
  }

  private static String finding(String severity, String category, String claim, String code) {
    return """
        {"id":"%s","severity":"%s","category":"%s","claim":"%s","evidence":[{"code":"%s"}]}
        """
        .formatted("a".repeat(64), severity, category, claim, code);
  }

  private Boolean extract(String assessment, Integer findingCount) {
    return ScanPersonalDataWarning.fromAssessment(mapper.readTree(assessment), findingCount);
  }
}
