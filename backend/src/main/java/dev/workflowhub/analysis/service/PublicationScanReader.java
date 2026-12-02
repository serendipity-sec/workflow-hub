package dev.workflowhub.analysis.service;

import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/** The latest scan evidence for an already authorized, locked workflow version. */
@Component
public class PublicationScanReader {
  private final JdbcClient jdbc;
  private final String currentEngineVersion;
  private final String currentRulesVersion;

  public PublicationScanReader(
      JdbcClient jdbc,
      @Value("${app.analysis.current-engine-version:}") String currentEngineVersion,
      @Value("${app.analysis.current-rules-version:}") String currentRulesVersion) {
    this.jdbc = jdbc;
    this.currentEngineVersion = currentEngineVersion.strip();
    this.currentRulesVersion = currentRulesVersion.strip();
  }

  public Optional<Evidence> latest(UUID versionId) {
    return jdbc.sql(
            """
            SELECT id, workflow_id, workflow_version_id, input_sha256, execution_status,
                   analysis_coverage, engine_version, rules_version, adapter_version, finished_at,
                   policy_evaluation_status, policy_decision, summary_headline, summary_analysis_status,
                   summary_finding_count, summary_high_risk_finding_count, summary_analysis_gap_count
            FROM workflow_hub.scan_runs
            WHERE workflow_version_id = :versionId
            ORDER BY created_at DESC, id DESC
            LIMIT 1
            """)
        .param("versionId", versionId)
        .query(
            (rs, index) -> {
              String executionStatus = rs.getString("execution_status");
              String engineVersion = rs.getString("engine_version");
              String rulesVersion = rs.getString("rules_version");
              return new Evidence(
                  rs.getObject("id", UUID.class),
                  rs.getObject("workflow_id", UUID.class),
                  rs.getObject("workflow_version_id", UUID.class),
                  rs.getString("input_sha256"),
                  executionStatus,
                  ScanFreshness.evaluate(
                      executionStatus,
                      engineVersion,
                      rulesVersion,
                      currentEngineVersion,
                      currentRulesVersion),
                  rs.getString("analysis_coverage"),
                  engineVersion,
                  rulesVersion,
                  rs.getString("adapter_version"),
                  rs.getObject("finished_at", OffsetDateTime.class),
                  rs.getString("policy_evaluation_status"),
                  rs.getString("policy_decision"),
                  rs.getString("summary_headline") != null
                      && rs.getString("summary_analysis_status") != null,
                  rs.getObject("summary_finding_count", Integer.class),
                  rs.getObject("summary_high_risk_finding_count", Integer.class),
                  rs.getObject("summary_analysis_gap_count", Integer.class));
            })
        .optional();
  }

  public record Evidence(
      UUID scanRunId,
      UUID workflowId,
      UUID versionId,
      String inputSha256,
      String executionStatus,
      String freshness,
      String analysisCoverage,
      String engineVersion,
      String rulesVersion,
      String adapterVersion,
      OffsetDateTime finishedAt,
      String policyEvaluationStatus,
      String policyDecision,
      boolean summaryPresent,
      Integer findingCount,
      Integer highRiskFindingCount,
      Integer analysisGapCount) {}
}
