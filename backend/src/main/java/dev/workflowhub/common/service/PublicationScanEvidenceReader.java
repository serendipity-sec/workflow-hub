package dev.workflowhub.common.service;

import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.UUID;

/** Reads the latest scan evidence for a version whose authorization and lock the caller holds. */
public interface PublicationScanEvidenceReader {
  Optional<Evidence> latest(UUID versionId);

  record Evidence(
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
