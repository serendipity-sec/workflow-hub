package dev.workflowhub.analysis.service;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import tools.jackson.databind.JsonNode;

/** assessment 비교 도메인의 조회·제출 결과 모델(#63). */
public final class AssessmentComparisonModels {
  /** 워커 결과 계약 버전. comparison JSON의 comparisonVersion과는 별개다. */
  public static final String CONTRACT_VERSION = "1.0.0";

  private AssessmentComparisonModels() {}

  public record ComparisonVersionRef(UUID versionId, String versionLabel, UUID scanRunId) {}

  public record ComparisonCounts(
      int beforeFindings,
      int afterFindings,
      int persisting,
      int notObserved,
      int newlyObserved,
      int inconclusive) {}

  /** 비교 출력에 항상 붙는 제한. 값은 워커 계약의 고정 리터럴이며 실행 여부·동작 보존·익스플로잇 차단·보안 동등성을 주장하지 않는다. */
  public record ComparisonLimitations(
      String scope,
      String execution,
      String behaviorPreserved,
      String exploitBlocked,
      String securityEquivalent) {
    public static final ComparisonLimitations FIXED =
        new ComparisonLimitations(
            "all_reported_static_findings",
            "not_run",
            "not_verified",
            "not_verified",
            "not_claimed");
  }

  /**
   * status는 백엔드가 확정한 요약 판정이다. workerStatus는 워커 원래 판정이며, backendCodes가 있으면 status가 inconclusive로 낮아진
   * 것이다. 이때 항목별 상태(counts)는 워커 판정 그대로이므로 확정된 변화로 해석하지 않는다.
   */
  public record ComparisonResultSummary(
      String comparisonVersion,
      String status,
      String workerStatus,
      String basis,
      ComparisonCounts counts,
      List<String> codes,
      List<String> backendCodes,
      ComparisonLimitations limitations) {}

  public record ComparisonError(String code, String message, boolean retryable) {}

  public record ComparisonRunView(
      UUID comparisonRunId,
      UUID workflowId,
      ComparisonVersionRef base,
      ComparisonVersionRef target,
      String executionStatus,
      ComparisonResultSummary result,
      ComparisonError error,
      Instant createdAt,
      Instant startedAt,
      Instant finishedAt) {}

  /** 요청 결과. reusedCompleted가 true이면 같은 쌍의 완료된 실행을 그대로 돌려준 것이다(200). */
  public record ComparisonRequestOutcome(ComparisonRunView view, boolean reusedCompleted) {}

  /**
   * comparison은 워커 출력 원문이다. status·backendCodes는 요약과 같은 서버 확정 판정이며, 원문의 status와 다를 수
   * 있다(backendCodes가 있으면 서버가 inconclusive로 낮춘 것).
   */
  public record ComparisonResultView(
      UUID comparisonRunId, String status, List<String> backendCodes, JsonNode comparison) {}

  /** 워커가 내려받는 assessment 원문과 그 검사 실행 식별 정보. */
  public record ComparisonAssessmentDownload(
      byte[] content, UUID scanRunId, String inputSha256, Instant leaseExpiresAt) {}

  public record ComparisonResultSubmission(
      boolean created, UUID comparisonRunId, String executionStatus) {}
}
