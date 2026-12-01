package dev.workflowhub.analysis.api;

import io.swagger.v3.oas.annotations.media.Schema;
import java.util.List;
import java.util.UUID;
import tools.jackson.databind.JsonNode;

/**
 * PUT .../comparison-tasks/.../result 요청 본문의 OpenAPI 문서용 스키마. 서버는 Idempotency-Key 검증을 위해 원본 바이트를
 * 그대로 읽어 {@code WorkerComparisonTaskService}에서 검증하며, 이 레코드로 역직렬화하지 않는다. comparison 안의 세부 계약은 워커의
 * {@code assessmentComparisonSchema}가 기준이고 서버가 같은 규칙으로 다시 검증한다.
 */
public final class WorkerComparisonResultSchemas {
  private static final String TASK_ID = "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f";
  private static final String ATTEMPT_ID = "11111111-2222-4333-8444-555555555555";
  private static final String BASE_SCAN_RUN_ID = "9f8e7d6c-5b4a-4321-9876-543210fedcba";
  private static final String TARGET_SCAN_RUN_ID = "3a4b5c6d-7e8f-4901-a2b3-c4d5e6f70812";

  private WorkerComparisonResultSchemas() {}

  @Schema(
      name = "WorkerComparisonCompletedResult",
      description =
          "outcome=completed 결과. comparison이 출력 계약을 어기거나 beforeSha256·afterSha256이 두 검사의 입력 해시와 다르면 422로 거절하고 아무것도 저장하지 않는다",
      requiredProperties = {
        "contractVersion",
        "taskKind",
        "taskId",
        "attemptId",
        "baseScanRunId",
        "targetScanRunId",
        "outcome",
        "comparison"
      })
  public record CompletedResult(
      @Schema(allowableValues = "1.0.0", example = "1.0.0") String contractVersion,
      @Schema(allowableValues = "assessment_comparison") String taskKind,
      @Schema(description = "경로의 taskId(비교 실행 ID)와 같아야 한다", example = TASK_ID) UUID taskId,
      @Schema(description = "경로의 attemptId와 같아야 한다", example = ATTEMPT_ID) UUID attemptId,
      @Schema(description = "작업에 기록된 기준 검사 실행 ID와 같아야 한다", example = BASE_SCAN_RUN_ID)
          UUID baseScanRunId,
      @Schema(description = "작업에 기록된 대상 검사 실행 ID와 같아야 한다", example = TARGET_SCAN_RUN_ID)
          UUID targetScanRunId,
      @Schema(allowableValues = "completed") String outcome,
      ComparisonOutput comparison) {}

  @Schema(
      name = "WorkerComparisonFailedResult",
      description = "outcome=failed 또는 timed_out 결과. comparison은 없다",
      requiredProperties = {
        "contractVersion",
        "taskKind",
        "taskId",
        "attemptId",
        "baseScanRunId",
        "targetScanRunId",
        "outcome",
        "error"
      })
  public record FailedResult(
      @Schema(allowableValues = "1.0.0", example = "1.0.0") String contractVersion,
      @Schema(allowableValues = "assessment_comparison") String taskKind,
      @Schema(description = "경로의 taskId(비교 실행 ID)와 같아야 한다", example = TASK_ID) UUID taskId,
      @Schema(description = "경로의 attemptId와 같아야 한다", example = ATTEMPT_ID) UUID attemptId,
      @Schema(example = BASE_SCAN_RUN_ID) UUID baseScanRunId,
      @Schema(example = TARGET_SCAN_RUN_ID) UUID targetScanRunId,
      @Schema(allowableValues = {"failed", "timed_out"}) String outcome,
      ResultError error) {}

  @Schema(
      name = "WorkerComparisonResultError",
      requiredProperties = {"code", "retryable"})
  public record ResultError(
      @Schema(description = "소문자 snake_case 오류 코드(최대 80자)", example = "comparison_failed")
          String code,
      @Schema(
              description =
                  "outcome=failed에서만 쓴다: true이고 재시도 불가 코드가 아니며 남은 시도가 있으면 새 시도로 다시 큐에 넣는다. outcome=timed_out은 이 값과 남은 시도에 관계없이 실행을 timed_out으로 마감한다. 서버는 워커가 보낸 메시지를 저장하지 않고 안전한 고정 메시지를 쓴다")
          boolean retryable) {}

  @Schema(
      name = "WorkerAssessmentComparison",
      description =
          "워커 compareAssessment() 출력(comparisonVersion 1.0.0). 서버는 assessmentComparisonSchema의 필드·열거값·개수·중복·집계 일치 규칙을 같은 방식으로 검증하며, 아래는 최상위 필드 요약이다. status가 compared여도 워크플로 전체의 분석 완료나 안전 판정이 아니다",
      requiredProperties = {
        "comparisonVersion",
        "status",
        "basis",
        "beforeSha256",
        "afterSha256",
        "scope",
        "execution",
        "behaviorPreserved",
        "exploitBlocked",
        "securityEquivalent",
        "files",
        "rechecks",
        "newFindings",
        "counts",
        "codes"
      })
  public record ComparisonOutput(
      @Schema(allowableValues = "1.0.0") String comparisonVersion,
      @Schema(allowableValues = {"compared", "inconclusive"}) String status,
      @Schema(
              allowableValues = {
                "same_input",
                "same_assessment_contract",
                "incompatible_or_failed"
              })
          String basis,
      @Schema(
              description = "기준 검사의 입력 해시와 같아야 한다. basis가 incompatible_or_failed일 때만 null일 수 있다",
              types = {"string", "null"},
              pattern = "^[0-9a-f]{64}$")
          String beforeSha256,
      @Schema(
              description = "대상 검사의 입력 해시와 같아야 한다. basis가 incompatible_or_failed일 때만 null일 수 있다",
              types = {"string", "null"},
              pattern = "^[0-9a-f]{64}$")
          String afterSha256,
      @Schema(allowableValues = "all_reported_static_findings") String scope,
      @Schema(allowableValues = "not_run") String execution,
      @Schema(allowableValues = "not_verified") String behaviorPreserved,
      @Schema(allowableValues = "not_verified") String exploitBlocked,
      @Schema(allowableValues = "not_claimed") String securityEquivalent,
      @Schema(description = "루트·하위 파일 대응. 파일 대응은 최대 18개") List<JsonNode> files,
      @Schema(description = "이전 finding마다 정확히 하나의 항목") List<JsonNode> rechecks,
      @Schema(description = "이전에 대응하는 관찰이 없는 이후 finding") List<JsonNode> newFindings,
      Counts counts,
      @Schema(description = "비교 전체의 사유 코드. 중복 없음") List<String> codes) {}

  @Schema(
      name = "WorkerComparisonCounts",
      description = "모든 값은 0 이상 4096 이하의 정수. 정보성 관찰도 포함하므로 취약점 개수가 아니다",
      requiredProperties = {
        "beforeFindings",
        "afterFindings",
        "persisting",
        "notObserved",
        "newlyObserved",
        "inconclusive"
      })
  public record Counts(
      @Schema(minimum = "0", maximum = "4096") int beforeFindings,
      @Schema(minimum = "0", maximum = "4096") int afterFindings,
      @Schema(minimum = "0", maximum = "4096") int persisting,
      @Schema(minimum = "0", maximum = "4096") int notObserved,
      @Schema(minimum = "0", maximum = "4096") int newlyObserved,
      @Schema(minimum = "0", maximum = "4096") int inconclusive) {}
}
