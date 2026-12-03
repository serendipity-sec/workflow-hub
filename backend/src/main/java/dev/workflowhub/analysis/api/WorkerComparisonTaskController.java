package dev.workflowhub.analysis.api;

import dev.workflowhub.analysis.api.WorkerTaskController.HeartbeatData;
import dev.workflowhub.analysis.api.WorkerTaskController.HeartbeatResponse;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonAssessmentDownload;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonResultSubmission;
import dev.workflowhub.analysis.service.ScanModels.HeartbeatResult;
import dev.workflowhub.analysis.service.WorkerComparisonTaskService;
import dev.workflowhub.common.api.ApiError;
import dev.workflowhub.common.config.OpenApiConfiguration;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.headers.Header;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/internal/worker/v1/comparison-tasks/{taskId}/attempts/{attemptId}")
@Tag(name = "worker-internal")
@SecurityRequirement(name = OpenApiConfiguration.WORKER_BEARER)
public class WorkerComparisonTaskController {
  private static final String TASK_ID = "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f";
  private static final String ATTEMPT_ID = "11111111-2222-4333-8444-555555555555";
  private static final String WORKER_AUTH_ERROR = "유효하지 않은 워커 서비스 토큰(WORKER_UNAUTHORIZED)";
  private static final String WORKER_FORBIDDEN = "워커 권한이 없는 주체(WORKER_FORBIDDEN)";
  private static final String ATTEMPT_NOT_FOUND = "존재하지 않는 작업 또는 시도(TASK_ATTEMPT_NOT_FOUND)";
  private static final String ATTEMPT_EXPIRED = "임대가 만료됐거나 새 시도로 대체된 시도(ATTEMPT_EXPIRED)";
  private static final String SERVER_ERROR = "예상하지 못한 서버 오류. 응답의 requestId로 서버 로그를 찾는다";

  private final WorkerComparisonTaskService workerTasks;

  public WorkerComparisonTaskController(WorkerComparisonTaskService workerTasks) {
    this.workerTasks = workerTasks;
  }

  @GetMapping(value = "/assessments/before", produces = MediaType.APPLICATION_JSON_VALUE)
  @Operation(
      summary = "워커용 기준(before) assessment 다운로드 및 비교 시작",
      description =
          "queued 시도를 running으로 원자적 전환하고 임대(SCAN_LEASE_DURATION, 기본 60초)를 발급한 뒤 기준 검사 실행의 assessment 원문 JSON 바이트를 반환한다. 실행 중인 시도의 두 번째 호출은 409 TASK_IN_PROGRESS이다. 상태를 바꾸므로 HEAD 요청은 405 METHOD_NOT_ALLOWED로 거절한다. 임대 길이는 설정에 따라 다르므로 워커는 응답의 X-Lease-Expires-At을 기준으로 판단한다.")
  @ApiResponses({
    @ApiResponse(
        responseCode = "200",
        description = "기준 검사의 assessment 원문 바이트와 식별·해시·임대 만료 시각 헤더",
        headers = {
          @Header(
              name = "X-Scan-Run-Id",
              description = "이 assessment를 만든 기준 검사 실행 ID",
              schema = @Schema(type = "string", format = "uuid")),
          @Header(
              name = "X-Input-Sha256",
              description = "그 검사 입력(워크플로 원본 바이트)의 SHA-256(소문자 hex 64자)",
              schema = @Schema(type = "string")),
          @Header(
              name = "X-Lease-Expires-At",
              description = "발급된 임대 만료 시각(UTC ISO-8601). 워커는 이 값을 임대 기준으로 쓴다",
              schema = @Schema(type = "string", format = "date-time"))
        },
        content =
            @Content(
                mediaType = MediaType.APPLICATION_JSON_VALUE,
                schema = @Schema(type = "string", format = "binary"))),
    @ApiResponse(
        responseCode = "401",
        description = WORKER_AUTH_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "403",
        description = WORKER_FORBIDDEN,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "404",
        description = ATTEMPT_NOT_FOUND,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "405",
        description = "HEAD 요청(METHOD_NOT_ALLOWED)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "409",
        description =
            "취소된 작업(TASK_CANCELLED), 실행 중인 시도(TASK_IN_PROGRESS), 또는 실행 불가 상태(TASK_NOT_RUNNABLE)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "410",
        description = ATTEMPT_EXPIRED,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "500",
        description = SERVER_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "503",
        description = "S3 assessment 읽기 일시 실패(STORAGE_UNAVAILABLE)",
        content = @Content(schema = @Schema(implementation = ApiError.class)))
  })
  public ResponseEntity<byte[]> fetchBefore(
      @PathVariable("taskId")
          @Parameter(
              description = "작업 ID(비교 실행 ID)",
              schema = @Schema(format = "uuid"),
              example = TASK_ID)
          String taskId,
      @PathVariable("attemptId")
          @Parameter(description = "시도 ID", schema = @Schema(format = "uuid"), example = ATTEMPT_ID)
          String attemptId) {
    return assessmentResponse(workerTasks.fetchBefore(taskId, attemptId));
  }

  @GetMapping(value = "/assessments/after", produces = MediaType.APPLICATION_JSON_VALUE)
  @Operation(
      summary = "워커용 대상(after) assessment 다운로드",
      description =
          "실행 중이고 임대가 유효한 시도에 대상 검사 실행의 assessment 원문 JSON 바이트를 반환한다. 먼저 GET assessments/before로 시작해야 하며 시작 전이면 409 ATTEMPT_NOT_ACTIVE다. 임대 안에서는 반복해서 호출할 수 있고 임대는 바꾸지 않는다. HEAD 요청은 405 METHOD_NOT_ALLOWED로 거절한다.")
  @ApiResponses({
    @ApiResponse(
        responseCode = "200",
        description = "대상 검사의 assessment 원문 바이트와 식별·해시·현재 임대 만료 시각 헤더",
        headers = {
          @Header(
              name = "X-Scan-Run-Id",
              description = "이 assessment를 만든 대상 검사 실행 ID",
              schema = @Schema(type = "string", format = "uuid")),
          @Header(
              name = "X-Input-Sha256",
              description = "그 검사 입력(워크플로 원본 바이트)의 SHA-256(소문자 hex 64자)",
              schema = @Schema(type = "string")),
          @Header(
              name = "X-Lease-Expires-At",
              description = "현재 임대 만료 시각(UTC ISO-8601). 이 호출은 임대를 연장하지 않는다",
              schema = @Schema(type = "string", format = "date-time"))
        },
        content =
            @Content(
                mediaType = MediaType.APPLICATION_JSON_VALUE,
                schema = @Schema(type = "string", format = "binary"))),
    @ApiResponse(
        responseCode = "401",
        description = WORKER_AUTH_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "403",
        description = WORKER_FORBIDDEN,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "404",
        description = ATTEMPT_NOT_FOUND,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "405",
        description = "HEAD 요청(METHOD_NOT_ALLOWED)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "409",
        description = "취소된 작업(TASK_CANCELLED) 또는 실행 중이 아닌 시도(ATTEMPT_NOT_ACTIVE)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "410",
        description = ATTEMPT_EXPIRED,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "500",
        description = SERVER_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "503",
        description = "S3 assessment 읽기 일시 실패(STORAGE_UNAVAILABLE)",
        content = @Content(schema = @Schema(implementation = ApiError.class)))
  })
  public ResponseEntity<byte[]> fetchAfter(
      @PathVariable("taskId")
          @Parameter(
              description = "작업 ID(비교 실행 ID)",
              schema = @Schema(format = "uuid"),
              example = TASK_ID)
          String taskId,
      @PathVariable("attemptId")
          @Parameter(description = "시도 ID", schema = @Schema(format = "uuid"), example = ATTEMPT_ID)
          String attemptId) {
    return assessmentResponse(workerTasks.fetchAfter(taskId, attemptId));
  }

  /** Spring MVC는 GET 매핑을 HEAD에도 적용한다. before 호출은 HEAD로 시도가 시작되면 본문을 받지 못하므로 상태를 바꾸지 않고 거절한다. */
  @RequestMapping(
      value = {"/assessments/before", "/assessments/after"},
      method = RequestMethod.HEAD)
  @Operation(hidden = true)
  public void rejectHead() throws HttpRequestMethodNotSupportedException {
    throw new HttpRequestMethodNotSupportedException("HEAD", List.of("GET"));
  }

  @PostMapping(value = "/heartbeat", produces = MediaType.APPLICATION_JSON_VALUE)
  @Operation(
      summary = "워커 비교 시도 임대 연장",
      description =
          "실행 중인 유효 시도의 임대를 서버 시각 기준으로 임대 길이(SCAN_LEASE_DURATION, 기본 60초)만큼 연장한다. 워커는 응답의 leaseExpiresAt을 기준으로 다음 heartbeat 시점을 정한다. 409/410을 받으면 워커는 즉시 비교를 중단해야 한다.")
  @ApiResponses({
    @ApiResponse(
        responseCode = "200",
        description = "임대를 연장했다",
        content = @Content(schema = @Schema(implementation = HeartbeatResponse.class))),
    @ApiResponse(
        responseCode = "401",
        description = WORKER_AUTH_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "403",
        description = WORKER_FORBIDDEN,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "404",
        description = ATTEMPT_NOT_FOUND,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "409",
        description = "취소된 작업(TASK_CANCELLED) 또는 실행 중이 아닌 시도(ATTEMPT_NOT_ACTIVE)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "410",
        description = ATTEMPT_EXPIRED,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "500",
        description = SERVER_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class)))
  })
  public HeartbeatResponse heartbeat(
      @PathVariable("taskId")
          @Parameter(
              description = "작업 ID(비교 실행 ID)",
              schema = @Schema(format = "uuid"),
              example = TASK_ID)
          String taskId,
      @PathVariable("attemptId")
          @Parameter(description = "시도 ID", schema = @Schema(format = "uuid"), example = ATTEMPT_ID)
          String attemptId) {
    HeartbeatResult result = workerTasks.heartbeat(taskId, attemptId);
    return new HeartbeatResponse(
        new HeartbeatData(result.taskId(), result.attemptId(), result.leaseExpiresAt()));
  }

  @PutMapping(
      value = "/result",
      consumes = MediaType.APPLICATION_JSON_VALUE,
      produces = MediaType.APPLICATION_JSON_VALUE)
  @Operation(
      summary = "워커 비교 결과 제출",
      description =
          "Idempotency-Key(원본 요청 본문 SHA-256)와 시도·임대·식별(baseScanRunId·targetScanRunId)을 검증한 뒤 결과를 저장한다. outcome=completed이면 comparison이 워커 출력 계약(assessmentComparisonSchema, comparisonVersion 1.0.0)을 모두 지키는지, beforeSha256·afterSha256이 두 검사의 입력 해시와 같은지(basis가 incompatible_or_failed일 때만 null 허용)를 확인하고 통과한 경우에만 compact JSON을 비공개 S3에 저장한다. 계약 위반이나 해시 불일치는 422를 돌려주고 아무것도 저장하지 않으며 실행은 running으로 남는다. 두 검사의 엔진·규칙·assessment 버전이 다른 것은 거절 사유가 아니다. 이때 워커가 compared를 냈더라도 201로 수락하고 S3 원문과 workerStatus는 그대로 두며, 사용자 요약 status만 inconclusive로 낮추고 backendCodes에 scan_versions_changed를 남긴다. outcome=failed는 error.retryable이 true이고 재시도 불가 코드가 아니며 남은 시도가 있으면 새 시도로 다시 큐에 넣고, 아니면 실행을 failed로 마감한다. outcome=timed_out은 retryable·남은 시도와 관계없이 실행을 timed_out으로 마감한다.",
      requestBody =
          @io.swagger.v3.oas.annotations.parameters.RequestBody(
              required = true,
              description =
                  "워커 비교 결과 JSON 본문(공백 없는 직렬화 권장, 최대 크기 COMPARISON_MAX_RESULT_BYTES, 기본 3145728바이트 = 3 MiB). outcome이 completed이면 comparison, failed·timed_out이면 error가 필수다. 서버는 원본 바이트로 Idempotency-Key를 검증하므로 문서에 없는 추가 필드도 그대로 해시에 포함된다",
              content =
                  @Content(
                      mediaType = MediaType.APPLICATION_JSON_VALUE,
                      schema =
                          @Schema(
                              oneOf = {
                                WorkerComparisonResultSchemas.CompletedResult.class,
                                WorkerComparisonResultSchemas.FailedResult.class
                              }))))
  @ApiResponses({
    @ApiResponse(
        responseCode = "201",
        description = "최초 결과 수락·저장 완료",
        content = @Content(schema = @Schema(implementation = ResultResponse.class))),
    @ApiResponse(
        responseCode = "200",
        description = "이미 수락한 동일 제출(Idempotency-Key 일치)의 멱등 재전송",
        content = @Content(schema = @Schema(implementation = ResultResponse.class))),
    @ApiResponse(
        responseCode = "400",
        description = "Idempotency-Key 누락·불일치 또는 잘못된 JSON(BAD_REQUEST)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "401",
        description = WORKER_AUTH_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "403",
        description = WORKER_FORBIDDEN,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "404",
        description = ATTEMPT_NOT_FOUND,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "409",
        description =
            "식별자 불일치(RESULT_IDENTITY_MISMATCH), 다른 본문 재제출(IDEMPOTENCY_KEY_CONFLICT), 취소됨(TASK_CANCELLED), 또는 실행 중이 아님(ATTEMPT_NOT_ACTIVE)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "410",
        description = ATTEMPT_EXPIRED,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "413",
        description = "결과 본문이 최대 크기(COMPARISON_MAX_RESULT_BYTES, 기본 3 MiB)를 초과함(PAYLOAD_TOO_LARGE)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "415",
        description = "Content-Type이 application/json이 아님(UNSUPPORTED_MEDIA_TYPE)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "422",
        description =
            "결과 스키마·출력 계약 위반 또는 입력 해시 불일치(INVALID_RESULT). 아무것도 저장하지 않는다. 검사 버전 차이는 422가 아니라 요약 판정 조정(201)이다",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "500",
        description = SERVER_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "503",
        description = "결과 저장소 일시 오류(STORAGE_UNAVAILABLE)",
        content = @Content(schema = @Schema(implementation = ApiError.class)))
  })
  public ResponseEntity<ResultResponse> submitResult(
      @PathVariable("taskId")
          @Parameter(
              description = "작업 ID(비교 실행 ID)",
              schema = @Schema(format = "uuid"),
              example = TASK_ID)
          String taskId,
      @PathVariable("attemptId")
          @Parameter(description = "시도 ID", schema = @Schema(format = "uuid"), example = ATTEMPT_ID)
          String attemptId,
      @RequestHeader(name = "Idempotency-Key", required = false)
          @Parameter(description = "요청 본문 원본 바이트의 SHA-256(소문자 hex 64자)", required = true)
          String idempotencyKey,
      HttpServletRequest request)
      throws IOException {
    byte[] rawBody = WorkerTaskController.readBoundedBody(request, workerTasks.maxResultBytes());
    ComparisonResultSubmission submission =
        workerTasks.submitResult(taskId, attemptId, idempotencyKey, rawBody);
    HttpStatus status = submission.created() ? HttpStatus.CREATED : HttpStatus.OK;
    return ResponseEntity.status(status)
        .body(
            new ResultResponse(
                new ResultData(submission.comparisonRunId(), submission.executionStatus())));
  }

  private static ResponseEntity<byte[]> assessmentResponse(ComparisonAssessmentDownload download) {
    return ResponseEntity.ok()
        .contentType(MediaType.APPLICATION_JSON)
        .header("X-Scan-Run-Id", download.scanRunId().toString())
        .header("X-Input-Sha256", download.inputSha256())
        .header("X-Lease-Expires-At", download.leaseExpiresAt().toString())
        .body(download.content());
  }

  @Schema(requiredProperties = "data")
  public record ResultResponse(ResultData data) {}

  @Schema(requiredProperties = {"comparisonRunId", "executionStatus"})
  public record ResultData(
      @Schema(example = TASK_ID) UUID comparisonRunId,
      @Schema(
              description = "수락 직후 실행 상태. 재시도로 다시 큐에 넣었으면 queued",
              allowableValues = {"completed", "queued", "failed", "timed_out"})
          String executionStatus) {}
}
