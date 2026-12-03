package dev.workflowhub.analysis.api;

import com.fasterxml.jackson.annotation.JsonInclude;
import dev.workflowhub.analysis.service.ScanException;
import dev.workflowhub.analysis.service.ScanModels.ScanError;
import dev.workflowhub.analysis.service.ScanModels.ScanLlm;
import dev.workflowhub.analysis.service.ScanModels.ScanPolicy;
import dev.workflowhub.analysis.service.ScanModels.ScanReportView;
import dev.workflowhub.analysis.service.ScanModels.ScanRunView;
import dev.workflowhub.analysis.service.ScanModels.ScanSummary;
import dev.workflowhub.analysis.service.ScanModels.ScanVersions;
import dev.workflowhub.analysis.service.ScanService;
import dev.workflowhub.common.api.ApiError;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.ExampleObject;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;

@RestController
@RequestMapping(produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "analysis")
public class ScanController {
  private static final String WORKFLOW_ID = "0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10";
  private static final String VERSION_ID = "5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33";
  private static final String SCAN_RUN_ID = "9f8e7d6c-5b4a-4321-9876-543210fedcba";
  private static final String SHA256 =
      "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0";
  private static final String TIMESTAMP = "2026-11-29T00:10:00Z";
  private static final String UNAUTHORIZED = "토큰이 없거나 유효하지 않다(UNAUTHORIZED)";
  private static final String VERSION_NOT_FOUND =
      "요청한 소유 워크플로 버전을 찾을 수 없다(WORKFLOW_VERSION_NOT_FOUND)";
  private static final String SCAN_NOT_FOUND = "요청한 소유 보안 검사 실행을 찾을 수 없다(SCAN_RUN_NOT_FOUND)";
  private static final String SERVER_ERROR = "예상하지 못한 서버 오류. 응답의 requestId로 서버 로그를 찾는다";

  private final ScanService scans;

  public ScanController(ScanService scans) {
    this.scans = scans;
  }

  @PostMapping("/api/workflows/{workflowId}/versions/{versionId}/scans")
  @Operation(
      summary = "워크플로 버전 보안 검사 요청",
      description =
          "소유한 워크플로 버전의 비동기 보안 검사를 요청하고 SQS 작업을 발행한다. 버전 등록 직후에는 검사가 자동으로 시작되므로, 그 검사가 진행 중이면 이 요청은 SCAN_ALREADY_IN_PROGRESS(409)를 받는다. 같은 버전에 이미 진행 중인 검사가 있거나 해시가 없으면 409, 파일이 검사 파일 크기 한도(SCAN_MAX_FILE_BYTES, 기본 262144바이트 = 256 KiB)를 초과하면 422로 거절한다. 202는 서버가 실행을 저장해 보존하고 처리한다는 뜻이며 SQS 발행 완료를 보장하지 않는다. 발행 결과를 알 수 없는 실패(시간 초과 등)이면 실행을 보존하고 202를 돌려준다. 발행이 확인되지 않은 queued 시도는 회수기가 같은 attemptId로 다시 발행한다. SQS가 첫 발행을 명확히 거부하면 최초 요청이 해당 미확인 시도를 여전히 맡고 있을 때만 실행을 failed(scan_dispatch_failed)로 마감하고 503을 돌려준다. 워커가 이미 시작했거나, 소유자가 수동 취소했거나, 회수기가 발행을 넘겨받았으면 202로 현재 실행을 돌려준다. 발행 중 워크플로·버전 삭제로 실행이 취소됐으면 404를 돌려준다. 같은 Idempotency-Key 재전송은 최초 요청이 아직 확정 거부로 실행을 마감할 수 있는 동안에만 503을 돌려준다. 키가 유지된 나머지 실행은 같은 scanRunId로 202를 돌려준다. 확정 거부로 키가 해제된 뒤에는 같은 키로 요청해도 새 검사가 만들어진다.")
  @ApiResponses({
    @ApiResponse(
        responseCode = "202",
        description =
            "검사 실행을 저장해 보존했다. 발행 결과를 알 수 없고 시도가 queued 상태이면 회수기가 다시 발행한다. 워커가 이미 시작했거나, 소유자가 수동 취소했거나, 회수기가 발행을 넘겨받은 경우에는 최초 SQS 호출이 끝나기 전의 동일 Idempotency-Key 재전송도 같은 scanRunId로 이 응답을 받는다. 확정 거부로 키가 해제된 뒤 같은 키로 요청하면 새 scanRunId로 이 응답을 받는다",
        content =
            @Content(
                schema = @Schema(implementation = ScanRunResponse.class),
                examples =
                    @ExampleObject(
                        value =
                            """
                            {"data":{
                              "scanRunId":"9f8e7d6c-5b4a-4321-9876-543210fedcba",
                              "workflowId":"0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10",
                              "workflowVersionId":"5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33",
                              "versionLabel":"v1",
                              "inputSha256":"a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0",
                              "versions":null,
                              "executionStatus":"queued",
                              "skipReason":null,
                              "analysisCoverage":"unknown",
                              "freshness":"unknown",
                              "policy":{"evaluationStatus":"not_applicable","decision":null,"advisoryDecision":null},
                              "publicationStatus":"private",
                              "llm":{"status":"not_requested"},
                              "summary":null,
                              "reportAvailable":false,
                              "error":null,
                              "createdAt":"2026-11-29T00:10:00Z",
                              "startedAt":null,
                              "finishedAt":null
                            }}
                            """))),
    @ApiResponse(
        responseCode = "400",
        description = "Idempotency-Key 형식이 잘못됐다(INVALID_IDEMPOTENCY_KEY)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "401",
        description = UNAUTHORIZED,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "404",
        description = VERSION_NOT_FOUND,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "409",
        description =
            "해시 누락(VERSION_HASH_UNAVAILABLE), 진행 중 검사 중복(SCAN_ALREADY_IN_PROGRESS, details에 scanRunId·executionStatus 포함), 또는 멱등성 키 충돌(IDEMPOTENCY_KEY_CONFLICT)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "422",
        description =
            "원본 파일 크기가 검사 파일 크기 한도(SCAN_MAX_FILE_BYTES, 기본 262144바이트 = 256 KiB)를 초과한다(SCAN_FILE_TOO_LARGE)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "500",
        description = SERVER_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "503",
        description =
            "SCAN_DISPATCH_UNAVAILABLE. 최초 요청이 아직 미확인 상태인 첫 시도를 맡고 있는 동안 SQS가 발행을 명확히 거부하면 이 응답을 반환한다. 실행은 failed(error.code=scan_dispatch_failed, retryable=false)로 남고 멱등성 키가 해제된다. 동일 Idempotency-Key 재전송도 최초 요청이 실행을 확정 거부로 마감할 수 있는 동안에는 이 응답을 받으므로, 잠시 뒤 같은 키로 재시도한다",
        content = @Content(schema = @Schema(implementation = ApiError.class)))
  })
  public ResponseEntity<ScanRunResponse> requestScan(
      @AuthenticationPrincipal @Parameter(hidden = true) Jwt jwt,
      @PathVariable("workflowId")
          @Parameter(
              description = "워크플로 ID",
              schema = @Schema(format = "uuid"),
              example = WORKFLOW_ID)
          String workflowId,
      @PathVariable("versionId")
          @Parameter(
              description = "검사할 버전 ID",
              schema = @Schema(format = "uuid"),
              example = VERSION_ID)
          String versionId,
      @RequestHeader(name = "Idempotency-Key", required = false)
          @Parameter(
              description = "네트워크 재시도 시 동일 검사 실행을 돌려받기 위한 선택적 멱등성 키(1~128자)",
              example = "scan-req-0001")
          String idempotencyKey) {
    ScanRunView run = scans.requestScan(jwt.getSubject(), workflowId, versionId, idempotencyKey);
    return ResponseEntity.status(HttpStatus.ACCEPTED)
        .body(new ScanRunResponse(ScanRunData.from(run)));
  }

  @GetMapping("/api/workflows/{workflowId}/versions/{versionId}/scans")
  @Operation(
      summary = "버전별 보안 검사 이력 목록 조회",
      description =
          "소유한 워크플로 버전의 보안 검사 실행 이력을 최신순 커서 페이지네이션으로 조회한다. DB의 상태·요약만 반환한다. 버전 등록 시 자동으로 시작된 검사와 파일 크기 초과로 건너뛴 실행(executionStatus=skipped, skipReason=file_too_large)도 이력에 포함된다. 각 항목의 freshness는 completed 검사가 현재 엔진·규칙 버전과 모두 같을 때만 current, 하나라도 다르면 outdated이고, 완료가 아니거나 기준 버전이 비어 있거나 기록된 버전이 없으면 unknown이다.")
  @ApiResponses({
    @ApiResponse(
        responseCode = "200",
        description = "보안 검사 이력 목록을 조회했다",
        content = @Content(schema = @Schema(implementation = ScanListResponse.class))),
    @ApiResponse(
        responseCode = "400",
        description = "limit 범위 오류(INVALID_LIMIT) 또는 잘못된 cursor(INVALID_CURSOR)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "401",
        description = UNAUTHORIZED,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "404",
        description = VERSION_NOT_FOUND,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "500",
        description = SERVER_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class)))
  })
  public ScanListResponse listScans(
      @AuthenticationPrincipal @Parameter(hidden = true) Jwt jwt,
      @PathVariable("workflowId")
          @Parameter(
              description = "워크플로 ID",
              schema = @Schema(format = "uuid"),
              example = WORKFLOW_ID)
          String workflowId,
      @PathVariable("versionId")
          @Parameter(description = "버전 ID", schema = @Schema(format = "uuid"), example = VERSION_ID)
          String versionId,
      @RequestParam(name = "limit", required = false)
          @Parameter(
              description = "한 페이지에서 조회할 최대 항목 수",
              schema =
                  @Schema(
                      type = "integer",
                      format = "int32",
                      minimum = "1",
                      maximum = "100",
                      defaultValue = "20"))
          String limit,
      @RequestParam(name = "cursor", required = false)
          @Parameter(description = "다음 페이지를 요청할 때 이전 응답의 nextCursor 값을 그대로 사용한다")
          String cursor) {
    var page = scans.listScans(jwt.getSubject(), workflowId, versionId, parseLimit(limit), cursor);
    var items = page.items().stream().map(ScanRunData::from).toList();
    return new ScanListResponse(new ScanListData(items, page.nextCursor()));
  }

  @GetMapping("/api/workflows/{workflowId}/versions/{versionId}/scans/latest")
  @Operation(
      summary = "버전의 최신 보안 검사 상태·요약 단건 조회",
      description =
          "소유한 워크플로 버전의 가장 최근 보안 검사 상태와 요약을 조회한다. summary.personalDataWarning은 medium 등급의 개인정보 후보가 확인되면 true, 확인 가능한 근거에 해당 후보가 없으면 false, 근거를 확인할 수 없으면 null이다. 기록이 없는 이전 검사에서 확인한 경고 값은 같은 검사 행에 저장한다. 아직 검사 이력이 없는 살아 있는 버전이면 200 OK와 data: null을 반환한다. 버전 등록(v1 업로드, MINOR·MAJOR 등록) 직후 자동으로 시작된 검사도 여기서 확인한다. 파일이 검사 파일 크기 한도(SCAN_MAX_FILE_BYTES)를 초과하면 검사 없이 executionStatus=skipped, skipReason=file_too_large 실행이 남고 report는 조회할 수 없다. freshness는 completed 검사가 현재 엔진·규칙 버전과 모두 같을 때만 current, 하나라도 다르면 outdated이고, 완료가 아니거나 기준 버전이 비어 있거나 기록된 버전이 없으면 unknown이다.")
  @ApiResponses({
    @ApiResponse(
        responseCode = "200",
        description = "최신 보안 검사 상태·요약(검사 이력이 없으면 data: null)",
        content = @Content(schema = @Schema(implementation = LatestScanResponse.class))),
    @ApiResponse(
        responseCode = "401",
        description = UNAUTHORIZED,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "404",
        description = VERSION_NOT_FOUND,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "500",
        description = SERVER_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class)))
  })
  public LatestScanResponse getLatestScan(
      @AuthenticationPrincipal @Parameter(hidden = true) Jwt jwt,
      @PathVariable("workflowId")
          @Parameter(
              description = "워크플로 ID",
              schema = @Schema(format = "uuid"),
              example = WORKFLOW_ID)
          String workflowId,
      @PathVariable("versionId")
          @Parameter(description = "버전 ID", schema = @Schema(format = "uuid"), example = VERSION_ID)
          String versionId) {
    var latest = scans.getLatestScan(jwt.getSubject(), workflowId, versionId);
    return new LatestScanResponse(latest.map(ScanRunData::from).orElse(null));
  }

  @GetMapping("/api/workflows/{workflowId}/versions/{versionId}/scans/{scanRunId}")
  @Operation(
      summary = "보안 검사 상태·요약 단건 조회 (폴링 대상)",
      description =
          "지정한 보안 검사 실행의 4축 상태, 버전·해시, 요약(summary), 오류 정보를 DB에서 조회한다. 상세 serviceReport는 reportAvailable=true일 때 GET .../report로 지연 조회한다. executionStatus=skipped이면 skipReason에 건너뛴 이유(file_too_large)가 있고 report는 없다. freshness는 completed 검사가 현재 엔진·규칙 버전과 모두 같을 때만 current, 하나라도 다르면 outdated이고, 완료가 아니거나 기준 버전이 비어 있거나 기록된 버전이 없으면 unknown이다.")
  @ApiResponses({
    @ApiResponse(
        responseCode = "200",
        description = "보안 검사 상태·요약을 조회했다",
        content = @Content(schema = @Schema(implementation = ScanRunResponse.class))),
    @ApiResponse(
        responseCode = "401",
        description = UNAUTHORIZED,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "404",
        description = SCAN_NOT_FOUND,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "500",
        description = SERVER_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class)))
  })
  public ScanRunResponse getScan(
      @AuthenticationPrincipal @Parameter(hidden = true) Jwt jwt,
      @PathVariable("workflowId")
          @Parameter(
              description = "워크플로 ID",
              schema = @Schema(format = "uuid"),
              example = WORKFLOW_ID)
          String workflowId,
      @PathVariable("versionId")
          @Parameter(description = "버전 ID", schema = @Schema(format = "uuid"), example = VERSION_ID)
          String versionId,
      @PathVariable("scanRunId")
          @Parameter(
              description = "보안 검사 실행 ID",
              schema = @Schema(format = "uuid"),
              example = SCAN_RUN_ID)
          String scanRunId) {
    return new ScanRunResponse(
        ScanRunData.from(scans.getScan(jwt.getSubject(), workflowId, versionId, scanRunId)));
  }

  @PostMapping("/api/workflows/{workflowId}/versions/{versionId}/scans/{scanRunId}/cancel")
  @Operation(
      summary = "진행 중인 보안 검사 수동 취소",
      description =
          "소유한 워크플로 버전의 진행 중(queued·running) 보안 검사를 직접 취소한다. analysis_jobs·analysis_job_attempts·scan_runs를 cancelled로 전환해 버전당 진행 중 검사 1건 제약을 즉시 푼다. SQS 메시지는 회수하지 않으며 워커의 후속 요청은 409 TASK_CANCELLED로 거절된다. 이미 cancelled인 실행의 재취소는 상태 변경 없이 200을 반환하며 Idempotency-Key는 받지 않는다. completed·failed·timed_out·skipped는 409 SCAN_NOT_CANCELLABLE로 거절한다.")
  @ApiResponses({
    @ApiResponse(
        responseCode = "200",
        description = "보안 검사를 취소했거나 이미 취소된 실행의 현재 상태를 반환했다",
        content = @Content(schema = @Schema(implementation = ScanRunResponse.class))),
    @ApiResponse(
        responseCode = "401",
        description = UNAUTHORIZED,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "404",
        description = SCAN_NOT_FOUND,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "409",
        description = "이미 completed·failed·timed_out·skipped 종료 상태라 취소할 수 없다(SCAN_NOT_CANCELLABLE)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "500",
        description = SERVER_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class)))
  })
  public ScanRunResponse cancelScan(
      @AuthenticationPrincipal @Parameter(hidden = true) Jwt jwt,
      @PathVariable("workflowId")
          @Parameter(
              description = "워크플로 ID",
              schema = @Schema(format = "uuid"),
              example = WORKFLOW_ID)
          String workflowId,
      @PathVariable("versionId")
          @Parameter(description = "버전 ID", schema = @Schema(format = "uuid"), example = VERSION_ID)
          String versionId,
      @PathVariable("scanRunId")
          @Parameter(
              description = "취소할 보안 검사 실행 ID",
              schema = @Schema(format = "uuid"),
              example = SCAN_RUN_ID)
          String scanRunId) {
    return new ScanRunResponse(
        ScanRunData.from(scans.cancelScan(jwt.getSubject(), workflowId, versionId, scanRunId)));
  }

  @GetMapping("/api/workflows/{workflowId}/versions/{versionId}/scans/{scanRunId}/report")
  @Operation(
      summary = "완료된 보안 검사의 상세 리포트(serviceReport) 조회",
      description =
          "소유권을 검증한 뒤 비공개 S3에 저장된 serviceReport 원문 JSON을 읽어 반환한다. S3 키나 직접 URL은 브라우저에 노출하지 않는다.")
  @ApiResponses({
    @ApiResponse(
        responseCode = "200",
        description = "완료된 보안 검사의 serviceReport 상세를 반환했다",
        content = @Content(schema = @Schema(implementation = ScanReportResponse.class))),
    @ApiResponse(
        responseCode = "401",
        description = UNAUTHORIZED,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "404",
        description = SCAN_NOT_FOUND,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "409",
        description = "검사가 아직 완료되지 않았거나, 건너뛴(skipped) 실행이거나, 리포트가 없다(SCAN_REPORT_NOT_AVAILABLE)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "500",
        description = SERVER_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "503",
        description = "비공개 S3에서 리포트를 읽을 수 없다(STORAGE_UNAVAILABLE)",
        content = @Content(schema = @Schema(implementation = ApiError.class)))
  })
  public ScanReportResponse getScanReport(
      @AuthenticationPrincipal @Parameter(hidden = true) Jwt jwt,
      @PathVariable("workflowId")
          @Parameter(
              description = "워크플로 ID",
              schema = @Schema(format = "uuid"),
              example = WORKFLOW_ID)
          String workflowId,
      @PathVariable("versionId")
          @Parameter(description = "버전 ID", schema = @Schema(format = "uuid"), example = VERSION_ID)
          String versionId,
      @PathVariable("scanRunId")
          @Parameter(
              description = "보안 검사 실행 ID",
              schema = @Schema(format = "uuid"),
              example = SCAN_RUN_ID)
          String scanRunId) {
    ScanReportView report = scans.getScanReport(jwt.getSubject(), workflowId, versionId, scanRunId);
    return new ScanReportResponse(ScanReportData.from(report));
  }

  private static Integer parseLimit(String limit) {
    if (limit == null) {
      return null;
    }
    try {
      return Integer.valueOf(limit);
    } catch (NumberFormatException e) {
      throw ScanException.invalidLimit();
    }
  }

  @Schema(requiredProperties = "data")
  public record ScanRunResponse(ScanRunData data) {}

  @Schema(requiredProperties = "data")
  public record LatestScanResponse(
      @JsonInclude(JsonInclude.Include.ALWAYS)
          @Schema(
              description = "최신 보안 검사 실행 정보. 검사 이력이 없으면 null",
              types = {"object", "null"},
              schemaResolution = Schema.SchemaResolution.INLINE)
          ScanRunData data) {}

  @Schema(requiredProperties = "data")
  public record ScanListResponse(ScanListData data) {}

  @Schema(requiredProperties = {"items", "nextCursor"})
  public record ScanListData(
      List<ScanRunData> items,
      @JsonInclude(JsonInclude.Include.ALWAYS)
          @Schema(
              description = "다음 페이지에 사용할 커서. 마지막 페이지에서는 null",
              types = {"string", "null"})
          String nextCursor) {}

  @Schema(requiredProperties = "data")
  public record ScanReportResponse(ScanReportData data) {}

  @Schema(
      requiredProperties = {
        "scanRunId",
        "workflowId",
        "workflowVersionId",
        "versionLabel",
        "inputSha256",
        "versions",
        "serviceReport"
      })
  public record ScanReportData(
      @Schema(example = SCAN_RUN_ID) UUID scanRunId,
      @Schema(example = WORKFLOW_ID) UUID workflowId,
      @Schema(example = VERSION_ID) UUID workflowVersionId,
      @Schema(example = "v1") String versionLabel,
      @Schema(example = SHA256) String inputSha256,
      @JsonInclude(JsonInclude.Include.ALWAYS) ScanVersions versions,
      @Schema(description = "워커가 생성한 화면 표시용 정제 한국어 리포트(serviceReport)") JsonNode serviceReport) {
    private static ScanReportData from(ScanReportView view) {
      return new ScanReportData(
          view.scanRunId(),
          view.workflowId(),
          view.workflowVersionId(),
          view.versionLabel(),
          view.inputSha256(),
          view.versions(),
          view.serviceReport());
    }
  }

  @Schema(
      requiredProperties = {
        "scanRunId",
        "workflowId",
        "workflowVersionId",
        "versionLabel",
        "inputSha256",
        "versions",
        "executionStatus",
        "skipReason",
        "analysisCoverage",
        "freshness",
        "policy",
        "publicationStatus",
        "llm",
        "summary",
        "reportAvailable",
        "error",
        "createdAt",
        "startedAt",
        "finishedAt"
      })
  public record ScanRunData(
      @Schema(example = SCAN_RUN_ID) UUID scanRunId,
      @Schema(example = WORKFLOW_ID) UUID workflowId,
      @Schema(example = VERSION_ID) UUID workflowVersionId,
      @Schema(example = "v1") String versionLabel,
      @Schema(example = SHA256) String inputSha256,
      @JsonInclude(JsonInclude.Include.ALWAYS)
          @Schema(
              description = "결과 계약·엔진·규칙 버전. 워커가 결과를 제출하기 전(queued·running·cancelled 등)에는 null",
              types = {"object", "null"},
              schemaResolution = Schema.SchemaResolution.INLINE)
          ScanVersions versions,
      @Schema(
              description = "검사 실행 상태",
              allowableValues = {
                "queued",
                "running",
                "completed",
                "failed",
                "timed_out",
                "cancelled",
                "skipped"
              },
              example = "queued")
          String executionStatus,
      @JsonInclude(JsonInclude.Include.ALWAYS)
          @Schema(
              description =
                  "검사를 건너뛴 이유. executionStatus가 skipped일 때만 값이 있고(file_too_large: 파일이 SCAN_MAX_FILE_BYTES를 초과), 그 밖에는 null",
              types = {"string", "null"},
              example = "file_too_large")
          String skipReason,
      @Schema(
              description = "지원 프로파일 기준 분석 범위",
              allowableValues = {"checked", "partial", "unsupported", "unknown"},
              example = "unknown")
          String analysisCoverage,
      @Schema(
              description =
                  "완료된 검사가 현재 운영 중인 엔진·규칙 버전(SCAN_CURRENT_ENGINE_VERSION, SCAN_CURRENT_RULES_VERSION)과 같은지. 두 버전이 모두 같으면 current, 하나라도 다르면 outdated. 완료(completed)가 아니거나, 기준 버전이 비어 있거나, 실행에 기록된 버전이 없으면 unknown",
              allowableValues = {"current", "outdated", "unknown"},
              example = "unknown")
          String freshness,
      ScanPolicy policy,
      @Schema(
              description = "공개 상태",
              allowableValues = {"private", "published", "withdrawn"},
              example = "private")
          String publicationStatus,
      ScanLlm llm,
      @JsonInclude(JsonInclude.Include.ALWAYS)
          @Schema(
              description = "화면 기본 구성용 요약. completed가 아니면 null",
              types = {"object", "null"},
              schemaResolution = Schema.SchemaResolution.INLINE)
          ScanSummary summary,
      @Schema(description = "true이면 GET .../scans/{scanRunId}/report로 상세 serviceReport를 조회할 수 있다")
          boolean reportAvailable,
      @JsonInclude(JsonInclude.Include.ALWAYS)
          @Schema(
              description = "failed·timed_out 오류 정보. 그 밖의 상태에서는 null",
              types = {"object", "null"},
              schemaResolution = Schema.SchemaResolution.INLINE)
          ScanError error,
      @Schema(example = TIMESTAMP) Instant createdAt,
      @JsonInclude(JsonInclude.Include.ALWAYS)
          @Schema(
              description = "워커가 처음 파일을 받은 시각. 시작 전에는 null",
              types = {"string", "null"},
              format = "date-time")
          Instant startedAt,
      @JsonInclude(JsonInclude.Include.ALWAYS)
          @Schema(
              description = "종료 상태가 된 시각. 종료 전에는 null",
              types = {"string", "null"},
              format = "date-time")
          Instant finishedAt) {
    private static ScanRunData from(ScanRunView view) {
      return new ScanRunData(
          view.scanRunId(),
          view.workflowId(),
          view.workflowVersionId(),
          view.versionLabel(),
          view.inputSha256(),
          view.versions(),
          view.executionStatus(),
          view.skipReason(),
          view.analysisCoverage(),
          view.freshness(),
          view.policy(),
          view.publicationStatus(),
          view.llm(),
          view.summary(),
          view.reportAvailable(),
          view.error(),
          view.createdAt(),
          view.startedAt(),
          view.finishedAt());
    }
  }
}
