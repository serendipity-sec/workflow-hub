package dev.workflowhub.analysis.api;

import com.fasterxml.jackson.annotation.JsonInclude;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonError;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonRequestOutcome;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonResultSummary;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonResultView;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonRunView;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonVersionRef;
import dev.workflowhub.analysis.service.AssessmentComparisonService;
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
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;

@RestController
@RequestMapping(
    value = "/api/workflows/{workflowId}/assessment-comparisons",
    produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "analysis")
public class AssessmentComparisonController {
  private static final String WORKFLOW_ID = "0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10";
  private static final String BASE_VERSION_ID = "5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33";
  private static final String TARGET_VERSION_ID = "7c3e9a2b-1d4f-4b8a-9c6e-2f5a8b1d0e44";
  private static final String COMPARISON_RUN_ID = "c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f";
  private static final String TIMESTAMP = "2026-11-30T00:10:00Z";
  private static final String UNAUTHORIZED = "토큰이 없거나 유효하지 않다(UNAUTHORIZED)";
  private static final String WORKFLOW_OR_VERSION_NOT_FOUND =
      "소유 워크플로 또는 비교할 버전을 찾을 수 없다. 다른 사용자의 워크플로, 삭제된 워크플로·버전, 다른 워크플로의 버전, 존재하지 않는 ID가 모두 해당한다(WORKFLOW_NOT_FOUND, WORKFLOW_VERSION_NOT_FOUND)";
  private static final String COMPARISON_NOT_FOUND =
      "요청한 소유 비교 실행을 찾을 수 없다. 워크플로나 기준·대상 버전이 삭제됐어도 같다(COMPARISON_NOT_FOUND)";
  private static final String SERVER_ERROR = "예상하지 못한 서버 오류. 응답의 requestId로 서버 로그를 찾는다";
  private final AssessmentComparisonService comparisons;

  public AssessmentComparisonController(AssessmentComparisonService comparisons) {
    this.comparisons = comparisons;
  }

  @PostMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
  @Operation(
      summary = "두 버전의 assessment 비교 요청",
      description =
          "같은 워크플로의 기준(base) 버전과 대상(target) 버전을 비교하는 비동기 실행을 요청한다. 각 버전의 가장 최근 completed 보안 검사를 입력으로 쓰며, 비교는 워커가 계산하고 서버는 결과의 출력 계약을 검증해 저장한다. 비교는 방향이 있다(기준 -> 대상). 같은 검사 쌍의 queued·running 실행이 있으면 새로 만들거나 발행하지 않고 그 실행을 202로 돌려주고, completed 실행이 있으면 200으로 돌려준다. 같은 쌍의 이전 실행이 failed·timed_out·cancelled뿐이면 새 실행을 만들어 202로 돌려준다. 어느 버전에 새 completed 검사가 생기면 다른 쌍이므로 새 실행이 만들어진다. 비교 결과는 '이미 보고된 정적 finding'의 대응 관계일 뿐이며, 실행 여부·동작 보존·공격 차단·보안 동등성을 확인한 것이 아니다. not_observed는 비교 가능한 범위에서 이전 관찰이 다시 나타나지 않았다는 뜻이다. 202는 서버가 실행을 저장해 보존하고 처리한다는 뜻이며 SQS 발행 완료를 보장하지 않는다. 발행 결과를 알 수 없는 실패(시간 초과 등)이면 실행을 보존하고 202를 돌려주며 미확인 시도는 회수기가 같은 attemptId로 다시 발행한다. SQS가 첫 발행을 명확히 거부하면 실행을 failed(comparison_dispatch_failed)로 마감하고 503을 돌려준다.")
  @ApiResponses({
    @ApiResponse(
        responseCode = "202",
        description =
            "새 비교 실행을 만들었거나 같은 검사 쌍의 queued·running 실행을 돌려줬다. 재사용한 경우 SQS 메시지는 다시 발행하지 않는다",
        content =
            @Content(
                schema = @Schema(implementation = ComparisonRunResponse.class),
                examples =
                    @ExampleObject(
                        name = "queued",
                        value =
                            """
                            {"data":{
                              "comparisonRunId":"c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
                              "workflowId":"0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10",
                              "base":{"versionId":"5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33","versionLabel":"v1","scanRunId":"9f8e7d6c-5b4a-4321-9876-543210fedcba"},
                              "target":{"versionId":"7c3e9a2b-1d4f-4b8a-9c6e-2f5a8b1d0e44","versionLabel":"v2","scanRunId":"3a4b5c6d-7e8f-4901-a2b3-c4d5e6f70812"},
                              "executionStatus":"queued",
                              "result":null,
                              "error":null,
                              "createdAt":"2026-11-30T00:10:00Z",
                              "startedAt":null,
                              "finishedAt":null
                            }}
                            """))),
    @ApiResponse(
        responseCode = "200",
        description = "같은 검사 쌍의 completed 비교 실행이 이미 있어 그 실행을 그대로 돌려줬다. 새 실행을 만들거나 발행하지 않았다",
        content =
            @Content(
                schema = @Schema(implementation = ComparisonRunResponse.class),
                examples =
                    @ExampleObject(
                        name = "completed",
                        value =
                            """
                            {"data":{
                              "comparisonRunId":"c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
                              "workflowId":"0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10",
                              "base":{"versionId":"5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33","versionLabel":"v1","scanRunId":"9f8e7d6c-5b4a-4321-9876-543210fedcba"},
                              "target":{"versionId":"7c3e9a2b-1d4f-4b8a-9c6e-2f5a8b1d0e44","versionLabel":"v2","scanRunId":"3a4b5c6d-7e8f-4901-a2b3-c4d5e6f70812"},
                              "executionStatus":"completed",
                              "result":{
                                "comparisonVersion":"1.0.0",
                                "status":"compared",
                                "workerStatus":"compared",
                                "basis":"same_assessment_contract",
                                "counts":{"beforeFindings":3,"afterFindings":2,"persisting":1,"notObserved":2,"newlyObserved":1,"inconclusive":0},
                                "codes":[],
                                "backendCodes":[],
                                "limitations":{"scope":"all_reported_static_findings","execution":"not_run","behaviorPreserved":"not_verified","exploitBlocked":"not_verified","securityEquivalent":"not_claimed"}
                              },
                              "error":null,
                              "createdAt":"2026-11-30T00:10:00Z",
                              "startedAt":"2026-11-30T00:10:02Z",
                              "finishedAt":"2026-11-30T00:10:09Z"
                            }}
                            """))),
    @ApiResponse(
        responseCode = "400",
        description =
            "본문이 없거나 JSON이 아니다, baseVersionId·targetVersionId가 없거나 UUID가 아니다(BAD_REQUEST), 또는 두 버전이 같다(SAME_VERSION_COMPARISON)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "401",
        description = UNAUTHORIZED,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "404",
        description = WORKFLOW_OR_VERSION_NOT_FOUND,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "409",
        description =
            "기준 또는 대상 버전에 completed 보안 검사가 없다(COMPLETED_SCAN_REQUIRED). details.missing에 'base'·'target' 중 부족한 쪽이 담긴다. failed·running 검사만 있는 버전도 해당한다",
        content =
            @Content(
                schema = @Schema(implementation = ApiError.class),
                examples =
                    @ExampleObject(
                        value =
                            """
                            {"code":"COMPLETED_SCAN_REQUIRED","message":"Both versions need a completed security scan before they can be compared","requestId":"3f1c0f5e-52a8-4d2b-9a43-6b2f6f8f0c11","details":{"missing":["target"]}}
                            """))),
    @ApiResponse(
        responseCode = "415",
        description = "Content-Type이 application/json이 아니다(UNSUPPORTED_MEDIA_TYPE)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "500",
        description = SERVER_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "503",
        description =
            "COMPARISON_DISPATCH_UNAVAILABLE. 최초 요청이 아직 미확인 상태인 첫 시도를 맡고 있는 동안 SQS가 발행을 명확히 거부하면 이 응답을 반환한다. 실행은 failed(error.code=comparison_dispatch_failed, retryable=false)로 남으므로 잠시 뒤 같은 쌍을 다시 요청하면 새 실행이 만들어진다",
        content = @Content(schema = @Schema(implementation = ApiError.class)))
  })
  public ResponseEntity<ComparisonRunResponse> requestComparison(
      @AuthenticationPrincipal @Parameter(hidden = true) Jwt jwt,
      @PathVariable("workflowId")
          @Parameter(
              description = "워크플로 ID",
              schema = @Schema(format = "uuid"),
              example = WORKFLOW_ID)
          String workflowId,
      @RequestBody CreateComparisonRequest request) {
    ComparisonRequestOutcome outcome =
        comparisons.requestComparison(
            jwt.getSubject(), workflowId, request.baseVersionId(), request.targetVersionId());
    HttpStatus status = outcome.reusedCompleted() ? HttpStatus.OK : HttpStatus.ACCEPTED;
    return ResponseEntity.status(status)
        .body(new ComparisonRunResponse(ComparisonRunData.from(outcome.view())));
  }

  @GetMapping("/{comparisonRunId}")
  @Operation(
      summary = "assessment 비교 실행 상태·요약 조회 (폴링 대상)",
      description =
          "비교 실행의 상태, 기준·대상 버전과 검사 실행, 완료 시 요약(상태·근거·항목 수·사유 코드·제한)을 DB에서 조회한다. 항목별 상세는 completed일 때 GET .../result로 지연 조회한다. counts는 이미 보고된 정적 관찰의 개수이며 취약점 개수가 아니다. notObserved는 비교 가능한 범위에서 이전 관찰이 다시 나타나지 않았다는 뜻이다. result.status가 요약 판정의 기준이다. 두 검사의 엔진·규칙·assessment 버전이 다르면 워커가 compared를 냈더라도 서버가 status를 inconclusive로 낮추고 backendCodes에 scan_versions_changed를 남긴다. 이때 workerStatus는 워커의 원래 판정이고, counts와 GET .../result 원문의 항목 상태는 워커 판정 그대로이므로 확정된 변화로 해석하지 않는다.")
  @ApiResponses({
    @ApiResponse(
        responseCode = "200",
        description = "비교 실행 상태·요약을 조회했다",
        content =
            @Content(
                schema = @Schema(implementation = ComparisonRunResponse.class),
                examples =
                    @ExampleObject(
                        name = "running",
                        value =
                            """
                            {"data":{
                              "comparisonRunId":"c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f",
                              "workflowId":"0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10",
                              "base":{"versionId":"5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33","versionLabel":"v1","scanRunId":"9f8e7d6c-5b4a-4321-9876-543210fedcba"},
                              "target":{"versionId":"7c3e9a2b-1d4f-4b8a-9c6e-2f5a8b1d0e44","versionLabel":"v2","scanRunId":"3a4b5c6d-7e8f-4901-a2b3-c4d5e6f70812"},
                              "executionStatus":"running",
                              "result":null,
                              "error":null,
                              "createdAt":"2026-11-30T00:10:00Z",
                              "startedAt":"2026-11-30T00:10:02Z",
                              "finishedAt":null
                            }}
                            """))),
    @ApiResponse(
        responseCode = "401",
        description = UNAUTHORIZED,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "404",
        description = COMPARISON_NOT_FOUND,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "500",
        description = SERVER_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class)))
  })
  public ComparisonRunResponse getComparison(
      @AuthenticationPrincipal @Parameter(hidden = true) Jwt jwt,
      @PathVariable("workflowId")
          @Parameter(
              description = "워크플로 ID",
              schema = @Schema(format = "uuid"),
              example = WORKFLOW_ID)
          String workflowId,
      @PathVariable("comparisonRunId")
          @Parameter(
              description = "비교 실행 ID",
              schema = @Schema(format = "uuid"),
              example = COMPARISON_RUN_ID)
          String comparisonRunId) {
    return new ComparisonRunResponse(
        ComparisonRunData.from(
            comparisons.getComparison(jwt.getSubject(), workflowId, comparisonRunId)));
  }

  @GetMapping("/{comparisonRunId}/result")
  @Operation(
      summary = "완료된 assessment 비교의 상세 결과(comparison) 조회",
      description =
          "소유권을 검증한 뒤 비공개 S3에 저장된, 출력 계약 검증을 통과한 comparison JSON을 그대로 반환한다. S3 키나 직접 URL은 브라우저에 노출하지 않는다. rechecks(이전 관찰마다 한 항목)의 상태는 persisting·not_observed·inconclusive이고, newFindings(이후에만 있는 관찰)의 상태는 newly_observed·inconclusive다. newly_observed는 rechecks에 올 수 없다. not_observed를 취약점 해결·공격 차단·정상 기능 보존으로 표시하면 안 된다. 출력의 limitations는 정적 관찰만 비교했고 실행·동작 보존·익스플로잇 차단·보안 동등성은 확인하지 않았음을 고정 값으로 담는다. 판정의 기준은 함께 반환하는 status·backendCodes다. 두 검사의 엔진·규칙·assessment 버전이 다르면 원문 comparison.status가 compared여도 status는 inconclusive이고 backendCodes에 scan_versions_changed가 있다.")
  @ApiResponses({
    @ApiResponse(
        responseCode = "200",
        description = "완료된 비교의 comparison 원문을 반환했다",
        content = @Content(schema = @Schema(implementation = ComparisonResultResponse.class))),
    @ApiResponse(
        responseCode = "401",
        description = UNAUTHORIZED,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "404",
        description =
            COMPARISON_NOT_FOUND
                + ". 결과 객체는 기준·대상 버전 삭제 뒤에만 정리되므로 정리된 결과도 이 코드다."
                + " completed인데 결과 키가 없으면 방어적으로 COMPARISON_RESULT_NOT_FOUND",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "409",
        description = "비교가 아직 completed가 아니다(COMPARISON_NOT_COMPLETED)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "500",
        description = SERVER_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "503",
        description = "비공개 S3에서 결과를 읽을 수 없다(STORAGE_UNAVAILABLE)",
        content = @Content(schema = @Schema(implementation = ApiError.class)))
  })
  public ComparisonResultResponse getComparisonResult(
      @AuthenticationPrincipal @Parameter(hidden = true) Jwt jwt,
      @PathVariable("workflowId")
          @Parameter(
              description = "워크플로 ID",
              schema = @Schema(format = "uuid"),
              example = WORKFLOW_ID)
          String workflowId,
      @PathVariable("comparisonRunId")
          @Parameter(
              description = "비교 실행 ID",
              schema = @Schema(format = "uuid"),
              example = COMPARISON_RUN_ID)
          String comparisonRunId) {
    ComparisonResultView view =
        comparisons.getComparisonResult(jwt.getSubject(), workflowId, comparisonRunId);
    return new ComparisonResultResponse(
        new ComparisonResultData(
            view.comparisonRunId(), view.status(), view.backendCodes(), view.comparison()));
  }

  @Schema(
      description = "비교 요청 본문. 같은 워크플로의 서로 다른 두 버전이어야 한다",
      requiredProperties = {"baseVersionId", "targetVersionId"})
  public record CreateComparisonRequest(
      @Schema(
              description = "기준(이전) 버전 ID",
              type = "string",
              format = "uuid",
              example = BASE_VERSION_ID)
          String baseVersionId,
      @Schema(
              description = "대상(이후) 버전 ID. 기준 버전과 달라야 한다",
              type = "string",
              format = "uuid",
              example = TARGET_VERSION_ID)
          String targetVersionId) {}

  @Schema(requiredProperties = "data")
  public record ComparisonRunResponse(ComparisonRunData data) {}

  @Schema(requiredProperties = "data")
  public record ComparisonResultResponse(ComparisonResultData data) {}

  @Schema(requiredProperties = {"comparisonRunId", "status", "backendCodes", "comparison"})
  public record ComparisonResultData(
      @Schema(example = COMPARISON_RUN_ID) UUID comparisonRunId,
      @Schema(
              description =
                  "서버가 확정한 요약 판정(GET /{comparisonRunId}의 result.status와 같다). 원문 comparison.status와 다르면 서버가 검사 버전 차이로 inconclusive로 낮춘 것이다",
              allowableValues = {"compared", "inconclusive"},
              example = "compared")
          String status,
      @Schema(
              description =
                  "서버가 덧붙인 사유 코드. 현재 scan_versions_changed만 있다. 있으면 원문의 항목 상태를 확정된 변화로 해석하지 않는다")
          List<String> backendCodes,
      @Schema(
              description =
                  "워커가 계산하고 서버가 출력 계약(comparisonVersion 1.0.0)을 검증한 comparison JSON 원문. 항목 상태 not_observed는 이전 관찰이 비교 가능한 범위에서 다시 나타나지 않았다는 뜻이다")
          JsonNode comparison) {}

  @Schema(
      requiredProperties = {
        "comparisonRunId",
        "workflowId",
        "base",
        "target",
        "executionStatus",
        "result",
        "error",
        "createdAt",
        "startedAt",
        "finishedAt"
      })
  public record ComparisonRunData(
      @Schema(example = COMPARISON_RUN_ID) UUID comparisonRunId,
      @Schema(example = WORKFLOW_ID) UUID workflowId,
      @Schema(description = "기준 버전과 그 입력이 된 completed 검사 실행") ComparisonVersionRef base,
      @Schema(description = "대상 버전과 그 입력이 된 completed 검사 실행") ComparisonVersionRef target,
      @Schema(
              description = "비교 실행 상태",
              allowableValues = {
                "queued",
                "running",
                "completed",
                "failed",
                "timed_out",
                "cancelled"
              },
              example = "queued")
          String executionStatus,
      @JsonInclude(JsonInclude.Include.ALWAYS)
          @Schema(
              description = "completed일 때의 요약. 그 밖의 상태에서는 null",
              types = {"object", "null"},
              schemaResolution = Schema.SchemaResolution.INLINE)
          ComparisonResultSummary result,
      @JsonInclude(JsonInclude.Include.ALWAYS)
          @Schema(
              description = "failed·timed_out 오류 정보. 그 밖의 상태(cancelled 포함)에서는 null",
              types = {"object", "null"},
              schemaResolution = Schema.SchemaResolution.INLINE)
          ComparisonError error,
      @Schema(example = TIMESTAMP) Instant createdAt,
      @JsonInclude(JsonInclude.Include.ALWAYS)
          @Schema(
              description = "워커가 처음 입력을 받은 시각. 시작 전에는 null",
              types = {"string", "null"},
              format = "date-time")
          Instant startedAt,
      @JsonInclude(JsonInclude.Include.ALWAYS)
          @Schema(
              description = "종료 상태가 된 시각. 종료 전에는 null",
              types = {"string", "null"},
              format = "date-time")
          Instant finishedAt) {
    private static ComparisonRunData from(ComparisonRunView view) {
      return new ComparisonRunData(
          view.comparisonRunId(),
          view.workflowId(),
          view.base(),
          view.target(),
          view.executionStatus(),
          view.result(),
          view.error(),
          view.createdAt(),
          view.startedAt(),
          view.finishedAt());
    }
  }
}
