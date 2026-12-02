package dev.workflowhub.workflow.api;

import dev.workflowhub.common.api.ApiError;
import dev.workflowhub.workflow.service.WorkflowPublicationException;
import dev.workflowhub.workflow.service.WorkflowPublicationService;
import dev.workflowhub.workflow.service.WorkflowPublicationService.PublicationResult;
import dev.workflowhub.workflow.service.WorkflowPublicationService.PublishRequest;
import dev.workflowhub.workflow.service.WorkflowQueryException;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.ExampleObject;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import java.sql.SQLException;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.NestedRuntimeException;
import org.springframework.dao.DataAccessException;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.transaction.TransactionException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.HandlerMapping;

@RestController
@Tag(name = "workflows")
@RequestMapping("/api/workflows/{workflowId}/versions/{versionId}")
public class WorkflowPublicationController {
  private static final Logger log = LoggerFactory.getLogger(WorkflowPublicationController.class);
  private static final String UNAUTHORIZED = "토큰이 없거나 유효하지 않다(UNAUTHORIZED)";
  private static final String NOT_FOUND = "소유한 버전을 찾을 수 없다(WORKFLOW_VERSION_NOT_FOUND)";
  private final WorkflowPublicationService publications;

  public WorkflowPublicationController(WorkflowPublicationService publications) {
    this.publications = publications;
  }

  @PostMapping(
      path = "/publish",
      consumes = MediaType.APPLICATION_JSON_VALUE,
      produces = MediaType.APPLICATION_JSON_VALUE)
  @Operation(
      summary = "내 워크플로 버전 공개",
      description =
          "선택한 버전의 최신 검사와 소유자의 원본 민감정보 확인을 바탕으로 공개한다. 이미 공개된 버전이면 기존 공개 기록을 유지하고 published를 반환한다. 공개 메타데이터를 바꾸려면 철회한 뒤 다시 공개한다.",
      requestBody =
          @io.swagger.v3.oas.annotations.parameters.RequestBody(
              required = true,
              content =
                  @Content(
                      schema = @Schema(implementation = PublishRequest.class),
                      examples =
                          @ExampleObject(
                              value =
                                  """
                          {"redistributionType":"MIT","sensitiveDataReview":{"noSecrets":true,"noDirectAuthHeaders":true,"noPinData":true,"noPersonalData":true,"noInternalAddresses":true}}
                          """))))
  @ApiResponse(responseCode = "200", description = "버전이 공개됐다(published)")
  @ApiResponse(
      responseCode = "400",
      description = "잘못된 JSON, 공개 메타데이터 또는 출처 URL(BAD_REQUEST)",
      content = @Content(schema = @Schema(implementation = ApiError.class)))
  @ApiResponse(
      responseCode = "401",
      description = UNAUTHORIZED,
      content = @Content(schema = @Schema(implementation = ApiError.class)))
  @ApiResponse(
      responseCode = "404",
      description = NOT_FOUND,
      content = @Content(schema = @Schema(implementation = ApiError.class)))
  @ApiResponse(
      responseCode = "409",
      description =
          "PUBLISH_SCAN_NOT_COMPLETED, PUBLISH_SCAN_OUTDATED, PUBLISH_VERSION_HASH_MISMATCH, PUBLISH_POLICY_BLOCKED 또는 PUBLISH_POLICY_NOT_COMPLETED",
      content = @Content(schema = @Schema(implementation = ApiError.class)))
  @ApiResponse(
      responseCode = "422",
      description =
          "SENSITIVE_REVIEW_REQUIRED, INVALID_REDISTRIBUTION_POLICY 또는 PUBLICATION_METADATA_TOO_LONG (details.field, details.maxLength)",
      content = @Content(schema = @Schema(implementation = ApiError.class)))
  public PublicationResponse publish(
      @AuthenticationPrincipal @Parameter(hidden = true) Jwt jwt,
      @PathVariable String workflowId,
      @PathVariable String versionId,
      @RequestBody(required = false) PublishRequest request) {
    long started = System.nanoTime();
    var result = publications.publish(jwt.getSubject(), workflowId, versionId, request);
    return succeeded("publish", result, started);
  }

  @PostMapping(path = "/withdraw", produces = MediaType.APPLICATION_JSON_VALUE)
  @Operation(
      summary = "내 워크플로 버전 공개 철회",
      description = "공개된 버전을 철회한다. 공개한 적 없는 버전은 private, 이미 철회한 버전은 withdrawn을 그대로 반환한다.")
  @ApiResponse(responseCode = "200", description = "철회 후 또는 현재 공개 상태(withdrawn, 공개한 적 없으면 private)")
  @ApiResponse(
      responseCode = "401",
      description = UNAUTHORIZED,
      content = @Content(schema = @Schema(implementation = ApiError.class)))
  @ApiResponse(
      responseCode = "404",
      description = NOT_FOUND,
      content = @Content(schema = @Schema(implementation = ApiError.class)))
  public PublicationResponse withdraw(
      @AuthenticationPrincipal @Parameter(hidden = true) Jwt jwt,
      @PathVariable String workflowId,
      @PathVariable String versionId) {
    long started = System.nanoTime();
    var result = publications.withdraw(jwt.getSubject(), workflowId, versionId);
    return succeeded("withdraw", result, started);
  }

  private static PublicationResponse succeeded(
      String operation, PublicationResult result, long started) {
    log.info(
        "event=workflow.publication.request_succeeded operation={} workflowId={} versionId={} state={} durationMs={}",
        operation,
        result.workflowId(),
        result.versionId(),
        result.publicationStatus(),
        TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started));
    return new PublicationResponse(result);
  }

  @ExceptionHandler(WorkflowPublicationException.class)
  ResponseEntity<ApiError> publicationRejected(
      WorkflowPublicationException error, HttpServletRequest request) {
    logRejected(request, error.status().value(), error.code());
    return ResponseEntity.status(error.status())
        .body(ApiError.of(error.code(), error.getMessage(), error.details()));
  }

  @ExceptionHandler(WorkflowQueryException.class)
  ResponseEntity<ApiError> versionNotFound(
      WorkflowQueryException error, HttpServletRequest request) {
    logRejected(request, error.status().value(), error.code());
    return ResponseEntity.status(error.status())
        .body(ApiError.of(error.code(), error.getMessage()));
  }

  @ExceptionHandler({DataAccessException.class, TransactionException.class})
  ResponseEntity<ApiError> persistenceFailed(
      NestedRuntimeException error, HttpServletRequest request) {
    Throwable cause = error.getMostSpecificCause();
    String sqlState = cause instanceof SQLException sql ? sql.getSQLState() : null;
    // JDBC 예외 메시지에 공개 요청이나 DB 행의 값이 포함될 수 있다.
    log.error(
        "event=workflow.publication.persistence_failed route={} status=500 code=INTERNAL_ERROR errorType={} causeType={} sqlState={}",
        request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE),
        error.getClass().getSimpleName(),
        cause.getClass().getSimpleName(),
        sqlState);
    return ResponseEntity.internalServerError()
        .body(ApiError.of("INTERNAL_ERROR", "Unexpected server error"));
  }

  private static void logRejected(HttpServletRequest request, int status, String code) {
    log.warn(
        "event=workflow.publication.request_rejected route={} status={} code={}",
        request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE),
        status,
        code);
  }

  public record PublicationResponse(PublicationResult data) {}
}
