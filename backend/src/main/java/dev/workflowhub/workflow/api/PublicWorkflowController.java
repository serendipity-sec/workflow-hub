package dev.workflowhub.workflow.api;

import dev.workflowhub.common.api.ApiError;
import dev.workflowhub.workflow.service.PublicWorkflowQueryService;
import dev.workflowhub.workflow.service.PublicWorkflowQueryService.Detail;
import dev.workflowhub.workflow.service.PublicWorkflowQueryService.Page;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.headers.Header;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.security.SecurityRequirements;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(path = "/api/public/workflows", produces = MediaType.APPLICATION_JSON_VALUE)
@Tag(name = "public-workflows")
public class PublicWorkflowController {
  private static final String NOT_FOUND =
      "공개 워크플로 또는 버전을 찾을 수 없다(PUBLIC_WORKFLOW_VERSION_NOT_FOUND)";
  private static final String SERVER_ERROR = "예상하지 못한 서버 오류";
  private static final CacheControl NO_STORE = CacheControl.noStore();

  private final PublicWorkflowQueryService queries;

  public PublicWorkflowController(PublicWorkflowQueryService queries) {
    this.queries = queries;
  }

  @GetMapping
  @SecurityRequirements
  @Operation(
      summary = "공개 워크플로 목록",
      description = "공개 버전이 있는 워크플로마다 최근 등록된 공개 버전을 대표로 표시한다. 응답은 캐시하지 않는다.")
  @ApiResponses({
    @ApiResponse(
        responseCode = "200",
        description = "공개 워크플로 목록과 다음 페이지 커서",
        content = @Content(schema = @Schema(implementation = ListResponse.class))),
    @ApiResponse(
        responseCode = "400",
        description = "유효하지 않은 정렬, 한도 또는 커서(INVALID_SORT, INVALID_LIMIT, INVALID_CURSOR)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "500",
        description = SERVER_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class)))
  })
  public ResponseEntity<ListResponse> list(
      @RequestParam(name = "sort", defaultValue = "name")
          @Parameter(
              description = "제목 오름차순, 워크플로 생성 시각 내림차순 또는 대표 공개 버전 등록 시각 내림차순",
              schema =
                  @Schema(
                      allowableValues = {"name", "createdAt", "updatedAt"},
                      defaultValue = "name"))
          String sort,
      @RequestParam(name = "limit", required = false)
          @Parameter(
              schema =
                  @Schema(type = "integer", minimum = "1", maximum = "100", defaultValue = "20"))
          String limit,
      @RequestParam(name = "cursor", required = false)
          @Parameter(description = "이전 응답의 nextCursor를 같은 sort와 함께 사용한다")
          String cursor) {
    return ResponseEntity.ok()
        .cacheControl(NO_STORE)
        .body(
            new ListResponse(
                queries.list(sort, WorkflowQueryController.parseLimit(limit), cursor)));
  }

  @GetMapping("/{workflowId}")
  @SecurityRequirements
  @Operation(
      summary = "대표 공개 버전 상세",
      description =
          "공개 버전 중 가장 최근에 등록된 버전의 상세와 전환할 수 있는 공개 버전 목록을 반환한다. 안내가 있으면 본문, AI 생성 여부, 작성자 수정 여부를 포함한다.")
  @ApiResponses({
    @ApiResponse(
        responseCode = "200",
        description = "대표 공개 버전 상세",
        content = @Content(schema = @Schema(implementation = DetailResponse.class))),
    @ApiResponse(
        responseCode = "404",
        description = NOT_FOUND,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "500",
        description = SERVER_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class)))
  })
  public ResponseEntity<DetailResponse> representative(
      @PathVariable("workflowId") String workflowId) {
    return ResponseEntity.ok()
        .cacheControl(NO_STORE)
        .body(new DetailResponse(queries.detail(workflowId, null)));
  }

  @GetMapping("/{workflowId}/versions/{versionId}")
  @SecurityRequirements
  @Operation(
      summary = "특정 공개 버전 상세",
      description =
          "선택한 공개 버전의 상세와 전환할 수 있는 공개 버전 목록을 반환한다. 안내가 있으면 본문, AI 생성 여부, 작성자 수정 여부를 포함한다.")
  @ApiResponses({
    @ApiResponse(
        responseCode = "200",
        description = "선택한 공개 버전 상세",
        content = @Content(schema = @Schema(implementation = DetailResponse.class))),
    @ApiResponse(
        responseCode = "404",
        description = NOT_FOUND,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "500",
        description = SERVER_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class)))
  })
  public ResponseEntity<DetailResponse> detail(
      @PathVariable("workflowId") String workflowId, @PathVariable("versionId") String versionId) {
    return ResponseEntity.ok()
        .cacheControl(NO_STORE)
        .body(new DetailResponse(queries.detail(workflowId, versionId)));
  }

  @GetMapping("/{workflowId}/versions/{versionId}/download")
  @Operation(
      summary = "공개 버전 원본 다운로드",
      description = "로그인 사용자가 선택한 공개 버전의 저장된 JSON 원본을 받는다. 응답은 캐시하지 않는다.")
  @ApiResponses({
    @ApiResponse(
        responseCode = "200",
        description = "선택한 공개 버전의 원본 JSON",
        headers =
            @Header(
                name = HttpHeaders.CONTENT_DISPOSITION,
                description = "UTF-8 첨부 파일명 {title}-{versionLabel}.json",
                schema = @Schema(type = "string")),
        content =
            @Content(
                mediaType = MediaType.APPLICATION_JSON_VALUE,
                schema = @Schema(type = "string", format = "binary"))),
    @ApiResponse(
        responseCode = "401",
        description = "로그인 인증이 없거나 토큰이 유효하지 않다(UNAUTHORIZED)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "404",
        description = NOT_FOUND,
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "503",
        description = "공개 기록과 일치하는 원본 파일을 읽을 수 없다(STORAGE_UNAVAILABLE)",
        content = @Content(schema = @Schema(implementation = ApiError.class))),
    @ApiResponse(
        responseCode = "500",
        description = SERVER_ERROR,
        content = @Content(schema = @Schema(implementation = ApiError.class)))
  })
  public ResponseEntity<byte[]> download(
      @PathVariable("workflowId") String workflowId, @PathVariable("versionId") String versionId) {
    var download = queries.download(workflowId, versionId);
    return WorkflowQueryController.downloadResponse(download)
        .cacheControl(NO_STORE)
        .body(download.content());
  }

  public record ListResponse(Page data) {}

  public record DetailResponse(Detail data) {}
}
