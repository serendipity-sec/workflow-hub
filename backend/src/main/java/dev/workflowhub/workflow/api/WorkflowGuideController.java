package dev.workflowhub.workflow.api;

import dev.workflowhub.common.api.ApiError;
import dev.workflowhub.workflow.service.GuideException;
import dev.workflowhub.workflow.service.GuideGenerationAdmission;
import dev.workflowhub.workflow.service.WorkflowGuideService;
import dev.workflowhub.workflow.service.WorkflowGuideService.Guide;
import dev.workflowhub.workflow.service.WorkflowQueryException;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/workflows/{workflowId}/versions/{versionId}/guide")
public class WorkflowGuideController {
  private final WorkflowGuideService guides;
  private final GuideGenerationAdmission generation;

  public WorkflowGuideController(WorkflowGuideService guides, GuideGenerationAdmission generation) {
    this.guides = guides;
    this.generation = generation;
  }

  @GetMapping
  @Operation(
      summary = "버전 적용 안내 조회(소유자)",
      description = "소유자가 자신의 버전 안내를 공개 여부와 관계없이 조회한다. 안내가 없으면 data는 null이다.")
  @ApiResponse(responseCode = "200", description = "안내 또는 null")
  @ApiResponse(responseCode = "401", description = "인증 필요")
  @ApiResponse(responseCode = "404", description = "소유한 버전을 찾을 수 없음")
  public Response read(
      @AuthenticationPrincipal @Parameter(hidden = true) Jwt jwt,
      @PathVariable String workflowId,
      @PathVariable String versionId) {
    return new Response(guides.read(jwt.getSubject(), workflowId, versionId));
  }

  @PostMapping("/generate")
  @Operation(
      summary = "버전 적용 안내 생성",
      description = "외부 AI 전송과 AI 오류 가능성 및 검사 결과 우선 원칙에 동의한 소유자가 검사 완료된 버전에서 한 번 생성한다.")
  @ApiResponse(responseCode = "200", description = "안내 생성 완료. 이미 안내가 있으면 덮어쓰므로 클라이언트가 사전에 경고해야 한다")
  @ApiResponse(responseCode = "400", description = "잘못된 JSON 요청")
  @ApiResponse(responseCode = "401", description = "인증 필요")
  @ApiResponse(responseCode = "403", description = "다운로드 차단")
  @ApiResponse(responseCode = "404", description = "소유한 버전을 찾을 수 없음")
  @ApiResponse(
      responseCode = "409",
      description = "검사 미완료, 이미 생성됨, 안내 작업 진행 중(GUIDE_BUSY) 또는 입력 변경")
  @ApiResponse(responseCode = "413", description = "요청 본문이 허용 크기(1 MiB)를 초과함")
  @ApiResponse(responseCode = "422", description = "동의 필요")
  @ApiResponse(
      responseCode = "503",
      description =
          "AI 호출 실패·키 미설정·동시 처리 한도 초과 또는 저장소 읽기 실패(GUIDE_GENERATION_UNAVAILABLE, STORAGE_UNAVAILABLE)")
  public Response generate(
      @AuthenticationPrincipal @Parameter(hidden = true) Jwt jwt,
      @PathVariable String workflowId,
      @PathVariable String versionId,
      @RequestBody GenerateRequest request) {
    return new Response(
        generation.generate(
            jwt.getSubject(),
            workflowId,
            versionId,
            request != null && Boolean.TRUE.equals(request.consent())));
  }

  @PatchMapping
  @Operation(summary = "버전 적용 안내 수정", description = "작성한 내용을 비밀값 검사 후 저장한다.")
  @ApiResponse(responseCode = "200", description = "안내 수정 완료")
  @ApiResponse(responseCode = "400", description = "잘못된 JSON 요청")
  @ApiResponse(responseCode = "401", description = "인증 필요")
  @ApiResponse(responseCode = "404", description = "버전 또는 안내 없음")
  @ApiResponse(
      responseCode = "409",
      description = "안내 작업이 진행 중(GUIDE_BUSY) 또는 비밀값 검사 중 안내가 바뀜(GUIDE_CHANGED)")
  @ApiResponse(responseCode = "413", description = "요청 본문이 허용 크기를 초과함")
  @ApiResponse(responseCode = "422", description = "내용 오류 또는 비밀값 탐지")
  @ApiResponse(responseCode = "503", description = "비밀값 검사 불가 또는 동시 처리 한도 초과")
  public Response update(
      @AuthenticationPrincipal @Parameter(hidden = true) Jwt jwt,
      @PathVariable String workflowId,
      @PathVariable String versionId,
      @RequestBody UpdateRequest request) {
    return new Response(
        generation.update(jwt.getSubject(), workflowId, versionId, request.content()));
  }

  @PostMapping("/copy")
  @Operation(summary = "이전 버전 안내 복사", description = "같은 워크플로의 이전 버전 안내를 안내가 없는 버전에 복사한다.")
  @ApiResponse(responseCode = "200", description = "안내 복사 완료")
  @ApiResponse(responseCode = "400", description = "잘못된 JSON 요청")
  @ApiResponse(responseCode = "401", description = "인증 필요")
  @ApiResponse(
      responseCode = "404",
      description = "소유한 버전을 찾을 수 없음(대상 버전 또는 잘못된 sourceVersionId 포함)")
  @ApiResponse(responseCode = "409", description = "복사할 수 없거나 안내 작업이 진행 중(GUIDE_BUSY)")
  @ApiResponse(responseCode = "413", description = "요청 본문이 허용 크기(1 MiB)를 초과함")
  public Response copy(
      @AuthenticationPrincipal @Parameter(hidden = true) Jwt jwt,
      @PathVariable String workflowId,
      @PathVariable String versionId,
      @RequestBody CopyRequest request) {
    return new Response(
        guides.copy(jwt.getSubject(), workflowId, versionId, request.sourceVersionId()));
  }

  @ExceptionHandler(GuideException.class)
  ResponseEntity<ApiError> rejected(GuideException error) {
    return ResponseEntity.status(error.status())
        .body(ApiError.of(error.code(), error.getMessage()));
  }

  @ExceptionHandler(WorkflowQueryException.class)
  ResponseEntity<ApiError> queryRejected(WorkflowQueryException error) {
    return ResponseEntity.status(error.status())
        .body(ApiError.of(error.code(), error.getMessage()));
  }

  public record GenerateRequest(Boolean consent) {}

  public record UpdateRequest(String content) {}

  public record CopyRequest(String sourceVersionId) {}

  public record Response(Guide data) {}
}
