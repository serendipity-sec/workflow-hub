package dev.workflowhub.workflow.service;

import java.util.concurrent.Semaphore;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

@Component
public class GuideGenerationAdmission {
  private final Semaphore permits = new Semaphore(4);
  private final WorkflowGuideService guides;
  private final GuideSecretScanner scanner;

  public GuideGenerationAdmission(WorkflowGuideService guides, GuideSecretScanner scanner) {
    this.guides = guides;
    this.scanner = scanner;
  }

  public WorkflowGuideService.Guide generate(
      String owner, String workflowId, String versionId, boolean consent) {
    // 같은 버전의 작업은 전체 처리 한도보다 먼저 409로 알린다.
    guides.ensureNotBusy(owner, workflowId, versionId);
    if (!permits.tryAcquire()) {
      throw new GuideException(
          HttpStatus.SERVICE_UNAVAILABLE,
          "GUIDE_GENERATION_UNAVAILABLE",
          "Guide generation is unavailable");
    }
    try {
      return guides.generate(owner, workflowId, versionId, consent);
    } finally {
      permits.release();
    }
  }

  public WorkflowGuideService.Guide update(
      String owner, String workflowId, String versionId, String content) {
    guides.checkOwner(owner, workflowId, versionId);
    if (content == null || content.isBlank() || content.indexOf('\0') >= 0) {
      throw new GuideException(
          HttpStatus.UNPROCESSABLE_ENTITY, "INVALID_GUIDE", "Guide content is required");
    }
    // 진행 중 작업은 비밀값 검사 전에 거절하고, 검사 중 바뀐 안내는 저장 시 기준 시각으로 걸러낸다.
    var expectedUpdatedAt = guides.reserveUpdate(owner, workflowId, versionId);
    if (!permits.tryAcquire()) {
      throw new GuideException(
          HttpStatus.SERVICE_UNAVAILABLE,
          "GUIDE_SECRET_SCAN_UNAVAILABLE",
          "Guide secret scan is unavailable");
    }
    try {
      try {
        if (scanner.containsSecrets(content)) {
          throw new GuideException(
              HttpStatus.UNPROCESSABLE_ENTITY, "GUIDE_SECRET_DETECTED", "Guide contains a secret");
        }
      } catch (IllegalStateException e) {
        throw new GuideException(
            HttpStatus.SERVICE_UNAVAILABLE,
            "GUIDE_SECRET_SCAN_UNAVAILABLE",
            "Guide secret scan is unavailable");
      }
      return guides.update(owner, workflowId, versionId, content, expectedUpdatedAt);
    } finally {
      permits.release();
    }
  }
}
