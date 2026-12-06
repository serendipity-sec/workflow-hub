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
    guides.checkOwner(owner, workflowId, versionId);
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
      return guides.update(owner, workflowId, versionId, content);
    } finally {
      permits.release();
    }
  }
}
