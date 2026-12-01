package dev.workflowhub.analysis.queue;

import java.time.Instant;
import java.util.UUID;

/** 백엔드가 SQS에 발행하는 보안 검사 작업 메시지(#39 §6.1). */
public record ScanTaskMessage(
    String contractVersion,
    String taskKind,
    UUID taskId,
    UUID attemptId,
    UUID scanRunId,
    UUID workflowVersionId,
    String inputSha256,
    long sizeBytes,
    int attemptNumber,
    int maxAttempts,
    Instant enqueuedAt)
    implements WorkerTaskMessage {
  public static final String TASK_KIND = "security_scan";

  public ScanTaskMessage {
    // 워커는 taskKind로, 서버의 발행 확인은 레코드 타입으로 분기하므로 둘이 어긋나지 않게 막는다.
    if (!TASK_KIND.equals(taskKind)) {
      throw new IllegalArgumentException("taskKind must be " + TASK_KIND);
    }
  }
}
