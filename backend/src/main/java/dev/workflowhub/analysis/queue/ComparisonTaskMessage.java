package dev.workflowhub.analysis.queue;

import java.time.Instant;
import java.util.UUID;

/** 백엔드가 SQS에 발행하는 assessment 비교 작업 메시지(#63). taskId는 비교 실행 ID와 같다. */
public record ComparisonTaskMessage(
    String contractVersion,
    String taskKind,
    UUID taskId,
    UUID attemptId,
    UUID baseScanRunId,
    UUID targetScanRunId,
    String baseInputSha256,
    String targetInputSha256,
    int attemptNumber,
    int maxAttempts,
    Instant enqueuedAt)
    implements WorkerTaskMessage {
  public static final String TASK_KIND = "assessment_comparison";

  public ComparisonTaskMessage {
    // 워커는 taskKind로, 서버의 발행 확인은 레코드 타입으로 분기하므로 둘이 어긋나지 않게 막는다.
    if (!TASK_KIND.equals(taskKind)) {
      throw new IllegalArgumentException("taskKind must be " + TASK_KIND);
    }
  }
}
