package dev.workflowhub.analysis.queue;

import java.util.UUID;

/** 워커 큐 하나로 흘러가는 작업 메시지의 공통 계약. taskKind로 워커가 작업 종류를 구분한다. */
public sealed interface WorkerTaskMessage permits ScanTaskMessage, ComparisonTaskMessage {
  String taskKind();

  UUID taskId();

  UUID attemptId();

  int attemptNumber();
}
