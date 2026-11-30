package dev.workflowhub.analysis.service;

import dev.workflowhub.analysis.queue.ScanTaskMessage;
import dev.workflowhub.common.events.WorkflowVersionRegisteredEvent;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * 새 버전이 등록되는 트랜잭션 안에서 보안 검사를 자동으로 시작한다(#62).
 *
 * <p>동기 리스너라 등록과 같은 트랜잭션에서 실행되고, 여기서 예외가 나면 등록도 실패한다. 파일이 검사 한도를 넘으면 작업 없이 skipped 실행만 남기고, 그 밖에는
 * 수동 요청과 같은 INSERT 경로로 queued 실행을 만든 뒤 커밋 후 발행을 맡긴다.
 */
@Component
public class ScanAutoStartListener {
  private static final Logger log = LoggerFactory.getLogger(ScanAutoStartListener.class);

  private final ScanRunInserter inserter;
  private final ScanAutoDispatcher autoDispatcher;
  private final long maxFileBytes;

  ScanAutoStartListener(
      ScanRunInserter inserter,
      ScanAutoDispatcher autoDispatcher,
      @Value("${app.analysis.max-file-bytes}") long maxFileBytes) {
    this.inserter = inserter;
    this.autoDispatcher = autoDispatcher;
    this.maxFileBytes = maxFileBytes;
  }

  @EventListener
  public void onVersionRegistered(WorkflowVersionRegisteredEvent event) {
    if (event.sizeBytes() > maxFileBytes) {
      UUID scanRunId =
          inserter.insertSkippedFileTooLarge(
              event.workflowId(), event.versionId(), event.contentSha256(), event.sizeBytes());
      log.info(
          "event=analysis.auto_scan.skipped workflowId={} versionId={} scanRunId={} reason=file_too_large sizeBytes={} maxFileBytes={}",
          event.workflowId(),
          event.versionId(),
          scanRunId,
          event.sizeBytes(),
          maxFileBytes);
      return;
    }
    ScanTaskMessage message =
        inserter.insertQueued(
            event.workflowId(),
            event.versionId(),
            event.contentSha256(),
            event.sizeBytes(),
            inserter.databaseNow());
    log.info(
        "event=analysis.auto_scan.created workflowId={} versionId={} scanRunId={} taskId={} attemptId={}",
        event.workflowId(),
        event.versionId(),
        message.scanRunId(),
        message.taskId(),
        message.attemptId());
    autoDispatcher.dispatchAfterCommit(message);
  }
}
