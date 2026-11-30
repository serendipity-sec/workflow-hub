package dev.workflowhub.analysis;

import dev.workflowhub.analysis.queue.InMemoryScanTaskQueue;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;

/** 버전 등록이 자동으로 시작하는 보안 검사(#62)를 기다리고, 수동 요청을 검증하는 기존 테스트가 쓰지 않도록 치운다. */
public final class AutoScanTestSupport {
  private AutoScanTestSupport() {}

  /** 비동기 자동 발행이 확인될 때까지(최대 약 5초) 기다리고, 확인되지 않으면 실패한다. 발행이 실패하도록 설정한 큐에서는 쓰지 않는다. */
  public static void awaitDispatched(JdbcClient jdbc, UUID versionId) {
    long deadline = System.nanoTime() + 5_000_000_000L;
    while (System.nanoTime() < deadline) {
      if (dispatched(jdbc, versionId)) {
        return;
      }
      try {
        Thread.sleep(20);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new IllegalStateException(e);
      }
    }
    throw new AssertionError("auto scan was not dispatched for version " + versionId);
  }

  /** 자동 시작된 검사 행과 그 메시지를 지워, 이후 수동 요청 시나리오가 빈 상태에서 시작하게 한다. */
  public static void discardAutoScan(JdbcClient jdbc, InMemoryScanTaskQueue queue, UUID versionId) {
    awaitDispatched(jdbc, versionId);
    jdbc.sql(
            """
            DELETE FROM workflow_hub.analysis_job_attempts
            WHERE job_id IN (SELECT id FROM workflow_hub.analysis_jobs WHERE workflow_version_id = :id)
            """)
        .param("id", versionId)
        .update();
    jdbc.sql("DELETE FROM workflow_hub.analysis_jobs WHERE workflow_version_id = :id")
        .param("id", versionId)
        .update();
    jdbc.sql("DELETE FROM workflow_hub.scan_runs WHERE workflow_version_id = :id")
        .param("id", versionId)
        .update();
    queue.discard(versionId);
  }

  private static boolean dispatched(JdbcClient jdbc, UUID versionId) {
    return Boolean.TRUE.equals(
        jdbc.sql(
                """
                SELECT EXISTS (
                    SELECT 1
                    FROM workflow_hub.analysis_jobs j
                    JOIN workflow_hub.analysis_job_attempts a ON a.id = j.current_attempt_id
                    WHERE j.workflow_version_id = :id AND a.dispatched_at IS NOT NULL)
                """)
            .param("id", versionId)
            .query(Boolean.class)
            .single());
  }
}
