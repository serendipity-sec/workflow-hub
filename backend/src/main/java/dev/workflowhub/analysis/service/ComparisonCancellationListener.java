package dev.workflowhub.analysis.service;

import dev.workflowhub.common.events.WorkflowDeletionEvent;
import java.time.OffsetDateTime;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * 워크플로·버전 삭제 트랜잭션 안에서 진행 중(queued/running)인 assessment 비교를 함께 cancelled로 전환한다(#63).
 *
 * <p>버전 삭제는 그 버전이 기준(base)이든 대상(target)이든 비교의 입력이 사라지므로 취소한다. 워커 서비스·ComparisonLeaseRecovery와 같은 잠금
 * 순서(비교 실행 -> 비교 시도)를 지켜 AB-BA 교착을 막는다.
 */
@Component
public class ComparisonCancellationListener {
  private static final Logger log = LoggerFactory.getLogger(ComparisonCancellationListener.class);
  private static final String IN_PROGRESS = "r.execution_status IN ('queued', 'running')";

  private final JdbcClient jdbc;

  public ComparisonCancellationListener(JdbcClient jdbc) {
    this.jdbc = jdbc;
  }

  @EventListener
  public void onWorkflowDeleted(WorkflowDeletionEvent.WorkflowDeleted event) {
    int cancelled = cancel("r.workflow_id = :id", event.workflowId(), event.deletedAt());
    if (cancelled > 0) {
      log.info(
          "event=analysis.comparison.cancelled_on_workflow_delete workflowId={} count={}",
          event.workflowId(),
          cancelled);
    }
  }

  @EventListener
  public void onWorkflowVersionDeleted(WorkflowDeletionEvent.WorkflowVersionDeleted event) {
    int cancelled =
        cancel(
            "(r.base_version_id = :id OR r.target_version_id = :id)",
            event.versionId(),
            event.deletedAt());
    if (cancelled > 0) {
      log.info(
          "event=analysis.comparison.cancelled_on_version_delete workflowId={} versionId={} count={}",
          event.workflowId(),
          event.versionId(),
          cancelled);
    }
  }

  /** 조건에 맞는 진행 중 실행을 id 순으로 잠그고, 시도와 실행을 cancelled로 바꾼다. 취소한 실행 수를 돌려준다. */
  private int cancel(String condition, UUID id, OffsetDateTime now) {
    jdbc.sql(
            """
            SELECT r.id
            FROM workflow_hub.assessment_comparison_runs r
            WHERE %s AND %s
            ORDER BY r.id
            FOR UPDATE
            """
                .formatted(condition, IN_PROGRESS))
        .param("id", id)
        .query(UUID.class)
        .list();
    jdbc.sql(
            """
            UPDATE workflow_hub.assessment_comparison_attempts a
            SET status = 'cancelled', lease_expires_at = NULL, finished_at = :now
            FROM workflow_hub.assessment_comparison_runs r
            WHERE a.comparison_run_id = r.id
              AND %s AND %s
              AND a.status IN ('queued', 'running')
            """
                .formatted(condition, IN_PROGRESS))
        .param("now", now)
        .param("id", id)
        .update();
    return jdbc.sql(
            """
            UPDATE workflow_hub.assessment_comparison_runs r
            SET execution_status = 'cancelled',
                lease_expires_at = NULL,
                updated_at = :now,
                finished_at = :now
            WHERE %s AND %s
            """
                .formatted(condition, IN_PROGRESS))
        .param("now", now)
        .param("id", id)
        .update();
  }
}
