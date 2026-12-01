package dev.workflowhub.analysis.service;

import dev.workflowhub.common.events.WorkflowDeletionEvent;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * 워크플로·버전 삭제와 소유자 수동 취소에서 진행 중(queued/running)인 보안 검사를 cancelled로 전환한다.
 *
 * <p>WorkerTaskService·ScanLeaseRecovery와 같은 잠금 순서(analysis_jobs -> analysis_job_attempts ->
 * scan_runs)를 지켜 AB-BA 교착을 막는다.
 */
@Component
public class ScanCancellationListener {
  private static final Logger log = LoggerFactory.getLogger(ScanCancellationListener.class);
  private final JdbcClient jdbc;

  public ScanCancellationListener(JdbcClient jdbc) {
    this.jdbc = jdbc;
  }

  @EventListener
  public void onWorkflowDeleted(WorkflowDeletionEvent.WorkflowDeleted event) {
    int cancelled = cancelForWorkflow(event.workflowId(), event.deletedAt());
    if (cancelled > 0) {
      log.info(
          "event=analysis.scan.cancelled_on_workflow_delete workflowId={} count={}",
          event.workflowId(),
          cancelled);
    }
  }

  @EventListener
  public void onWorkflowVersionDeleted(WorkflowDeletionEvent.WorkflowVersionDeleted event) {
    int cancelled = cancelForVersion(event.versionId(), event.deletedAt());
    if (cancelled > 0) {
      log.info(
          "event=analysis.scan.cancelled_on_version_delete workflowId={} versionId={} count={}",
          event.workflowId(),
          event.versionId(),
          cancelled);
    }
  }

  /** 이미 FOR UPDATE로 잠근 작업의 작업·시도·실행을 삭제 취소와 같은 순서로 cancelled로 바꾼다. 트랜잭션 안에서 호출한다. */
  int cancelLockedJob(UUID jobId, UUID scanRunId, OffsetDateTime now) {
    return cancelLockedJobs(List.of(new LockedJob(jobId, scanRunId)), now);
  }

  private int cancelForVersion(UUID versionId, OffsetDateTime now) {
    List<LockedJob> locked =
        jdbc.sql(
                """
                SELECT id, scan_run_id
                FROM workflow_hub.analysis_jobs
                WHERE workflow_version_id = :versionId
                  AND status IN ('queued', 'running')
                ORDER BY id
                FOR UPDATE
                """)
            .param("versionId", versionId)
            .query(this::mapLockedJob)
            .list();
    return cancelLockedJobs(locked, now);
  }

  private int cancelForWorkflow(UUID workflowId, OffsetDateTime now) {
    List<LockedJob> locked =
        jdbc.sql(
                """
                SELECT j.id, j.scan_run_id
                FROM workflow_hub.analysis_jobs j
                JOIN workflow_hub.scan_runs s ON s.id = j.scan_run_id
                WHERE s.workflow_id = :workflowId
                  AND j.status IN ('queued', 'running')
                ORDER BY j.id
                FOR UPDATE OF j
                """)
            .param("workflowId", workflowId)
            .query(this::mapLockedJob)
            .list();
    return cancelLockedJobs(locked, now);
  }

  private int cancelLockedJobs(List<LockedJob> lockedJobs, OffsetDateTime now) {
    if (lockedJobs.isEmpty()) {
      return 0;
    }
    List<UUID> jobIds = lockedJobs.stream().map(LockedJob::jobId).toList();
    List<UUID> scanRunIds = lockedJobs.stream().map(LockedJob::scanRunId).toList();
    jdbc.sql(
            """
            UPDATE workflow_hub.analysis_jobs
            SET status = 'cancelled', lease_expires_at = NULL, updated_at = :now
            WHERE id IN (:jobIds)
              AND status IN ('queued', 'running')
            """)
        .param("now", now)
        .param("jobIds", jobIds)
        .update();
    jdbc.sql(
            """
            UPDATE workflow_hub.analysis_job_attempts
            SET status = 'cancelled', lease_expires_at = NULL, finished_at = :now
            WHERE job_id IN (:jobIds)
              AND status IN ('queued', 'running')
            """)
        .param("now", now)
        .param("jobIds", jobIds)
        .update();
    return jdbc.sql(
            """
            UPDATE workflow_hub.scan_runs
            SET execution_status = 'cancelled', analysis_coverage = 'unknown', finished_at = :now
            WHERE id IN (:scanRunIds)
              AND execution_status IN ('queued', 'running')
            """)
        .param("now", now)
        .param("scanRunIds", scanRunIds)
        .update();
  }

  private LockedJob mapLockedJob(ResultSet rs, int index) throws SQLException {
    return new LockedJob(rs.getObject("id", UUID.class), rs.getObject("scan_run_id", UUID.class));
  }

  private record LockedJob(UUID jobId, UUID scanRunId) {}
}
