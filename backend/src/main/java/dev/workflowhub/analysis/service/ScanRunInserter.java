package dev.workflowhub.analysis.service;

import dev.workflowhub.analysis.queue.ScanTaskMessage;
import java.time.OffsetDateTime;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * 보안 검사 실행·작업·시도 행을 만드는 공통 INSERT 경로. 수동 요청({@link ScanService})과 자동 시작({@link
 * ScanAutoStartListener})이 같은 문장을 쓴다. 호출하는 쪽의 트랜잭션 안에서 실행한다.
 */
@Component
class ScanRunInserter {
  private final JdbcClient jdbc;
  private final int maxAttempts;

  ScanRunInserter(JdbcClient jdbc, @Value("${app.analysis.max-attempts}") int maxAttempts) {
    if (maxAttempts < 1) {
      throw new IllegalArgumentException("SCAN_MAX_ATTEMPTS must be positive");
    }
    this.jdbc = jdbc;
    this.maxAttempts = maxAttempts;
  }

  OffsetDateTime databaseNow() {
    return jdbc.sql("SELECT clock_timestamp()")
        .query((rs, index) -> rs.getObject(1, OffsetDateTime.class))
        .single();
  }

  /** queued 실행과 첫 작업·시도를 만들고 발행할 메시지를 돌려준다. */
  ScanTaskMessage insertQueued(
      UUID workflowId, UUID versionId, String sha256, long sizeBytes, OffsetDateTime now) {
    UUID scanRunId = UUID.randomUUID();
    UUID taskId = UUID.randomUUID();
    UUID attemptId = UUID.randomUUID();

    // scan_runs.publication_status는 V9 레거시 열이다. 버전의 현재 상태는 workflow_versions에서 읽는다.
    jdbc.sql(
            """
            INSERT INTO workflow_hub.scan_runs (
                id, workflow_id, workflow_version_id, input_sha256, size_bytes,
                execution_status, analysis_coverage, policy_evaluation_status,
                publication_status, llm_status, created_at)
            VALUES (
                :id, :workflowId, :versionId, :sha256, :sizeBytes,
                'queued', 'unknown', 'not_applicable',
                'private', 'not_requested', :now)
            """)
        .param("id", scanRunId)
        .param("workflowId", workflowId)
        .param("versionId", versionId)
        .param("sha256", sha256)
        .param("sizeBytes", sizeBytes)
        .param("now", now)
        .update();

    jdbc.sql(
            """
            INSERT INTO workflow_hub.analysis_jobs (
                id, scan_run_id, workflow_version_id, input_sha256, size_bytes,
                status, current_attempt_id, attempt_number, max_attempts,
                created_at, updated_at)
            VALUES (
                :taskId, :scanRunId, :versionId, :sha256, :sizeBytes,
                'queued', :attemptId, 1, :maxAttempts,
                :now, :now)
            """)
        .param("taskId", taskId)
        .param("scanRunId", scanRunId)
        .param("versionId", versionId)
        .param("sha256", sha256)
        .param("sizeBytes", sizeBytes)
        .param("attemptId", attemptId)
        .param("maxAttempts", maxAttempts)
        .param("now", now)
        .update();

    jdbc.sql(
            """
            INSERT INTO workflow_hub.analysis_job_attempts (
                id, job_id, attempt_number, status, created_at, dispatch_attempted_at)
            VALUES (:attemptId, :taskId, 1, 'queued', :now, :now)
            """)
        .param("attemptId", attemptId)
        .param("taskId", taskId)
        .param("now", now)
        .update();

    return new ScanTaskMessage(
        ScanModels.CONTRACT_VERSION,
        ScanTaskMessage.TASK_KIND,
        taskId,
        attemptId,
        scanRunId,
        versionId,
        sha256,
        sizeBytes,
        1,
        maxAttempts,
        now.toInstant());
  }

  /** 검사 한도를 넘는 파일의 skipped 실행을 만든다. 작업·시도 행은 만들지 않는다. */
  UUID insertSkippedFileTooLarge(UUID workflowId, UUID versionId, String sha256, long sizeBytes) {
    UUID scanRunId = UUID.randomUUID();
    // created_at과 finished_at은 같은 clock_timestamp() 한 번의 값을 쓴다.
    jdbc.sql(
            """
            INSERT INTO workflow_hub.scan_runs (
                id, workflow_id, workflow_version_id, input_sha256, size_bytes,
                execution_status, skip_reason, analysis_coverage,
                created_at, finished_at)
            SELECT :id, :workflowId, :versionId, :sha256, :sizeBytes,
                   'skipped', 'file_too_large', 'unknown',
                   t.now, t.now
            FROM (SELECT clock_timestamp() AS now) t
            """)
        .param("id", scanRunId)
        .param("workflowId", workflowId)
        .param("versionId", versionId)
        .param("sha256", sha256)
        .param("sizeBytes", sizeBytes)
        .update();
    return scanRunId;
  }
}
