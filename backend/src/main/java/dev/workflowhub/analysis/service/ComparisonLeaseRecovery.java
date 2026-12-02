package dev.workflowhub.analysis.service;

import dev.workflowhub.analysis.queue.ComparisonTaskMessage;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * assessment 비교(#63)의 임대 만료 running 실행, 오래 미수신 상태로 남은 queued 실행, 발행이 확인되지 않은 queued 시도를 회수한다.
 *
 * <p>{@link ScanLeaseRecovery}와 같은 규칙을 비교 실행 표에 적용한다. 만료·미수신 실행은 최대 시도 횟수 미만이면 새 attemptId를 발급해
 * queued로 재발행하고 소진 시 timed_out으로 마감하며, 발행이 확인되지 않은 시도는 상태를 바꾸지 않고 같은 attemptId로 다시 발행한다. 설정 키도 같다.
 */
@Service
public class ComparisonLeaseRecovery {
  private static final Logger log = LoggerFactory.getLogger(ComparisonLeaseRecovery.class);
  private static final int MAX_PER_RUN = 100;
  private static final String LEASE_EXPIRED_CODE = "lease_expired";
  private static final String LEASE_EXPIRED_MESSAGE =
      "Assessment comparison timed out after exhausting retry attempts";
  private static final String QUEUE_TIMEOUT_CODE = "queue_timeout";
  private static final String QUEUE_TIMEOUT_MESSAGE =
      "Assessment comparison timed out waiting for a worker";

  // queued 시도의 미수신 만료 규칙은 ScanLeaseRecovery와 같다.
  // - 발행이 확인된 시도는 실제 발행 시각(dispatched_at)부터 미수신 제한 시간을 센다.
  // - 발행이 확인되지 않은 시도는 회수기가 같은 attemptId로 한 번 이상 다시 보낸 뒤(dispatch_attempted_at > created_at), 마지막
  // 재발행에서
  //   재발행 간격이 더 지나야 만료한다.
  private static final String EXPIRED_CONDITION =
      """
      ((r.execution_status = 'running'
        AND r.lease_expires_at IS NOT NULL
        AND r.lease_expires_at <= statement_timestamp())
       OR (r.execution_status = 'queued'
        AND a.status = 'queued'
        AND r.updated_at <= statement_timestamp() - make_interval(secs => :queuedTimeoutSeconds)
        AND ((a.dispatched_at IS NOT NULL
              AND a.dispatched_at <= statement_timestamp() - make_interval(secs => :queuedTimeoutSeconds))
             OR (a.dispatched_at IS NULL
                 AND a.dispatch_attempted_at > a.created_at
                 AND a.dispatch_attempted_at <= statement_timestamp() - make_interval(secs => :dispatchRetrySeconds)))))
      """;
  private static final String UNDISPATCHED_CONDITION =
      """
      (r.execution_status = 'queued'
       AND a.status = 'queued'
       AND a.dispatched_at IS NULL
       AND a.dispatch_attempted_at <= statement_timestamp() - make_interval(secs => :dispatchRetrySeconds))
      """;

  private final JdbcClient jdbc;
  private final TransactionTemplate transactions;
  private final ScanTaskDispatcher dispatcher;
  private final Duration queuedTimeout;
  private final Duration dispatchRetryDelay;

  public ComparisonLeaseRecovery(
      JdbcClient jdbc,
      TransactionTemplate transactions,
      ScanTaskDispatcher dispatcher,
      @Value("${app.analysis.queued-timeout}") Duration queuedTimeout,
      @Value("${app.analysis.dispatch-retry-delay}") Duration dispatchRetryDelay,
      @Value("${app.analysis.queue-call-timeout}") Duration queueCallTimeout) {
    if (queuedTimeout.isZero() || queuedTimeout.isNegative()) {
      throw new IllegalArgumentException("SCAN_QUEUED_TIMEOUT must be positive");
    }
    // 요청 스레드의 첫 발행이 끝나기 전에 같은 시도를 다시 보내지 않도록 SQS 호출 제한보다 길어야 한다.
    if (dispatchRetryDelay.compareTo(queueCallTimeout) <= 0) {
      throw new IllegalArgumentException(
          "SCAN_DISPATCH_RETRY_DELAY must be longer than SQS_CALL_TIMEOUT");
    }
    // 미수신 제한 시간보다 길면 같은 시도 재발행이 일어나기 전에 시도가 만료돼 짧은 SQS 장애도 시도 횟수를 소모한다.
    if (dispatchRetryDelay.compareTo(queuedTimeout) >= 0) {
      throw new IllegalArgumentException(
          "SCAN_DISPATCH_RETRY_DELAY must be shorter than SCAN_QUEUED_TIMEOUT");
    }
    this.jdbc = jdbc;
    this.transactions = transactions;
    this.dispatcher = dispatcher;
    this.queuedTimeout = queuedTimeout;
    this.dispatchRetryDelay = dispatchRetryDelay;
  }

  @Scheduled(fixedDelayString = "${app.analysis.lease-recovery-interval}")
  public void recoverExpired() {
    for (int processed = 0; processed < MAX_PER_RUN; processed++) {
      try {
        // 회수 대상이 없을 때는 불필요한 쓰기 트랜잭션을 열지 않는다.
        if (!hasCandidate()) {
          return;
        }
        Optional<RecoveryAction> action = transactions.execute(status -> claimAndTransitionOne());
        if (action == null || action.isEmpty()) {
          return;
        }
        ComparisonTaskMessage message = action.get().dispatchMessage();
        // SQS 장애 중에는 한 건만 시도하고 멈춰, 호출 제한 시간만큼 스케줄러를 붙잡지 않는다.
        if (message != null
            && dispatcher.dispatch(message, "comparison_lease_recovery")
                != ScanTaskDispatcher.Outcome.SENT) {
          return;
        }
      } catch (RuntimeException e) {
        log.error("event=analysis.comparison_lease_recovery.run_failed", e);
        return;
      }
    }
  }

  private boolean hasCandidate() {
    return Boolean.TRUE.equals(
        jdbc.sql(
                """
                SELECT EXISTS (
                    SELECT 1
                    FROM workflow_hub.assessment_comparison_runs r
                    JOIN workflow_hub.assessment_comparison_attempts a ON a.id = r.current_attempt_id
                    WHERE %s OR %s)
                """
                    .formatted(EXPIRED_CONDITION, UNDISPATCHED_CONDITION))
            .param("queuedTimeoutSeconds", seconds(queuedTimeout))
            .param("dispatchRetrySeconds", seconds(dispatchRetryDelay))
            .query(Boolean.class)
            .single());
  }

  private Optional<RecoveryAction> claimAndTransitionOne() {
    var row =
        jdbc.sql(
                """
                SELECT r.id AS task_id,
                       r.base_scan_run_id,
                       r.target_scan_run_id,
                       bs.input_sha256 AS base_input_sha256,
                       ts.input_sha256 AS target_input_sha256,
                       r.execution_status AS run_status,
                       r.current_attempt_id,
                       r.attempt_number,
                       r.max_attempts,
                       a.created_at AS attempt_created_at,
                       %s AS expired,
                       (bv.deleted_at IS NOT NULL OR tv.deleted_at IS NOT NULL OR w.deleted_at IS NOT NULL) AS inputs_deleted
                FROM workflow_hub.assessment_comparison_runs r
                JOIN workflow_hub.assessment_comparison_attempts a ON a.id = r.current_attempt_id
                JOIN workflow_hub.scan_runs bs ON bs.id = r.base_scan_run_id
                JOIN workflow_hub.scan_runs ts ON ts.id = r.target_scan_run_id
                JOIN workflow_hub.workflow_versions bv ON bv.id = r.base_version_id
                JOIN workflow_hub.workflow_versions tv ON tv.id = r.target_version_id
                JOIN workflow_hub.workflows w ON w.id = r.workflow_id
                WHERE %s OR %s
                ORDER BY coalesce(r.lease_expires_at, r.updated_at), r.id
                LIMIT 1
                FOR UPDATE OF r SKIP LOCKED
                """
                    .formatted(EXPIRED_CONDITION, EXPIRED_CONDITION, UNDISPATCHED_CONDITION))
            .param("queuedTimeoutSeconds", seconds(queuedTimeout))
            .param("dispatchRetrySeconds", seconds(dispatchRetryDelay))
            .query(
                (rs, index) ->
                    new CandidateRun(
                        rs.getObject("task_id", UUID.class),
                        rs.getObject("base_scan_run_id", UUID.class),
                        rs.getObject("target_scan_run_id", UUID.class),
                        rs.getString("base_input_sha256"),
                        rs.getString("target_input_sha256"),
                        rs.getString("run_status"),
                        rs.getObject("current_attempt_id", UUID.class),
                        rs.getInt("attempt_number"),
                        rs.getInt("max_attempts"),
                        rs.getObject("attempt_created_at", OffsetDateTime.class),
                        rs.getBoolean("expired"),
                        rs.getBoolean("inputs_deleted")))
            .optional();
    if (row.isEmpty()) {
      return Optional.empty();
    }
    CandidateRun run = row.get();
    OffsetDateTime now = databaseNow();

    if (run.inputsDeleted()) {
      return Optional.of(cancelDeleted(run, now));
    }
    if (!run.expired()) {
      return Optional.of(redispatchCurrentAttempt(run));
    }

    // 시도 행은 잠그지 않았으므로 발행 확인이 그사이 커밋됐을 수 있다. 만료 조건을 갱신 시점에 다시 평가하고, 더는 만료 대상이 아니면 건너뛴다.
    int expiredRows =
        jdbc.sql(
                """
                UPDATE workflow_hub.assessment_comparison_attempts a
                SET status = 'expired', lease_expires_at = NULL, finished_at = :now
                WHERE a.id = :attemptId
                  AND (:runStatus = 'running'
                       OR (a.status = 'queued'
                           AND ((a.dispatched_at IS NOT NULL
                                 AND a.dispatched_at <= statement_timestamp() - make_interval(secs => :queuedTimeoutSeconds))
                                OR (a.dispatched_at IS NULL
                                    AND a.dispatch_attempted_at > a.created_at
                                    AND a.dispatch_attempted_at <= statement_timestamp() - make_interval(secs => :dispatchRetrySeconds)))))
                """)
            .param("now", now)
            .param("attemptId", run.currentAttemptId())
            .param("runStatus", run.runStatus())
            .param("queuedTimeoutSeconds", seconds(queuedTimeout))
            .param("dispatchRetrySeconds", seconds(dispatchRetryDelay))
            .update();
    if (expiredRows == 0) {
      log.info(
          "event=analysis.comparison_lease_recovery.expiry_skipped taskId={} attemptId={}",
          run.taskId(),
          run.currentAttemptId());
      // 같은 행을 다시 집지 않도록 이번 실행을 멈춘다. 다음 실행은 최신 상태로 후보를 다시 고른다.
      return Optional.empty();
    }

    if (run.attemptNumber() < run.maxAttempts()) {
      UUID nextAttemptId = UUID.randomUUID();
      int nextAttemptNumber = run.attemptNumber() + 1;
      jdbc.sql(
              """
              INSERT INTO workflow_hub.assessment_comparison_attempts (
                  id, comparison_run_id, attempt_number, status, created_at, dispatch_attempted_at)
              VALUES (:attemptId, :runId, :attemptNumber, 'queued', :now, :now)
              """)
          .param("now", now)
          .param("attemptId", nextAttemptId)
          .param("runId", run.taskId())
          .param("attemptNumber", nextAttemptNumber)
          .update();
      jdbc.sql(
              """
              UPDATE workflow_hub.assessment_comparison_runs
              SET execution_status = 'queued',
                  current_attempt_id = :nextAttemptId,
                  attempt_number = :nextAttemptNumber,
                  lease_expires_at = NULL,
                  updated_at = :now
              WHERE id = :taskId
              """)
          .param("nextAttemptId", nextAttemptId)
          .param("nextAttemptNumber", nextAttemptNumber)
          .param("now", now)
          .param("taskId", run.taskId())
          .update();
      log.warn(
          "event=analysis.comparison_lease_recovery.requeued taskId={} priorStatus={} expiredAttemptId={} nextAttemptId={} attemptNumber={}",
          run.taskId(),
          run.runStatus(),
          run.currentAttemptId(),
          nextAttemptId,
          nextAttemptNumber);
      return Optional.of(new RecoveryAction(message(run, nextAttemptId, nextAttemptNumber, now)));
    }

    boolean wasQueued = "queued".equals(run.runStatus());
    String errorCode = wasQueued ? QUEUE_TIMEOUT_CODE : LEASE_EXPIRED_CODE;
    String errorMessage = wasQueued ? QUEUE_TIMEOUT_MESSAGE : LEASE_EXPIRED_MESSAGE;

    jdbc.sql(
            """
            UPDATE workflow_hub.assessment_comparison_runs
            SET execution_status = 'timed_out',
                lease_expires_at = NULL,
                error_code = :code,
                error_message = :message,
                error_retryable = false,
                updated_at = :now,
                finished_at = :now
            WHERE id = :taskId
            """)
        .param("code", errorCode)
        .param("message", errorMessage)
        .param("now", now)
        .param("taskId", run.taskId())
        .update();
    log.warn(
        "event=analysis.comparison_lease_recovery.timed_out taskId={} priorStatus={} attemptNumber={}",
        run.taskId(),
        run.runStatus(),
        run.attemptNumber());
    return Optional.of(new RecoveryAction(null));
  }

  private RecoveryAction cancelDeleted(CandidateRun run, OffsetDateTime now) {
    jdbc.sql(
            """
            UPDATE workflow_hub.assessment_comparison_attempts
            SET status = 'cancelled', lease_expires_at = NULL, finished_at = :now
            WHERE id = :attemptId
            """)
        .param("now", now)
        .param("attemptId", run.currentAttemptId())
        .update();
    jdbc.sql(
            """
            UPDATE workflow_hub.assessment_comparison_runs
            SET execution_status = 'cancelled',
                lease_expires_at = NULL,
                updated_at = :now,
                finished_at = :now
            WHERE id = :taskId
            """)
        .param("now", now)
        .param("taskId", run.taskId())
        .update();
    log.info("event=analysis.comparison_lease_recovery.cancelled_deleted taskId={}", run.taskId());
    return new RecoveryAction(null);
  }

  /**
   * 발행이 확인되지 않은 현재 시도를 같은 attemptId로 다시 보낸다. 발행 시도 시각을 먼저 커밋해 다른 인스턴스가 같은 시도를 곧바로 다시 집지 않게 한다. 실행
   * 상태와 updated_at은 바꾸지 않으므로 미수신 제한 시간은 그대로 흐른다.
   */
  private RecoveryAction redispatchCurrentAttempt(CandidateRun run) {
    int claimed =
        jdbc.sql(
                """
                UPDATE workflow_hub.assessment_comparison_attempts
                SET dispatch_attempted_at = clock_timestamp()
                WHERE id = :attemptId AND status = 'queued' AND dispatched_at IS NULL
                """)
            .param("attemptId", run.currentAttemptId())
            .update();
    if (claimed == 0) {
      // 그사이 발행 확인이 커밋됐다.
      return new RecoveryAction(null);
    }
    log.warn(
        "event=analysis.comparison_lease_recovery.redispatched taskId={} attemptId={} attemptNumber={}",
        run.taskId(),
        run.currentAttemptId(),
        run.attemptNumber());
    return new RecoveryAction(
        message(run, run.currentAttemptId(), run.attemptNumber(), run.attemptCreatedAt()));
  }

  private static ComparisonTaskMessage message(
      CandidateRun run, UUID attemptId, int attemptNumber, OffsetDateTime enqueuedAt) {
    return new ComparisonTaskMessage(
        AssessmentComparisonModels.CONTRACT_VERSION,
        ComparisonTaskMessage.TASK_KIND,
        run.taskId(),
        attemptId,
        run.baseScanRunId(),
        run.targetScanRunId(),
        run.baseInputSha256(),
        run.targetInputSha256(),
        attemptNumber,
        run.maxAttempts(),
        enqueuedAt.toInstant());
  }

  private static double seconds(Duration duration) {
    return duration.toMillis() / 1000.0;
  }

  private OffsetDateTime databaseNow() {
    return jdbc.sql("SELECT clock_timestamp()")
        .query((rs, index) -> rs.getObject(1, OffsetDateTime.class))
        .single();
  }

  private record CandidateRun(
      UUID taskId,
      UUID baseScanRunId,
      UUID targetScanRunId,
      String baseInputSha256,
      String targetInputSha256,
      String runStatus,
      UUID currentAttemptId,
      int attemptNumber,
      int maxAttempts,
      OffsetDateTime attemptCreatedAt,
      boolean expired,
      boolean inputsDeleted) {}

  private record RecoveryAction(ComparisonTaskMessage dispatchMessage) {}
}
