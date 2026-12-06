package dev.workflowhub.workflow.service;

import dev.workflowhub.workflow.storage.ObjectStoreUnavailableException;
import dev.workflowhub.workflow.storage.WorkflowObjectStore;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.List;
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
 * 삭제 기한(delete_after)이 지난 버전의 S3 원본과 보안 검사·assessment 비교 결과 객체를 지우고, 객체 키·해시·크기를 비워 정리 완료로
 * 표시한다(#37, #57, #63).
 *
 * <p>정리 작업은 한 행씩 선점해 delete_started_at을 먼저 커밋한 뒤 S3를 호출한다. 이 표시가 있으면 복구를 거절하므로, 지워지는 중인 원본을 가리키는
 * 버전이 되살아나지 않는다. 삭제가 실패하면 표시가 남고, 재시도 간격이 지난 뒤 다시 지운다. 특정 객체가 거부된 버전이 있어도 같은 실행은 다음 버전으로 넘어간다. S3에
 * 닿지 못한 실패(시간 초과·연결 끊김·5xx)는 바로 멈추고, 거부가 이어져도 실패 한도에서 멈춘다. versioning을 끈 버킷을 전제로 하며 DeleteObject는
 * 없는 키에도 성공하므로 재시도해도 안전하다.
 *
 * <p>한 실행의 S3 삭제 호출 수는 {@link #MAX_DELETE_CALLS_PER_RUN}으로 제한한다. 검사 결과 객체는 검사 실행 행 단위로, 비교 결과 객체는
 * 비교 실행 행 단위로 지운 뒤 그 행의 키를 비워 진행 상태를 남기고, 모든 결과 객체와 원본을 지운 뒤에만 버전을 정리 완료로 표시한다. 비교는 기준·대상 어느 쪽이든 이
 * 버전을 입력으로 쓴 실행의 결과 객체를 지운다. 한도에 걸린 버전은 다음 실행에서 이어서 지운다.
 */
@Service
public class WorkflowVersionPurge {
  private static final Logger log = LoggerFactory.getLogger(WorkflowVersionPurge.class);
  private static final int MAX_PER_RUN = 100;
  static final int MAX_DELETE_CALLS_PER_RUN = 200;
  private static final int SCAN_ROWS_PER_BATCH = 50;
  // 특정 객체가 거부된 실패는 같은 실행의 다른 버전을 막지 않는다. S3에 닿지 못한 실패는 바로 멈추고, 거부가 이어져도 아래 한도에서 멈춘다.
  static final int MAX_CONSECUTIVE_FAILURES_PER_RUN = 2;
  static final int MAX_FAILURES_PER_RUN = 3;

  private final JdbcClient jdbc;
  private final TransactionTemplate transactions;
  private final WorkflowObjectStore store;
  private final Duration retryDelay;

  public WorkflowVersionPurge(
      JdbcClient jdbc,
      TransactionTemplate transactions,
      WorkflowObjectStore store,
      @Value("${app.storage.cleanup-retry-delay}") Duration retryDelay) {
    if (retryDelay.isZero() || retryDelay.isNegative()) {
      throw new IllegalArgumentException("CLEANUP_RETRY_DELAY must be positive");
    }
    this.jdbc = jdbc;
    this.transactions = transactions;
    this.store = store;
    this.retryDelay = retryDelay;
  }

  @Scheduled(fixedDelayString = "${app.storage.cleanup-interval}")
  public void purgeDue() {
    int deleteBudget = MAX_DELETE_CALLS_PER_RUN;
    int consecutiveFailures = 0;
    int failures = 0;
    OffsetDateTime runStartedAt;
    try {
      runStartedAt = databaseNow();
    } catch (RuntimeException e) {
      log.error("event=workflow.version_purge.run_failed", e);
      return;
    }
    for (int processed = 0; processed < MAX_PER_RUN && deleteBudget > 0; processed++) {
      try {
        Optional<Claim> due = claimDue(runStartedAt);
        if (due.isEmpty()) {
          return;
        }
        PurgeResult result = purge(due.get(), deleteBudget);
        deleteBudget -= result.deleteCalls();
        if (result.outcome() == Outcome.DEFERRED) {
          // 삭제 호출 한도에 걸려 남은 객체를 다음 실행으로 미뤘다.
          return;
        }
        if (result.outcome() == Outcome.PURGED) {
          consecutiveFailures = 0;
          continue;
        }
        if (result.outcome() == Outcome.UNAVAILABLE) {
          // S3에 닿지 못하면 다른 버전도 같은 시간 초과를 겪으므로 한 번에서 멈춰 스케줄러를 붙잡지 않는다.
          return;
        }
        // 객체가 거부된 버전은 이번 실행에서 다시 집지 않으므로(claimDue) 다음 버전으로 넘어간다.
        consecutiveFailures++;
        failures++;
        if (consecutiveFailures >= MAX_CONSECUTIVE_FAILURES_PER_RUN
            || failures >= MAX_FAILURES_PER_RUN) {
          log.warn(
              "event=workflow.version_purge.run_stopped consecutiveFailures={} failures={}",
              consecutiveFailures,
              failures);
          return;
        }
      } catch (RuntimeException e) {
        // DB 상태를 확인하지 못하면 다음 실행에서 다시 시도한다. 원본은 지우지 않았다.
        log.error("event=workflow.version_purge.run_failed", e);
        return;
      }
    }
  }

  /**
   * 기한이 지났고 아직 정리하지 않은 행을 한 건 선점해 삭제 시작을 표시한다. 이전 시도가 실패했거나 중단된 행은 재시도 간격이 지나야 다시 집는다. 복구와 같은 행을 두고
   * 겹치면 복구가 끝나기를 기다리지 않고 건너뛴다.
   *
   * <p>처음 정리하는 행을 먼저 집고, 재시도 대상 중에는 마지막 선점 시각이 가장 오래된 행을 집는다. 삭제 호출 한도로 미룬 행(purge_deferred)은 재시도
   * 간격 없이 이어받되, 정렬은 실제 마지막 선점 시각을 따른다.
   */
  private Optional<Claim> claimDue(OffsetDateTime runStartedAt) {
    // 이번 실행에서 이미 선점한 행은 재시도 간격과 관계없이 다시 집지 않는다.
    return jdbc.sql(
            """
            WITH due AS (
                SELECT id
                FROM workflow_hub.workflow_versions
                WHERE deleted_at IS NOT NULL AND purged_at IS NULL
                  AND delete_after <= statement_timestamp()
                  AND (delete_started_at IS NULL
                       OR ((purge_deferred
                            OR delete_started_at <= statement_timestamp() - make_interval(secs => :retrySeconds))
                           AND delete_started_at < :runStartedAt))
                ORDER BY delete_started_at NULLS FIRST, delete_after, id
                LIMIT 1
                FOR UPDATE SKIP LOCKED
            )
            UPDATE workflow_hub.workflow_versions v
            SET delete_started_at = clock_timestamp(), purge_deferred = false
            FROM due
            WHERE v.id = due.id
            RETURNING v.id, v.s3_object_key, v.delete_started_at
            """)
        .param("retrySeconds", retryDelay.toMillis() / 1000.0)
        .param("runStartedAt", runStartedAt)
        .query(
            (row, index) ->
                new Claim(
                    row.getObject("id", UUID.class),
                    row.getString("s3_object_key"),
                    row.getObject("delete_started_at", OffsetDateTime.class)))
        .optional();
  }

  /** 선점한 버전의 객체를 삭제 호출 한도 안에서 지운다. */
  private PurgeResult purge(Claim claim, int deleteBudget) {
    int calls = 0;
    try {
      while (true) {
        int rowLimit = Math.min(SCAN_ROWS_PER_BATCH, (deleteBudget - calls) / 2);
        // 한도가 남지 않았어도 한 행을 읽어 남은 결과 객체가 있는지 확인한다.
        List<ScanObjects> batch = scanObjectsForVersion(claim.versionId(), Math.max(rowLimit, 1));
        if (batch.isEmpty()) {
          break;
        }
        if (rowLimit == 0) {
          deferRemaining(claim, calls);
          return new PurgeResult(calls, Outcome.DEFERRED);
        }
        for (ScanObjects scan : batch) {
          calls++;
          deleteObject(scan.serviceReportKey());
          calls++;
          deleteObject(scan.assessmentKey());
          clearScanObjects(scan.scanRunId());
        }
        if (batch.size() < rowLimit) {
          break;
        }
      }
      // 비교 결과 객체는 실행당 한 개라 삭제 호출도 한 번이다. 이 버전이 기준·대상 어느 쪽이든 지운다.
      while (true) {
        int rowLimit = Math.min(SCAN_ROWS_PER_BATCH, deleteBudget - calls);
        List<ComparisonObject> batch =
            comparisonObjectsForVersion(claim.versionId(), Math.max(rowLimit, 1));
        if (batch.isEmpty()) {
          break;
        }
        if (rowLimit == 0) {
          deferRemaining(claim, calls);
          return new PurgeResult(calls, Outcome.DEFERRED);
        }
        for (ComparisonObject comparison : batch) {
          calls++;
          deleteObject(comparison.resultKey());
          clearComparisonObject(comparison.comparisonRunId());
        }
        if (batch.size() < rowLimit) {
          break;
        }
      }
      if (calls >= deleteBudget) {
        deferRemaining(claim, calls);
        return new PurgeResult(calls, Outcome.DEFERRED);
      }
      calls++;
      deleteObject(claim.objectKey());
    } catch (DeleteFailed e) {
      // 삭제 시작 표시가 남아 있으므로 복구는 거절되고, 재시도 간격 뒤 다시 지운다. 이미 지운 결과 객체는 키를 비워 두었다.
      // DB 오류는 여기서 잡지 않고 실행 전체의 오류로 올려 멈춘다.
      log.error(
          "event=workflow.version_purge.delete_failed versionId={} objectKey={} unavailable={}",
          claim.versionId(),
          e.objectKey,
          e.unavailable,
          e.getCause());
      return new PurgeResult(calls, e.unavailable ? Outcome.UNAVAILABLE : Outcome.FAILED);
    }
    transactions.executeWithoutResult(status -> markPurged(claim.versionId()));
    log.info(
        "event=workflow.version_purge.deleted versionId={} objectKey={} deleteCalls={}",
        claim.versionId(),
        claim.objectKey(),
        calls);
    return new PurgeResult(calls, Outcome.PURGED);
  }

  /**
   * 한도에 걸려 남은 객체가 있는 버전을 다음 실행이 곧바로 이어받게 한다. 삭제 시작 표시와 마지막 선점 시각은 그대로 둬 복구를 계속 거절하고, 재시도 정렬도 실제 선점
   * 시각을 따르게 한다.
   */
  private void deferRemaining(Claim claim, int calls) {
    jdbc.sql(
            """
            UPDATE workflow_hub.workflow_versions
            SET purge_deferred = true
            WHERE id = :id AND purged_at IS NULL AND delete_started_at = :claimedAt
            """)
        .param("id", claim.versionId())
        .param("claimedAt", claim.claimedAt())
        .update();
    log.info(
        "event=workflow.version_purge.deferred versionId={} deleteCalls={}",
        claim.versionId(),
        calls);
  }

  private List<ScanObjects> scanObjectsForVersion(UUID versionId, int limit) {
    return jdbc.sql(
            """
            SELECT id, service_report_s3_key, assessment_s3_key
            FROM workflow_hub.scan_runs
            WHERE workflow_version_id = :versionId AND service_report_s3_key IS NOT NULL
            ORDER BY id
            LIMIT :limit
            """)
        .param("versionId", versionId)
        .param("limit", limit)
        .query(
            (row, index) ->
                new ScanObjects(
                    row.getObject("id", UUID.class),
                    row.getString("service_report_s3_key"),
                    row.getString("assessment_s3_key")))
        .list();
  }

  /** 두 결과 객체를 모두 지운 검사 실행의 키를 비워 진행 상태를 남긴다. 두 키는 제약으로 함께 있거나 함께 비어 있다. */
  private void clearScanObjects(UUID scanRunId) {
    jdbc.sql(
            """
            UPDATE workflow_hub.scan_runs
            SET service_report_s3_key = NULL, assessment_s3_key = NULL
            WHERE id = :id
            """)
        .param("id", scanRunId)
        .update();
  }

  private List<ComparisonObject> comparisonObjectsForVersion(UUID versionId, int limit) {
    return jdbc.sql(
            """
            SELECT id, result_s3_key
            FROM workflow_hub.assessment_comparison_runs
            WHERE (base_version_id = :versionId OR target_version_id = :versionId)
              AND result_s3_key IS NOT NULL
            ORDER BY id
            LIMIT :limit
            """)
        .param("versionId", versionId)
        .param("limit", limit)
        .query(
            (row, index) ->
                new ComparisonObject(
                    row.getObject("id", UUID.class), row.getString("result_s3_key")))
        .list();
  }

  /** 결과 객체를 지운 비교 실행의 키를 비워 진행 상태를 남긴다. 요약(completed 상태·카운트)은 그대로 둔다. */
  private void clearComparisonObject(UUID comparisonRunId) {
    jdbc.sql(
            """
            UPDATE workflow_hub.assessment_comparison_runs
            SET result_s3_key = NULL
            WHERE id = :id
            """)
        .param("id", comparisonRunId)
        .update();
  }

  /**
   * 원본이 정리됐거나 이미 없는 것이 확인된 버전을 정리 완료로 표시한다. 호출하는 쪽의 트랜잭션 안에서 실행한다.
   *
   * <p>워크플로 행을 먼저 잠근 뒤 버전 행을 바꾼다. 삭제·복구·등록이 같은 순서로 잠그므로 서로 기다리다 교착하지 않는다. 워크플로의 모든 버전이 정리되면 제목도
   * 비운다.
   */
  void markPurged(UUID versionId) {
    var workflowId =
        jdbc.sql("SELECT workflow_id FROM workflow_hub.workflow_versions WHERE id = :id")
            .param("id", versionId)
            .query(UUID.class)
            .optional();
    if (workflowId.isEmpty()) {
      return;
    }
    jdbc.sql("SELECT id FROM workflow_hub.workflows WHERE id = :id FOR UPDATE")
        .param("id", workflowId.get())
        .query(UUID.class)
        .optional();
    int updated =
        jdbc.sql(
                """
                UPDATE workflow_hub.workflow_versions
                SET purged_at = clock_timestamp(),
                    delete_started_at = coalesce(delete_started_at, clock_timestamp()),
                    purge_deferred = false,
                    s3_object_key = NULL, content_sha256 = NULL, size_bytes = NULL
                WHERE id = :id AND deleted_at IS NOT NULL AND purged_at IS NULL
                """)
            .param("id", versionId)
            .update();
    if (updated == 0) {
      return;
    }
    jdbc.sql("DELETE FROM workflow_hub.workflow_version_guides WHERE version_id = :versionId")
        .param("versionId", versionId)
        .update();
    jdbc.sql(
            """
            UPDATE workflow_hub.scan_runs
            SET service_report_s3_key = NULL, assessment_s3_key = NULL
            WHERE workflow_version_id = :versionId
              AND (service_report_s3_key IS NOT NULL OR assessment_s3_key IS NOT NULL)
            """)
        .param("versionId", versionId)
        .update();
    jdbc.sql(
            """
            UPDATE workflow_hub.assessment_comparison_runs
            SET result_s3_key = NULL
            WHERE (base_version_id = :versionId OR target_version_id = :versionId)
              AND result_s3_key IS NOT NULL
            """)
        .param("versionId", versionId)
        .update();
    jdbc.sql(
            """
            UPDATE workflow_hub.workflows w
            SET title = NULL
            WHERE w.id = :workflowId AND w.deleted_at IS NOT NULL AND w.title IS NOT NULL
              AND NOT EXISTS (
                  SELECT 1 FROM workflow_hub.workflow_versions v
                  WHERE v.workflow_id = w.id AND v.purged_at IS NULL)
            """)
        .param("workflowId", workflowId.get())
        .update();
  }

  /** claimedAt은 이번 선점이 기록한 delete_started_at이다. 다른 인스턴스가 다시 선점한 행에 이 실행의 상태를 남기지 않는 데 쓴다. */
  private record Claim(UUID versionId, String objectKey, OffsetDateTime claimedAt) {}

  private record ScanObjects(UUID scanRunId, String serviceReportKey, String assessmentKey) {}

  private record ComparisonObject(UUID comparisonRunId, String resultKey) {}

  private void deleteObject(String key) {
    try {
      store.delete(key);
    } catch (ObjectStoreUnavailableException e) {
      throw new DeleteFailed(key, true, e);
    } catch (RuntimeException e) {
      throw new DeleteFailed(key, false, e);
    }
  }

  private OffsetDateTime databaseNow() {
    return jdbc.sql("SELECT clock_timestamp()")
        .query((rs, index) -> rs.getObject(1, OffsetDateTime.class))
        .single();
  }

  /** S3 삭제 호출의 실패만 나타낸다. 같은 버전 정리 중 생긴 DB 오류와 구분한다. */
  private static final class DeleteFailed extends RuntimeException {
    private final String objectKey;
    private final boolean unavailable;

    private DeleteFailed(String objectKey, boolean unavailable, Throwable cause) {
      super(cause);
      this.objectKey = objectKey;
      this.unavailable = unavailable;
    }
  }

  private enum Outcome {
    PURGED,
    DEFERRED,
    FAILED,
    UNAVAILABLE
  }

  private record PurgeResult(int deleteCalls, Outcome outcome) {}
}
