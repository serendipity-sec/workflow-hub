package dev.workflowhub.analysis.service;

import dev.workflowhub.analysis.queue.ComparisonTaskMessage;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonCounts;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonError;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonLimitations;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonRequestOutcome;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonResultSummary;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonResultView;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonRunView;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonVersionRef;
import dev.workflowhub.workflow.storage.WorkflowObjectStore;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 소유자용 assessment 비교 요청·상태·결과 조회 서비스(#63).
 *
 * <p>비교 자체는 워커가 계산한다. 이 서비스는 두 버전의 가장 최근 completed 보안 검사 쌍으로 실행을 만들거나 같은 쌍의 기존 실행을 재사용하고, 결과 본문은 요청
 * 시 비공개 S3에서 읽는다.
 */
@Service
public class AssessmentComparisonService {
  private static final Logger log = LoggerFactory.getLogger(AssessmentComparisonService.class);
  static final String DISPATCH_FAILED_CODE = "comparison_dispatch_failed";
  static final String DISPATCH_FAILED_MESSAGE =
      "Assessment comparison task could not be dispatched to the worker queue. Request a new comparison.";

  private final JdbcClient jdbc;
  private final TransactionTemplate transactions;
  private final ScanTaskDispatcher dispatcher;
  private final WorkflowObjectStore store;
  private final JsonMapper mapper;
  private final int maxAttempts;

  public AssessmentComparisonService(
      JdbcClient jdbc,
      TransactionTemplate transactions,
      ScanTaskDispatcher dispatcher,
      WorkflowObjectStore store,
      JsonMapper mapper,
      @Value("${app.analysis.max-attempts}") int maxAttempts) {
    if (maxAttempts < 1) {
      throw new IllegalArgumentException("SCAN_MAX_ATTEMPTS must be positive");
    }
    this.jdbc = jdbc;
    this.transactions = transactions;
    this.dispatcher = dispatcher;
    this.store = store;
    this.mapper = mapper;
    this.maxAttempts = maxAttempts;
  }

  public ComparisonRequestOutcome requestComparison(
      String owner, String workflowIdRaw, String baseVersionIdRaw, String targetVersionIdRaw) {
    UUID workflowId = ScanService.parseId(workflowIdRaw, ScanException::workflowNotFound);
    UUID baseVersionId = parseBodyId(baseVersionIdRaw, "baseVersionId");
    UUID targetVersionId = parseBodyId(targetVersionIdRaw, "targetVersionId");
    if (baseVersionId.equals(targetVersionId)) {
      throw ScanException.sameVersionComparison();
    }

    CreationOutcome outcome = null;
    // 같은 쌍의 동시 생성은 워크플로 행 잠금으로 직렬화되므로 유일 인덱스 충돌은 드물다. 충돌하면 한 번 더 읽어 기존 실행을 재사용한다.
    for (int round = 0; outcome == null; round++) {
      try {
        outcome =
            transactions.execute(
                status -> createOrReuse(owner, workflowId, baseVersionId, targetVersionId));
      } catch (DuplicateKeyException e) {
        if (round >= 1) {
          throw e;
        }
      }
    }

    if (outcome.message() == null) {
      log.info(
          "event=analysis.comparison.request_reused workflowId={} comparisonRunId={} executionStatus={}",
          workflowId,
          outcome.view().comparisonRunId(),
          outcome.view().executionStatus());
      return new ComparisonRequestOutcome(outcome.view(), outcome.reusedCompleted());
    }

    ComparisonTaskMessage message = outcome.message();
    ScanTaskDispatcher.Outcome dispatched = dispatcher.dispatch(message, "comparison_request");
    if (dispatched == ScanTaskDispatcher.Outcome.REJECTED) {
      RejectionOutcome rejection = failRejectedFirstDispatch(message);
      if (rejection == RejectionOutcome.FAILED) {
        throw ScanException.comparisonDispatchUnavailable();
      }
      if (rejection == RejectionOutcome.CANCELLED) {
        throw ScanException.versionNotFound();
      }
      // 워커가 이미 시작했거나 회수기가 발행을 넘겨받은 실행은 그대로 두고 최신 DB 상태를 반환한다.
      log.warn(
          "event=analysis.comparison.dispatch_rejected_preserved workflowId={} comparisonRunId={}",
          workflowId,
          message.taskId());
    } else if (dispatched == ScanTaskDispatcher.Outcome.UNKNOWN) {
      // 메시지가 이미 큐에 있을 수 있으므로 실행을 보존한다. 발행이 확인되지 않은 시도는 회수기가 같은 attemptId로 다시 보낸다.
      log.warn(
          "event=analysis.comparison.dispatch_unconfirmed workflowId={} comparisonRunId={}",
          workflowId,
          message.taskId());
    } else {
      log.info(
          "event=analysis.comparison.requested workflowId={} comparisonRunId={} baseScanRunId={} targetScanRunId={} attemptId={}",
          workflowId,
          message.taskId(),
          message.baseScanRunId(),
          message.targetScanRunId(),
          message.attemptId());
    }
    // 발행을 기다리는 사이 삭제가 실행을 취소했을 수 있으므로 최신 상태를 다시 읽는다.
    return new ComparisonRequestOutcome(
        readPreservedRun(owner, workflowId, message.taskId()), false);
  }

  public ComparisonRunView getComparison(
      String owner, String workflowIdRaw, String comparisonRunIdRaw) {
    UUID workflowId = ScanService.parseId(workflowIdRaw, ScanException::comparisonNotFound);
    UUID comparisonRunId =
        ScanService.parseId(comparisonRunIdRaw, ScanException::comparisonNotFound);
    return readOwnedRun(owner, workflowId, comparisonRunId)
        .orElseThrow(ScanException::comparisonNotFound);
  }

  public ComparisonResultView getComparisonResult(
      String owner, String workflowIdRaw, String comparisonRunIdRaw) {
    UUID workflowId = ScanService.parseId(workflowIdRaw, ScanException::comparisonNotFound);
    UUID comparisonRunId =
        ScanService.parseId(comparisonRunIdRaw, ScanException::comparisonNotFound);

    // 상태와 결과 키를 한 SQL 문에서 읽어, 확인과 조회 사이에 삭제가 커밋돼도 삭제된 버전의 결과를 돌려주지 않는다.
    ResultMeta meta =
        jdbc.sql(
                """
                SELECT r.execution_status, r.result_s3_key, r.comparison_status, r.backend_codes
                FROM workflow_hub.assessment_comparison_runs r
                JOIN workflow_hub.workflows w ON w.id = r.workflow_id
                JOIN workflow_hub.workflow_versions bv ON bv.id = r.base_version_id
                JOIN workflow_hub.workflow_versions tv ON tv.id = r.target_version_id
                WHERE r.id = :runId
                  AND r.workflow_id = :workflowId
                  AND w.owner_id = :owner
                  AND w.deleted_at IS NULL
                  AND bv.deleted_at IS NULL
                  AND tv.deleted_at IS NULL
                """)
            .param("runId", comparisonRunId)
            .param("workflowId", workflowId)
            .param("owner", owner)
            .query(
                (rs, index) -> {
                  java.sql.Array backendCodes = rs.getArray("backend_codes");
                  return new ResultMeta(
                      rs.getString("execution_status"),
                      rs.getString("result_s3_key"),
                      rs.getString("comparison_status"),
                      backendCodes == null
                          ? List.of()
                          : List.of((String[]) backendCodes.getArray()));
                })
            .optional()
            .orElseThrow(ScanException::comparisonNotFound);

    if (!"completed".equals(meta.executionStatus())) {
      throw ScanException.comparisonNotCompleted();
    }
    if (meta.resultKey() == null) {
      throw ScanException.comparisonResultNotFound();
    }

    byte[] rawBytes;
    try {
      rawBytes = store.get(meta.resultKey());
    } catch (RuntimeException e) {
      log.error(
          "event=analysis.comparison.result_read_failed comparisonRunId={} objectKey={}",
          comparisonRunId,
          meta.resultKey(),
          e);
      throw ScanException.storageUnavailable();
    }
    JsonNode comparison;
    try {
      comparison = mapper.readTree(rawBytes);
    } catch (RuntimeException e) {
      log.error(
          "event=analysis.comparison.result_parse_failed comparisonRunId={} objectKey={}",
          comparisonRunId,
          meta.resultKey(),
          e);
      throw ScanException.storageUnavailable();
    }
    return new ComparisonResultView(
        comparisonRunId, meta.status(), meta.backendCodes(), comparison);
  }

  private CreationOutcome createOrReuse(
      String owner, UUID workflowId, UUID baseVersionId, UUID targetVersionId) {
    // 삭제·버전 등록·검사 요청과 같은 잠금 순서(workflows 행 선잠금)를 지켜 교착을 막고, 삭제의 취소 처리가 끝난 버전에 새 실행이 커밋되지 않게 한다.
    jdbc.sql(
            """
            SELECT id
            FROM workflow_hub.workflows
            WHERE id = :workflowId AND owner_id = :owner AND deleted_at IS NULL
            FOR UPDATE
            """)
        .param("workflowId", workflowId)
        .param("owner", owner)
        .query(UUID.class)
        .optional()
        .orElseThrow(ScanException::workflowNotFound);

    String baseLabel = aliveVersionLabel(workflowId, baseVersionId);
    String targetLabel = aliveVersionLabel(workflowId, targetVersionId);
    if (baseLabel == null || targetLabel == null) {
      throw ScanException.versionNotFound();
    }

    InputScans inputs = latestCompletedScans(baseVersionId, targetVersionId);
    InputScan baseScan = inputs.base();
    InputScan targetScan = inputs.target();
    if (baseScan == null || targetScan == null) {
      List<String> missing = new ArrayList<>();
      if (baseScan == null) {
        missing.add("base");
      }
      if (targetScan == null) {
        missing.add("target");
      }
      throw ScanException.completedScanRequired(missing);
    }

    Optional<LiveRun> live =
        jdbc.sql(
                """
                SELECT id, execution_status
                FROM workflow_hub.assessment_comparison_runs
                WHERE base_scan_run_id = :baseScanRunId
                  AND target_scan_run_id = :targetScanRunId
                  AND execution_status IN ('queued', 'running', 'completed')
                """)
            .param("baseScanRunId", baseScan.scanRunId())
            .param("targetScanRunId", targetScan.scanRunId())
            .query(
                (rs, index) ->
                    new LiveRun(rs.getObject("id", UUID.class), rs.getString("execution_status")))
            .optional();
    if (live.isPresent()) {
      return new CreationOutcome(
          readRunById(live.get().id()), null, "completed".equals(live.get().status()));
    }

    OffsetDateTime now = databaseNow();
    UUID runId = UUID.randomUUID();
    UUID attemptId = UUID.randomUUID();

    jdbc.sql(
            """
            INSERT INTO workflow_hub.assessment_comparison_runs (
                id, workflow_id, base_version_id, target_version_id,
                base_scan_run_id, target_scan_run_id,
                execution_status, current_attempt_id, attempt_number, max_attempts,
                created_at, updated_at)
            VALUES (
                :id, :workflowId, :baseVersionId, :targetVersionId,
                :baseScanRunId, :targetScanRunId,
                'queued', :attemptId, 1, :maxAttempts,
                :now, :now)
            """)
        .param("id", runId)
        .param("workflowId", workflowId)
        .param("baseVersionId", baseVersionId)
        .param("targetVersionId", targetVersionId)
        .param("baseScanRunId", baseScan.scanRunId())
        .param("targetScanRunId", targetScan.scanRunId())
        .param("attemptId", attemptId)
        .param("maxAttempts", maxAttempts)
        .param("now", now)
        .update();

    jdbc.sql(
            """
            INSERT INTO workflow_hub.assessment_comparison_attempts (
                id, comparison_run_id, attempt_number, status, created_at, dispatch_attempted_at)
            VALUES (:attemptId, :runId, 1, 'queued', :now, :now)
            """)
        .param("attemptId", attemptId)
        .param("runId", runId)
        .param("now", now)
        .update();

    ComparisonTaskMessage message =
        new ComparisonTaskMessage(
            AssessmentComparisonModels.CONTRACT_VERSION,
            ComparisonTaskMessage.TASK_KIND,
            runId,
            attemptId,
            baseScan.scanRunId(),
            targetScan.scanRunId(),
            baseScan.inputSha256(),
            targetScan.inputSha256(),
            1,
            maxAttempts,
            now.toInstant());
    return new CreationOutcome(readRunById(runId), message, false);
  }

  private String aliveVersionLabel(UUID workflowId, UUID versionId) {
    return jdbc.sql(
            """
            SELECT version
            FROM workflow_hub.workflow_versions
            WHERE id = :versionId AND workflow_id = :workflowId AND deleted_at IS NULL
            """)
        .param("versionId", versionId)
        .param("workflowId", workflowId)
        .query(String.class)
        .optional()
        .orElse(null);
  }

  /**
   * 두 버전의 가장 최근 completed 검사 실행. 비교 입력인 assessment 원문이 이미 지워졌으면 입력으로 쓰지 않는다. 검사 완료는 워크플로 행을 잠그지
   * 않으므로, 두 조회를 따로 하면 그 사이 커밋된 검사로 어느 시점에도 최신이 아니었던 쌍이 만들어질 수 있다. 한 SQL 문장(같은 스냅샷)에서 함께 읽는다.
   */
  private InputScans latestCompletedScans(UUID baseVersionId, UUID targetVersionId) {
    return jdbc.sql(
            """
            SELECT b.id AS base_id, b.input_sha256 AS base_sha256,
                   t.id AS target_id, t.input_sha256 AS target_sha256
            FROM (SELECT 1) one
            LEFT JOIN LATERAL (
                SELECT id, input_sha256
                FROM workflow_hub.scan_runs
                WHERE workflow_version_id = :baseVersionId
                  AND execution_status = 'completed'
                  AND assessment_s3_key IS NOT NULL
                ORDER BY created_at DESC, id DESC
                LIMIT 1) b ON true
            LEFT JOIN LATERAL (
                SELECT id, input_sha256
                FROM workflow_hub.scan_runs
                WHERE workflow_version_id = :targetVersionId
                  AND execution_status = 'completed'
                  AND assessment_s3_key IS NOT NULL
                ORDER BY created_at DESC, id DESC
                LIMIT 1) t ON true
            """)
        .param("baseVersionId", baseVersionId)
        .param("targetVersionId", targetVersionId)
        .query(
            (rs, index) ->
                new InputScans(
                    inputScan(rs, "base_id", "base_sha256"),
                    inputScan(rs, "target_id", "target_sha256")))
        .single();
  }

  private static InputScan inputScan(ResultSet rs, String idColumn, String shaColumn)
      throws SQLException {
    UUID id = rs.getObject(idColumn, UUID.class);
    return id == null ? null : new InputScan(id, rs.getString(shaColumn));
  }

  /**
   * SQS가 최초 발행을 명확히 거부하면 실행을 지우지 않고 failed(comparison_dispatch_failed)로 마감한다. 실행이 여전히 이 요청이 만든 첫
   * 시도를 가리키고, 그 시도가 queued이며, 발행이 확인되지 않았고, 회수기가 발행을 넘겨받지 않았을 때만 마감한다(dispatch_attempted_at이
   * created_at과 같다). 마감한 실행은 유일 인덱스에서 빠지므로 같은 쌍을 바로 다시 요청할 수 있다.
   */
  private RejectionOutcome failRejectedFirstDispatch(ComparisonTaskMessage message) {
    UUID runId = message.taskId();
    return transactions.execute(
        status -> {
          // 잠금을 얻은 뒤 별도 문장으로 읽어야 READ COMMITTED에서 잠금 대기 중 커밋된 시도 상태를 본다.
          jdbc.sql(
                  "SELECT id FROM workflow_hub.assessment_comparison_runs WHERE id = :runId FOR UPDATE")
              .param("runId", runId)
              .query(UUID.class)
              .single();
          DispatchState state =
              jdbc.sql(
                      """
                      SELECT r.execution_status, r.current_attempt_id, a.status AS attempt_status,
                             a.dispatched_at IS NOT NULL AS dispatched,
                             a.dispatch_attempted_at > a.created_at AS taken_over
                      FROM workflow_hub.assessment_comparison_runs r
                      JOIN workflow_hub.assessment_comparison_attempts a ON a.id = r.current_attempt_id
                      WHERE r.id = :runId
                      """)
                  .param("runId", runId)
                  .query(
                      (rs, index) ->
                          new DispatchState(
                              rs.getString("execution_status"),
                              rs.getObject("current_attempt_id", UUID.class),
                              rs.getString("attempt_status"),
                              rs.getBoolean("dispatched"),
                              rs.getBoolean("taken_over")))
                  .single();
          if ("cancelled".equals(state.runStatus())) {
            return RejectionOutcome.CANCELLED;
          }
          if (!"queued".equals(state.runStatus())
              || !message.attemptId().equals(state.currentAttemptId())
              || !"queued".equals(state.attemptStatus())
              || state.dispatched()
              || state.takenOver()) {
            return RejectionOutcome.PRESERVED;
          }
          OffsetDateTime now = databaseNow();
          jdbc.sql(
                  """
                  UPDATE workflow_hub.assessment_comparison_attempts
                  SET status = 'expired', finished_at = :now
                  WHERE id = :attemptId
                  """)
              .param("now", now)
              .param("attemptId", message.attemptId())
              .update();
          jdbc.sql(
                  """
                  UPDATE workflow_hub.assessment_comparison_runs
                  SET execution_status = 'failed',
                      lease_expires_at = NULL,
                      error_code = :code,
                      error_message = :message,
                      error_retryable = false,
                      updated_at = :now,
                      finished_at = :now
                  WHERE id = :runId
                  """)
              .param("code", DISPATCH_FAILED_CODE)
              .param("message", DISPATCH_FAILED_MESSAGE)
              .param("now", now)
              .param("runId", runId)
              .update();
          log.warn("event=analysis.comparison.dispatch_rejected comparisonRunId={}", runId);
          return RejectionOutcome.FAILED;
        });
  }

  /**
   * 발행 뒤 보존한 실행을 돌려준다. 발행을 기다리는 사이 버전·워크플로가 삭제됐으면 실행이 취소됐든(진행 중이던 경우) 이미 완료됐든 다른 삭제 경합과 같게 404로
   * 답한다. 모든 조회 경로와 같게 소유권과 삭제 여부를 함께 확인한다.
   */
  private ComparisonRunView readPreservedRun(String owner, UUID workflowId, UUID runId) {
    ComparisonRunView view =
        readOwnedRun(owner, workflowId, runId).orElseThrow(ScanException::versionNotFound);
    if ("cancelled".equals(view.executionStatus())) {
      throw ScanException.versionNotFound();
    }
    return view;
  }

  private ComparisonRunView readRunById(UUID runId) {
    return jdbc.sql(runSelect() + " WHERE r.id = :runId")
        .param("runId", runId)
        .query(AssessmentComparisonService::mapRun)
        .single();
  }

  private Optional<ComparisonRunView> readOwnedRun(String owner, UUID workflowId, UUID runId) {
    return jdbc.sql(
            runSelect()
                + """
                 JOIN workflow_hub.workflows w ON w.id = r.workflow_id
                 WHERE r.id = :runId
                   AND r.workflow_id = :workflowId
                   AND w.owner_id = :owner
                   AND w.deleted_at IS NULL
                   AND bv.deleted_at IS NULL
                   AND tv.deleted_at IS NULL
                """)
        .param("runId", runId)
        .param("workflowId", workflowId)
        .param("owner", owner)
        .query(AssessmentComparisonService::mapRun)
        .optional();
  }

  private static String runSelect() {
    return """
        SELECT r.*, bv.version AS base_version_label, tv.version AS target_version_label
        FROM workflow_hub.assessment_comparison_runs r
        JOIN workflow_hub.workflow_versions bv ON bv.id = r.base_version_id
        JOIN workflow_hub.workflow_versions tv ON tv.id = r.target_version_id
        """;
  }

  private OffsetDateTime databaseNow() {
    return jdbc.sql("SELECT clock_timestamp()")
        .query((rs, index) -> rs.getObject(1, OffsetDateTime.class))
        .single();
  }

  private static UUID parseBodyId(String value, String field) {
    if (value == null || value.isBlank()) {
      throw ScanException.badRequest(field + " is required");
    }
    try {
      return UUID.fromString(value);
    } catch (IllegalArgumentException e) {
      throw ScanException.badRequest(field + " must be a valid UUID");
    }
  }

  static ComparisonRunView mapRun(ResultSet rs, int index) throws SQLException {
    String status = rs.getString("execution_status");
    ComparisonResultSummary result = null;
    if ("completed".equals(status)) {
      java.sql.Array codesArray = rs.getArray("codes");
      List<String> codes =
          codesArray == null ? List.of() : List.of((String[]) codesArray.getArray());
      java.sql.Array backendCodesArray = rs.getArray("backend_codes");
      List<String> backendCodes =
          backendCodesArray == null ? List.of() : List.of((String[]) backendCodesArray.getArray());
      result =
          new ComparisonResultSummary(
              rs.getString("comparison_version"),
              rs.getString("comparison_status"),
              rs.getString("worker_comparison_status"),
              rs.getString("basis"),
              new ComparisonCounts(
                  rs.getInt("count_before_findings"),
                  rs.getInt("count_after_findings"),
                  rs.getInt("count_persisting"),
                  rs.getInt("count_not_observed"),
                  rs.getInt("count_newly_observed"),
                  rs.getInt("count_inconclusive")),
              codes,
              backendCodes,
              ComparisonLimitations.FIXED);
    }
    String errorCode = rs.getString("error_code");
    ComparisonError error =
        errorCode == null
            ? null
            : new ComparisonError(
                errorCode, rs.getString("error_message"), rs.getBoolean("error_retryable"));
    OffsetDateTime startedAt = rs.getObject("started_at", OffsetDateTime.class);
    OffsetDateTime finishedAt = rs.getObject("finished_at", OffsetDateTime.class);
    return new ComparisonRunView(
        rs.getObject("id", UUID.class),
        rs.getObject("workflow_id", UUID.class),
        new ComparisonVersionRef(
            rs.getObject("base_version_id", UUID.class),
            rs.getString("base_version_label"),
            rs.getObject("base_scan_run_id", UUID.class)),
        new ComparisonVersionRef(
            rs.getObject("target_version_id", UUID.class),
            rs.getString("target_version_label"),
            rs.getObject("target_scan_run_id", UUID.class)),
        status,
        result,
        error,
        rs.getObject("created_at", OffsetDateTime.class).toInstant(),
        startedAt == null ? null : startedAt.toInstant(),
        finishedAt == null ? null : finishedAt.toInstant());
  }

  private enum RejectionOutcome {
    FAILED,
    CANCELLED,
    PRESERVED
  }

  private record DispatchState(
      String runStatus,
      UUID currentAttemptId,
      String attemptStatus,
      boolean dispatched,
      boolean takenOver) {}

  private record InputScan(UUID scanRunId, String inputSha256) {}

  private record InputScans(InputScan base, InputScan target) {}

  private record LiveRun(UUID id, String status) {}

  private record ResultMeta(
      String executionStatus, String resultKey, String status, List<String> backendCodes) {}

  private record CreationOutcome(
      ComparisonRunView view, ComparisonTaskMessage message, boolean reusedCompleted) {}
}
