package dev.workflowhub.analysis.service;

import dev.workflowhub.analysis.queue.ScanTaskMessage;
import dev.workflowhub.analysis.service.ScanModels.ScanError;
import dev.workflowhub.analysis.service.ScanModels.ScanLlm;
import dev.workflowhub.analysis.service.ScanModels.ScanPage;
import dev.workflowhub.analysis.service.ScanModels.ScanPolicy;
import dev.workflowhub.analysis.service.ScanModels.ScanReportView;
import dev.workflowhub.analysis.service.ScanModels.ScanRunView;
import dev.workflowhub.analysis.service.ScanModels.ScanSummary;
import dev.workflowhub.analysis.service.ScanModels.ScanVersions;
import dev.workflowhub.common.logging.ExceptionStackTrace;
import dev.workflowhub.workflow.storage.WorkflowObjectStore;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.core.simple.JdbcClient.StatementSpec;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * 소유자용 보안 검사 요청·이력·최신·상세·리포트 조회 서비스(#39, #57).
 *
 * <p>목록과 단건 상태·요약은 DB만 읽는다. 최신 조회는 경고 기록이 없을 때 비공개 assessment를 읽어 확인된 값을 저장할 수 있다. 상세
 * 리포트(serviceReport)는 소유권 확인 후 별도 요청에서 비공개 S3에서 읽는다.
 */
@Service
public class ScanService {
  private static final Logger log = LoggerFactory.getLogger(ScanService.class);
  private static final int DEFAULT_LIMIT = 20;
  private static final int MAX_LIMIT = 100;
  private static final int MAX_IDEMPOTENCY_KEY_LENGTH = 128;
  private static final String DISPATCH_FAILED_CODE = "scan_dispatch_failed";
  private static final String DISPATCH_FAILED_MESSAGE =
      "Security scan task could not be dispatched to the worker queue. Request a new scan.";

  private final JdbcClient jdbc;
  private final TransactionTemplate transactions;
  private final ScanTaskDispatcher dispatcher;
  private final WorkflowObjectStore store;
  private final JsonMapper mapper;
  private final long maxFileBytes;
  private final ScanRunInserter inserter;
  private final ScanCancellationListener cancellation;
  private final String currentEngineVersion;
  private final String currentRulesVersion;

  public ScanService(
      JdbcClient jdbc,
      TransactionTemplate transactions,
      ScanTaskDispatcher dispatcher,
      WorkflowObjectStore store,
      JsonMapper mapper,
      @Value("${app.analysis.max-file-bytes}") long maxFileBytes,
      ScanRunInserter inserter,
      ScanCancellationListener cancellation,
      @Value("${app.analysis.current-engine-version:}") String currentEngineVersion,
      @Value("${app.analysis.current-rules-version:}") String currentRulesVersion) {
    if (maxFileBytes <= 0) {
      throw new IllegalArgumentException("SCAN_MAX_FILE_BYTES must be positive");
    }
    this.jdbc = jdbc;
    this.transactions = transactions;
    this.dispatcher = dispatcher;
    this.store = store;
    this.mapper = mapper;
    this.maxFileBytes = maxFileBytes;
    this.inserter = inserter;
    this.cancellation = cancellation;
    // 환경변수 주입 시 붙는 앞뒤 공백 때문에 모든 결과가 outdated가 되지 않게 한 번 정리한다.
    this.currentEngineVersion = currentEngineVersion == null ? null : currentEngineVersion.strip();
    this.currentRulesVersion = currentRulesVersion == null ? null : currentRulesVersion.strip();
  }

  public ScanRunView requestScan(
      String owner, String workflowIdRaw, String versionIdRaw, String rawIdempotencyKey) {
    String idempotencyKey = validateOptionalIdempotencyKey(rawIdempotencyKey);
    UUID workflowId = parseId(workflowIdRaw, ScanException::versionNotFound);
    UUID versionId = parseId(versionIdRaw, ScanException::versionNotFound);

    CreationOutcome outcome = null;
    // 동시에 만들어진 같은 키가 그사이 거부 처리로 해제됐으면 새 요청으로 한 번 더 처리한다.
    for (int round = 0; round < 2 && outcome == null; round++) {
      try {
        outcome =
            transactions.execute(
                status -> createOrReplayScan(owner, workflowId, versionId, idempotencyKey));
      } catch (DuplicateKeyException e) {
        // 서로 다른 워크플로로 동시에 같은 Idempotency-Key가 들어오면 충돌로 변환한다.
        if (idempotencyKey == null) {
          throw e;
        }
        outcome = resolveConcurrentIdempotency(owner, versionId, idempotencyKey);
      }
    }
    if (outcome == null) {
      throw ScanException.dispatchUnavailable();
    }
    if (outcome.message() == null) {
      log.info(
          "event=analysis.scan.request_replayed workflowId={} versionId={} scanRunId={}",
          workflowId,
          versionId,
          outcome.view().scanRunId());
      return outcome.view();
    }

    ScanTaskMessage message = outcome.message();
    ScanTaskDispatcher.Outcome dispatched = dispatcher.dispatch(message, "scan_request");
    if (dispatched == ScanTaskDispatcher.Outcome.UNKNOWN) {
      // 메시지가 이미 큐에 있을 수 있으므로 실행을 보존한다. 발행이 확인되지 않은 시도는 회수기가 같은 attemptId로 다시 보낸다.
      log.warn(
          "event=analysis.scan.dispatch_unconfirmed workflowId={} versionId={} scanRunId={} taskId={}",
          workflowId,
          versionId,
          message.scanRunId(),
          message.taskId());
      markRequestDispatchFinished(message);
      return readPreservedRun(message.scanRunId());
    }
    if (dispatched == ScanTaskDispatcher.Outcome.REJECTED) {
      RejectionOutcome rejection = failRejectedFirstDispatch(message);
      if (rejection == RejectionOutcome.FAILED) {
        throw ScanException.dispatchUnavailable();
      }
      if (rejection == RejectionOutcome.DELETED) {
        throw ScanException.versionNotFound();
      }
      // 워커·소유자 취소·회수기가 이미 상태를 넘겨받은 실행은 그대로 두고 최신 DB 상태를 반환한다.
      log.warn(
          "event=analysis.scan.dispatch_rejected_preserved workflowId={} versionId={} scanRunId={} taskId={}",
          workflowId,
          versionId,
          message.scanRunId(),
          message.taskId());
      return readPreservedRun(message.scanRunId());
    }

    log.info(
        "event=analysis.scan.requested workflowId={} versionId={} scanRunId={} taskId={} attemptId={}",
        workflowId,
        versionId,
        message.scanRunId(),
        message.taskId(),
        message.attemptId());
    // 발행 확인 기록이 실패했어도 같은 키 재전송이 503을 받지 않게 최초 호출 완료를 남긴다.
    markRequestDispatchFinished(message);
    // 발행을 기다리는 사이 삭제가 실행을 취소했을 수 있으므로 최신 상태를 다시 읽는다.
    return readPreservedRun(message.scanRunId());
  }

  /**
   * 끝난 최초 발행 호출(발행 성공 또는 결과 불명)을 기록한다. 같은 키 재전송은 이 기록 뒤로는 503 대신 보존된 실행을 받는다. 기록에 실패하면 회수기가 발행을
   * 넘겨받을 때까지 재전송이 503을 받을 뿐 실행은 그대로 처리된다.
   */
  private void markRequestDispatchFinished(ScanTaskMessage message) {
    try {
      jdbc.sql(
              """
              UPDATE workflow_hub.analysis_job_attempts
              SET request_dispatch_finished_at = clock_timestamp()
              WHERE id = :attemptId AND request_dispatch_finished_at IS NULL
              """)
          .param("attemptId", message.attemptId())
          .update();
    } catch (RuntimeException e) {
      log.error(
          "event=analysis.scan.dispatch_finish_mark_failed scanRunId={} attemptId={}",
          message.scanRunId(),
          message.attemptId(),
          e);
    }
  }

  public ScanPage listScans(
      String owner, String workflowIdRaw, String versionIdRaw, Integer limitParam, String cursor) {
    int limit = resolveLimit(limitParam);
    ScanCursor decoded = ScanCursor.decode(cursor);
    UUID workflowId = parseId(workflowIdRaw, ScanException::versionNotFound);
    UUID versionId = parseId(versionIdRaw, ScanException::versionNotFound);

    String cursorClause =
        decoded == null
            ? ""
            : "AND (s.created_at < :cursorCreatedAt OR (s.created_at = :cursorCreatedAt AND s.id < :cursorId))";
    var query =
        aliveVersionScans(owner, workflowId, versionId, cursorClause, "LIMIT :limitPlusOne")
            .param("limitPlusOne", limit + 1);
    if (decoded != null) {
      query =
          query
              .param(
                  "cursorCreatedAt",
                  OffsetDateTime.ofInstant(decoded.createdAt(), java.time.ZoneOffset.UTC))
              .param("cursorId", decoded.id());
    }

    List<Optional<ScanRunView>> versionRows = query.query(this::mapAliveVersionScan).list();
    if (versionRows.isEmpty()) {
      throw ScanException.versionNotFound();
    }
    List<ScanRunView> rows = versionRows.stream().flatMap(Optional::stream).toList();
    boolean hasMore = rows.size() > limit;
    List<ScanRunView> items = hasMore ? rows.subList(0, limit) : rows;
    String nextCursor =
        hasMore
            ? new ScanCursor(items.getLast().createdAt(), items.getLast().scanRunId()).encode()
            : null;
    return new ScanPage(items, nextCursor);
  }

  public Optional<ScanRunView> getLatestScan(
      String owner, String workflowIdRaw, String versionIdRaw) {
    UUID workflowId = parseId(workflowIdRaw, ScanException::versionNotFound);
    UUID versionId = parseId(versionIdRaw, ScanException::versionNotFound);

    return aliveVersionScans(owner, workflowId, versionId, "", "LIMIT 1")
        .query(
            (rs, index) -> {
              if (rs.getObject("id") == null) {
                return Optional.<LatestScan>empty();
              }
              ScanRunView view = mapScanRun(rs, index);
              // Only scans whose warning was never checked read the private assessment once.
              String legacyAssessmentKey =
                  "completed".equals(view.executionStatus())
                          && view.summary() != null
                          && view.summary().personalDataWarning() == null
                          && rs.getObject("summary_personal_data_warning_checked_at") == null
                      ? rs.getString("assessment_s3_key")
                      : null;
              return Optional.of(
                  new LatestScan(
                      view,
                      legacyAssessmentKey,
                      rs.getObject("summary_finding_count", Integer.class)));
            })
        .optional()
        .orElseThrow(ScanException::versionNotFound)
        .map(this::addLegacyPersonalDataWarning);
  }

  private ScanRunView addLegacyPersonalDataWarning(LatestScan latest) {
    if (latest.legacyAssessmentKey() == null) {
      return latest.view();
    }
    UUID scanRunId = latest.view().scanRunId();
    byte[] assessment;
    try {
      assessment = store.get(latest.legacyAssessmentKey());
    } catch (RuntimeException e) {
      // A storage failure may be transient, so the check stays open for a later read.
      log.warn(
          "event=analysis.scan.assessment_read_failed scanRunId={} cause={}",
          scanRunId,
          e.getClass().getSimpleName(),
          ExceptionStackTrace.sanitized(e));
      return latest.view();
    }
    Boolean warning;
    try {
      warning =
          ScanPersonalDataWarning.fromAssessment(
              mapper.readTree(assessment), latest.findingCount());
    } catch (RuntimeException e) {
      log.warn(
          "event=analysis.scan.assessment_parse_failed scanRunId={} cause={}",
          scanRunId,
          e.getClass().getSimpleName(),
          ExceptionStackTrace.sanitized(e));
      warning = null;
    }

    try {
      // Unknown (null) results are recorded too, so they are not read again on every request.
      int updated =
          jdbc.sql(
                  """
                  UPDATE workflow_hub.scan_runs
                  SET summary_personal_data_warning = :warning,
                      summary_personal_data_warning_checked_at = statement_timestamp()
                  WHERE id = :id
                    AND execution_status = 'completed'
                    AND assessment_s3_key = :assessmentKey
                    AND summary_personal_data_warning IS NULL
                    AND summary_personal_data_warning_checked_at IS NULL
                  """)
              .param("warning", warning, Types.BOOLEAN)
              .param("id", scanRunId)
              .param("assessmentKey", latest.legacyAssessmentKey())
              .update();
      log.info(
          "event=analysis.scan.assessment_warning_checked scanRunId={} warning={} persisted={}",
          scanRunId,
          warning,
          updated == 1);
    } catch (DataAccessException e) {
      log.warn(
          "event=analysis.scan.assessment_warning_write_failed scanRunId={} cause={}",
          scanRunId,
          e.getClass().getSimpleName());
    }
    return warning == null ? latest.view() : latest.view().withPersonalDataWarning(warning);
  }

  private record LatestScan(ScanRunView view, String legacyAssessmentKey, Integer findingCount) {}

  /**
   * 살아 있는 소유 버전과 그 검사 이력을 한 SQL 문(같은 스냅샷)에서 읽는다. 버전이 없거나 삭제됐으면 행이 없고, 버전은 있지만 검사 이력이 없으면 검사 열이 모두
   * NULL인 행 하나가 나온다. 확인과 조회 사이에 삭제가 커밋돼 삭제된 버전의 이력을 돌려주는 일을 막는다.
   */
  private StatementSpec aliveVersionScans(
      String owner, UUID workflowId, UUID versionId, String cursorClause, String limitClause) {
    return jdbc.sql(
            """
            SELECT s.*, v.version AS version_label, v.publication_status AS version_publication_status
            FROM workflow_hub.workflow_versions v
            JOIN workflow_hub.workflows w ON w.id = v.workflow_id
            LEFT JOIN workflow_hub.scan_runs s ON s.workflow_version_id = v.id %s
            WHERE w.id = :workflowId
              AND w.owner_id = :owner
              AND w.deleted_at IS NULL
              AND v.id = :versionId
              AND v.deleted_at IS NULL
            ORDER BY s.created_at DESC, s.id DESC
            %s
            """
                .formatted(cursorClause, limitClause))
        .param("workflowId", workflowId)
        .param("owner", owner)
        .param("versionId", versionId);
  }

  public ScanRunView getScan(
      String owner, String workflowIdRaw, String versionIdRaw, String scanRunIdRaw) {
    UUID workflowId = parseId(workflowIdRaw, ScanException::scanRunNotFound);
    UUID versionId = parseId(versionIdRaw, ScanException::scanRunNotFound);
    UUID scanRunId = parseId(scanRunIdRaw, ScanException::scanRunNotFound);

    return findOwnedAliveScanRun(owner, workflowId, versionId, scanRunId)
        .orElseThrow(ScanException::scanRunNotFound);
  }

  public ScanRunView cancelScan(
      String owner, String workflowIdRaw, String versionIdRaw, String scanRunIdRaw) {
    UUID workflowId = parseId(workflowIdRaw, ScanException::scanRunNotFound);
    UUID versionId = parseId(versionIdRaw, ScanException::scanRunNotFound);
    UUID scanRunId = parseId(scanRunIdRaw, ScanException::scanRunNotFound);

    CancelResult result =
        transactions.execute(
            status -> {
              // 타인·없는 ID·삭제된 실행은 작업 행을 잠그지 않고 바로 404로 거절한다.
              if (findOwnedAliveScanRun(owner, workflowId, versionId, scanRunId).isEmpty()) {
                throw ScanException.scanRunNotFound();
              }
              // 삭제·워커·회수기와 같은 잠금 순서(analysis_jobs 선잠금)를 지키며, skipped 실행은 작업 행이 없다.
              Optional<UUID> lockedJobId =
                  jdbc.sql(
                          "SELECT id FROM workflow_hub.analysis_jobs WHERE scan_run_id = :scanRunId FOR UPDATE")
                      .param("scanRunId", scanRunId)
                      .query(UUID.class)
                      .optional();

              // 잠금을 얻은 뒤 별도 문장으로 최신 상태와 삭제 여부를 다시 읽는다(READ COMMITTED 가시성).
              ScanRunView current =
                  findOwnedAliveScanRun(owner, workflowId, versionId, scanRunId)
                      .orElseThrow(ScanException::scanRunNotFound);
              String executionStatus = current.executionStatus();
              if ("cancelled".equals(executionStatus)) {
                return new CancelResult(current, false);
              }
              if (!"queued".equals(executionStatus) && !"running".equals(executionStatus)) {
                throw ScanException.scanNotCancellable();
              }

              UUID jobId =
                  lockedJobId.orElseThrow(
                      () ->
                          new IllegalStateException(
                              "Active scan run is missing analysis_jobs row: " + scanRunId));
              cancellation.cancelLockedJob(jobId, scanRunId, databaseNow());
              return new CancelResult(readScanRunById(scanRunId), true);
            });

    if (result.transitioned()) {
      log.info(
          "event=analysis.scan.cancelled_by_owner workflowId={} versionId={} scanRunId={}",
          workflowId,
          versionId,
          scanRunId);
    }
    return result.view();
  }

  private Optional<ScanRunView> findOwnedAliveScanRun(
      String owner, UUID workflowId, UUID versionId, UUID scanRunId) {
    return jdbc.sql(
            """
            SELECT s.*, v.version AS version_label, v.publication_status AS version_publication_status
            FROM workflow_hub.scan_runs s
            JOIN workflow_hub.workflow_versions v ON v.id = s.workflow_version_id
            JOIN workflow_hub.workflows w ON w.id = v.workflow_id
            WHERE w.id = :workflowId
              AND w.owner_id = :owner
              AND w.deleted_at IS NULL
              AND v.id = :versionId
              AND v.deleted_at IS NULL
              AND s.id = :scanRunId
            """)
        .param("workflowId", workflowId)
        .param("owner", owner)
        .param("versionId", versionId)
        .param("scanRunId", scanRunId)
        .query(this::mapScanRun)
        .optional();
  }

  public ScanReportView getScanReport(
      String owner, String workflowIdRaw, String versionIdRaw, String scanRunIdRaw) {
    UUID workflowId = parseId(workflowIdRaw, ScanException::scanRunNotFound);
    UUID versionId = parseId(versionIdRaw, ScanException::scanRunNotFound);
    UUID scanRunId = parseId(scanRunIdRaw, ScanException::scanRunNotFound);

    ReportMeta meta =
        jdbc.sql(
                """
                SELECT s.id,
                       s.workflow_id,
                       s.workflow_version_id,
                       v.version AS version_label,
                       s.input_sha256,
                       s.contract_version,
                       s.inspection_version,
                       s.assessment_version,
                       s.engine_version,
                       s.rules_version,
                       s.adapter_version,
                       s.service_report_s3_key
                FROM workflow_hub.scan_runs s
                JOIN workflow_hub.workflow_versions v ON v.id = s.workflow_version_id
                JOIN workflow_hub.workflows w ON w.id = v.workflow_id
                WHERE w.id = :workflowId
                  AND w.owner_id = :owner
                  AND w.deleted_at IS NULL
                  AND v.id = :versionId
                  AND v.deleted_at IS NULL
                  AND s.id = :scanRunId
                """)
            .param("workflowId", workflowId)
            .param("owner", owner)
            .param("versionId", versionId)
            .param("scanRunId", scanRunId)
            .query(
                (rs, index) ->
                    new ReportMeta(
                        rs.getObject("id", UUID.class),
                        rs.getObject("workflow_id", UUID.class),
                        rs.getObject("workflow_version_id", UUID.class),
                        rs.getString("version_label"),
                        rs.getString("input_sha256"),
                        mapVersions(rs),
                        rs.getString("service_report_s3_key")))
            .optional()
            .orElseThrow(ScanException::scanRunNotFound);

    if (meta.serviceReportKey() == null) {
      throw ScanException.reportNotAvailable();
    }

    byte[] rawBytes;
    try {
      rawBytes = store.get(meta.serviceReportKey());
    } catch (RuntimeException e) {
      log.error(
          "event=analysis.scan.report_read_failed scanRunId={} objectKey={}",
          scanRunId,
          meta.serviceReportKey(),
          e);
      throw ScanException.storageUnavailable();
    }

    JsonNode serviceReport;
    try {
      serviceReport = mapper.readTree(rawBytes);
    } catch (RuntimeException e) {
      log.error(
          "event=analysis.scan.report_parse_failed scanRunId={} objectKey={}",
          scanRunId,
          meta.serviceReportKey(),
          e);
      throw ScanException.storageUnavailable();
    }

    return new ScanReportView(
        meta.scanRunId(),
        meta.workflowId(),
        meta.workflowVersionId(),
        meta.versionLabel(),
        meta.inputSha256(),
        meta.versions(),
        serviceReport);
  }

  private CreationOutcome createOrReplayScan(
      String owner, UUID workflowId, UUID versionId, String idempotencyKey) {
    // 삭제·버전 등록과 같은 잠금 순서(workflows 행 선잠금)를 지켜 교착을 막는다.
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
        .orElseThrow(ScanException::versionNotFound);

    VersionRow version =
        jdbc.sql(
                """
                SELECT version, content_sha256, size_bytes, publication_status
                FROM workflow_hub.workflow_versions
                WHERE id = :versionId AND workflow_id = :workflowId AND deleted_at IS NULL
                """)
            .param("versionId", versionId)
            .param("workflowId", workflowId)
            .query(
                (rs, index) ->
                    new VersionRow(
                        rs.getString("version"),
                        rs.getString("content_sha256"),
                        nullableLong(rs, "size_bytes"),
                        rs.getString("publication_status")))
            .optional()
            .orElseThrow(ScanException::versionNotFound);

    if (idempotencyKey != null) {
      Optional<ScanRunView> replayed = replayByKey(owner, versionId, idempotencyKey);
      if (replayed.isPresent()) {
        return new CreationOutcome(replayed.get(), null);
      }
    }

    if (version.contentSha256() == null || version.sizeBytes() == null) {
      throw ScanException.versionHashUnavailable();
    }
    if (version.sizeBytes() > maxFileBytes) {
      throw ScanException.fileTooLarge(maxFileBytes);
    }

    var active =
        jdbc.sql(
                """
                SELECT id, execution_status
                FROM workflow_hub.scan_runs
                WHERE workflow_version_id = :versionId
                  AND execution_status IN ('queued', 'running')
                LIMIT 1
                """)
            .param("versionId", versionId)
            .query(
                (rs, index) ->
                    new ActiveScan(
                        rs.getObject("id", UUID.class), rs.getString("execution_status")))
            .optional();
    if (active.isPresent()) {
      throw ScanException.alreadyInProgress(active.get().scanRunId(), active.get().status());
    }

    OffsetDateTime now = databaseNow();
    ScanTaskMessage message =
        inserter.insertQueued(
            workflowId, versionId, version.contentSha256(), version.sizeBytes(), now);
    UUID scanRunId = message.scanRunId();

    if (idempotencyKey != null) {
      jdbc.sql(
              """
              INSERT INTO workflow_hub.scan_request_idempotency_keys (
                  owner_id, idempotency_key, workflow_id, workflow_version_id, scan_run_id, created_at)
              VALUES (:owner, :key, :workflowId, :versionId, :scanRunId, :now)
              """)
          .param("owner", owner)
          .param("key", idempotencyKey)
          .param("workflowId", workflowId)
          .param("versionId", versionId)
          .param("scanRunId", scanRunId)
          .param("now", now)
          .update();
    }

    ScanRunView view =
        new ScanRunView(
            scanRunId,
            workflowId,
            versionId,
            version.versionLabel(),
            version.contentSha256(),
            null,
            "queued",
            null,
            "unknown",
            ScanFreshness.UNKNOWN,
            new ScanPolicy("not_applicable", null, null),
            version.publicationStatus(),
            new ScanLlm("not_requested"),
            null,
            false,
            null,
            now.toInstant(),
            null,
            null);
    return new CreationOutcome(view, message);
  }

  private CreationOutcome resolveConcurrentIdempotency(
      String owner, UUID versionId, String idempotencyKey) {
    Optional<IdempotencyRow> existing = readIdempotencyKey(owner, idempotencyKey);
    if (existing.isPresent() && !existing.get().workflowVersionId().equals(versionId)) {
      throw ScanException.idempotencyConflict();
    }
    Optional<ScanRunView> replayed =
        transactions.execute(status -> replayByKey(owner, versionId, idempotencyKey));
    // 키가 그사이 해제됐으면 null을 돌려 새 요청으로 다시 처리하게 한다.
    return replayed == null || replayed.isEmpty()
        ? null
        : new CreationOutcome(replayed.get(), null);
  }

  /**
   * 같은 키 재전송을 처리한다. 키가 없거나 해제됐으면 빈 값을 돌려 새 요청으로 처리하게 한다. 트랜잭션 안에서 호출한다.
   *
   * <p>최초 요청의 거부 처리는 작업 행을 잠근 채 실행을 failed로 바꾸고 키를 지운다. 그래서 작업 행을 잠근 뒤 별도 문장으로 키와 발행 상태를 다시 읽어, 해제된
   * 키로 이전 실행을 202로 돌려주지 않는다.
   */
  private Optional<ScanRunView> replayByKey(String owner, UUID versionId, String idempotencyKey) {
    Optional<IdempotencyRow> existing = readIdempotencyKey(owner, idempotencyKey);
    if (existing.isEmpty()) {
      return Optional.empty();
    }
    if (!existing.get().workflowVersionId().equals(versionId)) {
      throw ScanException.idempotencyConflict();
    }
    UUID scanRunId = existing.get().scanRunId();
    jdbc.sql("SELECT id FROM workflow_hub.analysis_jobs WHERE scan_run_id = :scanRunId FOR UPDATE")
        .param("scanRunId", scanRunId)
        .query(UUID.class)
        .optional();
    Optional<IdempotencyRow> current = readIdempotencyKey(owner, idempotencyKey);
    if (current.isEmpty() || !current.get().scanRunId().equals(scanRunId)) {
      return Optional.empty();
    }
    rejectIfFirstDispatchPending(scanRunId);
    return Optional.of(readScanRunById(scanRunId));
  }

  private Optional<IdempotencyRow> readIdempotencyKey(String owner, String idempotencyKey) {
    return jdbc.sql(
            """
            SELECT workflow_version_id, scan_run_id
            FROM workflow_hub.scan_request_idempotency_keys
            WHERE owner_id = :owner AND idempotency_key = :key
            """)
        .param("owner", owner)
        .param("key", idempotencyKey)
        .query(
            (rs, index) ->
                new IdempotencyRow(
                    rs.getObject("workflow_version_id", UUID.class),
                    rs.getObject("scan_run_id", UUID.class)))
        .optional();
  }

  /**
   * 최초 요청이 아직 첫 발행 호출을 마치지 않은 실행(시도 1이 queued이고, 발행이 확인되지 않았고, 결과 불명으로 끝났다는 기록도 없고, 회수기가 넘겨받지도 않음)은
   * 곧 failed로 마감될 수 있으므로, 같은 키 재전송에 202 대신 재시도 가능한 503을 준다. 실행은 지우지 않으므로 다시 요청하면 결과가 정해진 뒤의 상태를
   * 받는다.
   */
  private void rejectIfFirstDispatchPending(UUID scanRunId) {
    boolean pending =
        Boolean.TRUE.equals(
            jdbc.sql(
                    """
                    SELECT EXISTS (
                        SELECT 1
                        FROM workflow_hub.analysis_jobs j
                        JOIN workflow_hub.analysis_job_attempts a ON a.id = j.current_attempt_id
                        WHERE j.scan_run_id = :scanRunId
                          AND j.status = 'queued'
                          AND j.attempt_number = 1
                          AND a.status = 'queued'
                          AND a.dispatched_at IS NULL
                          AND a.request_dispatch_finished_at IS NULL
                          AND a.dispatch_attempted_at = a.created_at)
                    """)
                .param("scanRunId", scanRunId)
                .query(Boolean.class)
                .single());
    if (pending) {
      log.warn("event=analysis.scan.replay_dispatch_pending scanRunId={}", scanRunId);
      throw ScanException.dispatchUnavailable();
    }
  }

  /** 발행 뒤 보존한 실행을 돌려준다. 그사이 삭제됐으면 404, 살아 있는 버전에서 소유자가 수동 취소했으면 현재 상태(cancelled)를 반환한다. */
  private ScanRunView readPreservedRun(UUID scanRunId) {
    return jdbc.sql(
            """
            SELECT s.*, v.version AS version_label, v.publication_status AS version_publication_status
            FROM workflow_hub.scan_runs s
            JOIN workflow_hub.workflow_versions v ON v.id = s.workflow_version_id
            JOIN workflow_hub.workflows w ON w.id = v.workflow_id
            WHERE s.id = :scanRunId
              AND w.deleted_at IS NULL
              AND v.deleted_at IS NULL
            """)
        .param("scanRunId", scanRunId)
        .query(this::mapScanRun)
        .optional()
        .orElseThrow(ScanException::versionNotFound);
  }

  private ScanRunView readScanRunById(UUID scanRunId) {
    return jdbc.sql(
            """
            SELECT s.*, v.version AS version_label, v.publication_status AS version_publication_status
            FROM workflow_hub.scan_runs s
            JOIN workflow_hub.workflow_versions v ON v.id = s.workflow_version_id
            WHERE s.id = :scanRunId
            """)
        .param("scanRunId", scanRunId)
        .query(this::mapScanRun)
        .single();
  }

  /**
   * SQS가 최초 발행을 명확히 거부하면 실행을 지우지 않고 failed(scan_dispatch_failed)로 마감한다. 이미 조회한 화면도 404 대신 실패 상태를
   * 보고, 같은 버전에 새 검사를 바로 요청할 수 있다. 멱등성 키는 해제해 같은 키로 다시 요청하면 새 검사를 만든다.
   *
   * <p>작업이 여전히 이 요청이 만든 시도를 가리키고, 그 시도가 queued이며, 발행이 확인되지 않았고, 회수기가 발행을 넘겨받지 않았을 때만 마감한다
   * (dispatch_attempted_at이 created_at과 같다). 그 밖에는 워커·소유자 취소·회수기가 상태를 이미 넘겨받았으므로 그대로 둔다.
   */
  private RejectionOutcome failRejectedFirstDispatch(ScanTaskMessage message) {
    UUID taskId = message.taskId();
    UUID scanRunId = message.scanRunId();
    return transactions.execute(
        status -> {
          // 잠금을 얻은 뒤 별도 문장으로 읽어야 READ COMMITTED에서 잠금 대기 중 커밋된 시도 상태를 본다.
          jdbc.sql("SELECT id FROM workflow_hub.analysis_jobs WHERE id = :taskId FOR UPDATE")
              .param("taskId", taskId)
              .query(UUID.class)
              .single();
          JobDispatchState state =
              jdbc.sql(
                      """
                      SELECT j.status, j.current_attempt_id, a.status AS attempt_status,
                             a.dispatched_at IS NOT NULL AS dispatched,
                             a.dispatch_attempted_at > a.created_at AS taken_over,
                             (v.deleted_at IS NOT NULL OR w.deleted_at IS NOT NULL) AS deleted
                      FROM workflow_hub.analysis_jobs j
                      JOIN workflow_hub.analysis_job_attempts a ON a.id = j.current_attempt_id
                      JOIN workflow_hub.workflow_versions v ON v.id = j.workflow_version_id
                      JOIN workflow_hub.workflows w ON w.id = v.workflow_id
                      WHERE j.id = :taskId
                      """)
                  .param("taskId", taskId)
                  .query(
                      (rs, index) ->
                          new JobDispatchState(
                              rs.getString("status"),
                              rs.getObject("current_attempt_id", UUID.class),
                              rs.getString("attempt_status"),
                              rs.getBoolean("dispatched"),
                              rs.getBoolean("taken_over"),
                              rs.getBoolean("deleted")))
                  .single();
          if (state.deleted()) {
            return RejectionOutcome.DELETED;
          }
          if (!"queued".equals(state.jobStatus())
              || !message.attemptId().equals(state.currentAttemptId())
              || !"queued".equals(state.attemptStatus())
              || state.dispatched()
              || state.takenOver()) {
            return RejectionOutcome.PRESERVED;
          }
          OffsetDateTime now = databaseNow();
          jdbc.sql(
                  """
                  UPDATE workflow_hub.analysis_job_attempts
                  SET status = 'expired', finished_at = :now
                  WHERE id = :attemptId
                  """)
              .param("now", now)
              .param("attemptId", message.attemptId())
              .update();
          jdbc.sql(
                  """
                  UPDATE workflow_hub.analysis_jobs
                  SET status = 'failed', lease_expires_at = NULL, updated_at = :now
                  WHERE id = :taskId
                  """)
              .param("now", now)
              .param("taskId", taskId)
              .update();
          jdbc.sql(
                  """
                  UPDATE workflow_hub.scan_runs
                  SET execution_status = 'failed',
                      analysis_coverage = 'unknown',
                      error_code = :code,
                      error_message = :message,
                      error_retryable = false,
                      finished_at = :now
                  WHERE id = :scanRunId
                  """)
              .param("code", DISPATCH_FAILED_CODE)
              .param("message", DISPATCH_FAILED_MESSAGE)
              .param("now", now)
              .param("scanRunId", scanRunId)
              .update();
          jdbc.sql(
                  "DELETE FROM workflow_hub.scan_request_idempotency_keys WHERE scan_run_id = :scanRunId")
              .param("scanRunId", scanRunId)
              .update();
          log.warn(
              "event=analysis.scan.dispatch_rejected scanRunId={} taskId={}", scanRunId, taskId);
          return RejectionOutcome.FAILED;
        });
  }

  private enum RejectionOutcome {
    FAILED,
    DELETED,
    PRESERVED
  }

  private record CancelResult(ScanRunView view, boolean transitioned) {}

  private record JobDispatchState(
      String jobStatus,
      UUID currentAttemptId,
      String attemptStatus,
      boolean dispatched,
      boolean takenOver,
      boolean deleted) {}

  private OffsetDateTime databaseNow() {
    return jdbc.sql("SELECT clock_timestamp()")
        .query((rs, index) -> rs.getObject(1, OffsetDateTime.class))
        .single();
  }

  private static String validateOptionalIdempotencyKey(String key) {
    if (key == null) {
      return null;
    }
    if (key.isBlank() || key.length() > MAX_IDEMPOTENCY_KEY_LENGTH || !key.equals(key.trim())) {
      throw ScanException.invalidIdempotencyKey(
          "Idempotency-Key must be a non-blank string up to 128 characters");
    }
    return key;
  }

  private static int resolveLimit(Integer limit) {
    if (limit == null) {
      return DEFAULT_LIMIT;
    }
    if (limit < 1 || limit > MAX_LIMIT) {
      throw ScanException.invalidLimit();
    }
    return limit;
  }

  static UUID parseId(String value, Supplier<ScanException> notFound) {
    if (value == null || value.isBlank()) {
      throw notFound.get();
    }
    try {
      return UUID.fromString(value);
    } catch (IllegalArgumentException e) {
      throw notFound.get();
    }
  }

  /** 검사 이력이 없는 살아 있는 버전 행(LEFT JOIN의 NULL 검사 열)은 빈 값으로 매핑한다. */
  private Optional<ScanRunView> mapAliveVersionScan(ResultSet rs, int index) throws SQLException {
    if (rs.getObject("id") == null) {
      return Optional.empty();
    }
    return Optional.of(mapScanRun(rs, index));
  }

  private ScanRunView mapScanRun(ResultSet rs, int index) throws SQLException {
    ScanVersions versions = mapVersions(rs);
    ScanSummary summary = mapSummary(rs);
    ScanError error = mapError(rs);
    OffsetDateTime createdAt = rs.getObject("created_at", OffsetDateTime.class);
    OffsetDateTime startedAt = rs.getObject("started_at", OffsetDateTime.class);
    OffsetDateTime finishedAt = rs.getObject("finished_at", OffsetDateTime.class);
    String executionStatus = rs.getString("execution_status");
    return new ScanRunView(
        rs.getObject("id", UUID.class),
        rs.getObject("workflow_id", UUID.class),
        rs.getObject("workflow_version_id", UUID.class),
        rs.getString("version_label"),
        rs.getString("input_sha256"),
        versions,
        executionStatus,
        rs.getString("skip_reason"),
        rs.getString("analysis_coverage"),
        ScanFreshness.evaluate(
            executionStatus,
            rs.getString("engine_version"),
            rs.getString("rules_version"),
            currentEngineVersion,
            currentRulesVersion),
        new ScanPolicy(
            rs.getString("policy_evaluation_status"),
            rs.getString("policy_decision"),
            rs.getString("policy_advisory_decision")),
        rs.getString("version_publication_status"),
        new ScanLlm(rs.getString("llm_status")),
        summary,
        rs.getString("service_report_s3_key") != null,
        error,
        createdAt.toInstant(),
        startedAt == null ? null : startedAt.toInstant(),
        finishedAt == null ? null : finishedAt.toInstant());
  }

  private static ScanVersions mapVersions(ResultSet rs) throws SQLException {
    String contractVersion = rs.getString("contract_version");
    if (contractVersion == null) {
      return null;
    }
    return new ScanVersions(
        contractVersion,
        rs.getString("inspection_version"),
        rs.getString("assessment_version"),
        rs.getString("engine_version"),
        rs.getString("rules_version"),
        rs.getString("adapter_version"));
  }

  private static ScanSummary mapSummary(ResultSet rs) throws SQLException {
    String headline = rs.getString("summary_headline");
    if (headline == null) {
      return null;
    }
    return new ScanSummary(
        headline,
        rs.getString("summary_analysis_status"),
        rs.getInt("summary_finding_count"),
        rs.getInt("summary_high_risk_finding_count"),
        rs.getInt("summary_observation_count"),
        rs.getInt("summary_analysis_gap_count"),
        rs.getInt("summary_sink_reachable_gap_count"),
        rs.getInt("summary_environment_check_count"),
        rs.getBoolean("summary_security_review_required"),
        rs.getObject("summary_personal_data_warning", Boolean.class));
  }

  private static ScanError mapError(ResultSet rs) throws SQLException {
    String code = rs.getString("error_code");
    if (code == null) {
      return null;
    }
    return new ScanError(code, rs.getString("error_message"), rs.getBoolean("error_retryable"));
  }

  private static Long nullableLong(ResultSet rs, String column) throws SQLException {
    long value = rs.getLong(column);
    return rs.wasNull() ? null : value;
  }

  private record VersionRow(
      String versionLabel, String contentSha256, Long sizeBytes, String publicationStatus) {}

  private record IdempotencyRow(UUID workflowVersionId, UUID scanRunId) {}

  private record ActiveScan(UUID scanRunId, String status) {}

  private record CreationOutcome(ScanRunView view, ScanTaskMessage message) {}

  private record ReportMeta(
      UUID scanRunId,
      UUID workflowId,
      UUID workflowVersionId,
      String versionLabel,
      String inputSha256,
      ScanVersions versions,
      String serviceReportKey) {}
}
