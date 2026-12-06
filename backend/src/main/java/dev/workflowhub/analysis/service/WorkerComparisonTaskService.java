package dev.workflowhub.analysis.service;

import dev.workflowhub.analysis.queue.ComparisonTaskMessage;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonAssessmentDownload;
import dev.workflowhub.analysis.service.AssessmentComparisonModels.ComparisonResultSubmission;
import dev.workflowhub.analysis.service.ScanModels.HeartbeatResult;
import dev.workflowhub.common.storage.PendingObjectRegistry;
import dev.workflowhub.workflow.storage.WorkflowObjectStore;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * assessment 비교 워커 전용 내부 API(/internal/worker/v1/comparison-tasks/**) 처리 서비스(#63).
 *
 * <p>{@link WorkerTaskService}와 같은 규칙을 따른다. before 다운로드가 queued -> running 전환과 임대를 발급하고, after
 * 다운로드는 임대 안에서 반복할 수 있으며, 결과 제출은 멱등성·시도·임대·식별·해시를 검증하고 출력 계약({@link
 * AssessmentComparisonValidator})을 통과한 comparison만 비공개 S3에 저장한다.
 */
@Service
public class WorkerComparisonTaskService {
  private static final Logger log = LoggerFactory.getLogger(WorkerComparisonTaskService.class);
  private static final Pattern HEX_SHA256 = Pattern.compile("^[0-9a-f]{64}$");
  private static final Pattern ERROR_CODE_PATTERN = Pattern.compile("^[a-z][a-z0-9_]{0,79}$");
  private static final Set<String> ALLOWED_OUTCOMES = Set.of("completed", "failed", "timed_out");
  static final String SCAN_VERSIONS_CHANGED = "scan_versions_changed";
  private static final Set<String> NON_RETRYABLE_ERROR_CODES =
      Set.of("cancelled", "invalid_configuration", "comparison_output_limit");
  private static final Map<String, String> SAFE_ERROR_MESSAGES =
      Map.of(
          "comparison_output_limit", "Assessment comparison output exceeded the size limit",
          "invalid_configuration", "Worker configuration error",
          "cancelled", "Assessment comparison was cancelled");

  private final JdbcClient jdbc;
  private final TransactionTemplate transactions;
  private final WorkflowObjectStore store;
  private final PendingObjectRegistry cleanup;
  private final ScanTaskDispatcher dispatcher;
  private final AssessmentComparisonValidator validator;
  private final JsonMapper mapper;
  private final Duration leaseDuration;
  private final long maxResultBytes;

  public WorkerComparisonTaskService(
      JdbcClient jdbc,
      TransactionTemplate transactions,
      WorkflowObjectStore store,
      PendingObjectRegistry cleanup,
      ScanTaskDispatcher dispatcher,
      AssessmentComparisonValidator validator,
      JsonMapper mapper,
      @Value("${app.analysis.lease-duration}") Duration leaseDuration,
      @Value("${app.analysis.comparison-max-result-bytes}") long maxResultBytes) {
    if (leaseDuration.isZero() || leaseDuration.isNegative()) {
      throw new IllegalArgumentException("SCAN_LEASE_DURATION must be positive");
    }
    if (maxResultBytes <= 0) {
      throw new IllegalArgumentException("COMPARISON_MAX_RESULT_BYTES must be positive");
    }
    this.jdbc = jdbc;
    this.transactions = transactions;
    this.store = store;
    this.cleanup = cleanup;
    this.dispatcher = dispatcher;
    this.validator = validator;
    this.mapper = mapper;
    this.leaseDuration = leaseDuration;
    this.maxResultBytes = maxResultBytes;
  }

  public long maxResultBytes() {
    return maxResultBytes;
  }

  /** 시작 호출. queued 시도를 running으로 바꾸고 임대를 발급한 뒤 기준(base) 검사의 assessment 원문을 돌려준다. */
  public ComparisonAssessmentDownload fetchBefore(String taskIdRaw, String attemptIdRaw) {
    UUID taskId = ScanService.parseId(taskIdRaw, ScanException::taskAttemptNotFound);
    UUID attemptId = ScanService.parseId(attemptIdRaw, ScanException::taskAttemptNotFound);

    // S3 읽기를 DB 잠금 밖에서 수행하기 위해 먼저 실행 가능 상태를 확인한다.
    AttemptRow preCheck =
        queryAttempt(taskId, attemptId).orElseThrow(ScanException::taskAttemptNotFound);
    requireQueuedAndRunnable(preCheck);
    if (preCheck.baseAssessmentKey() == null) {
      throw ScanException.taskCancelled();
    }
    byte[] content = readAssessment(preCheck, preCheck.baseAssessmentKey(), "before");

    OffsetDateTime leaseExpiresAt =
        transactions.execute(
            status -> {
              AttemptRow locked =
                  lockAttempt(taskId, attemptId).orElseThrow(ScanException::taskAttemptNotFound);
              requireQueuedAndRunnable(locked);
              OffsetDateTime now = databaseNow();
              OffsetDateTime expires = now.plus(leaseDuration);
              jdbc.sql(
                      """
                      UPDATE workflow_hub.assessment_comparison_runs
                      SET execution_status = 'running',
                          lease_expires_at = :expires,
                          started_at = coalesce(started_at, :now),
                          updated_at = :now
                      WHERE id = :taskId
                      """)
                  .param("expires", expires)
                  .param("now", now)
                  .param("taskId", taskId)
                  .update();
              jdbc.sql(
                      """
                      UPDATE workflow_hub.assessment_comparison_attempts
                      SET status = 'running', started_at = :now, lease_expires_at = :expires
                      WHERE id = :attemptId
                      """)
                  .param("now", now)
                  .param("expires", expires)
                  .param("attemptId", attemptId)
                  .update();
              return expires;
            });

    log.info(
        "event=analysis.comparison_worker.before_served taskId={} attemptId={} scanRunId={} leaseExpiresAt={}",
        taskId,
        attemptId,
        preCheck.baseScanRunId(),
        leaseExpiresAt.toInstant());
    return new ComparisonAssessmentDownload(
        content, preCheck.baseScanRunId(), preCheck.baseInputSha256(), leaseExpiresAt.toInstant());
  }

  /** 실행 중인 유효 시도에서 대상(target) 검사의 assessment 원문을 돌려준다. 임대 안에서 반복할 수 있고 임대는 바꾸지 않는다. */
  public ComparisonAssessmentDownload fetchAfter(String taskIdRaw, String attemptIdRaw) {
    UUID taskId = ScanService.parseId(taskIdRaw, ScanException::taskAttemptNotFound);
    UUID attemptId = ScanService.parseId(attemptIdRaw, ScanException::taskAttemptNotFound);

    AttemptRow row =
        queryAttempt(taskId, attemptId).orElseThrow(ScanException::taskAttemptNotFound);
    requireRunningAndLeaseValid(row);
    if (row.targetAssessmentKey() == null) {
      throw ScanException.taskCancelled();
    }
    byte[] content = readAssessment(row, row.targetAssessmentKey(), "after");
    // S3를 읽는 사이 heartbeat가 임대를 연장했거나 시도가 끝났을 수 있으므로, 응답 직전에 다시 읽어 최신 임대 시각을 돌려준다.
    AttemptRow current =
        queryAttempt(taskId, attemptId).orElseThrow(ScanException::taskAttemptNotFound);
    requireRunningAndLeaseValid(current);

    log.info(
        "event=analysis.comparison_worker.after_served taskId={} attemptId={} scanRunId={}",
        taskId,
        attemptId,
        row.targetScanRunId());
    return new ComparisonAssessmentDownload(
        content,
        row.targetScanRunId(),
        row.targetInputSha256(),
        current.leaseExpiresAt().toInstant());
  }

  private byte[] readAssessment(AttemptRow row, String objectKey, String side) {
    try {
      return store.get(objectKey);
    } catch (RuntimeException e) {
      log.error(
          "event=analysis.comparison_worker.assessment_read_failed taskId={} attemptId={} side={} objectKey={}",
          row.taskId(),
          row.attemptId(),
          side,
          objectKey,
          e);
      throw ScanException.storageUnavailable();
    }
  }

  public HeartbeatResult heartbeat(String taskIdRaw, String attemptIdRaw) {
    UUID taskId = ScanService.parseId(taskIdRaw, ScanException::taskAttemptNotFound);
    UUID attemptId = ScanService.parseId(attemptIdRaw, ScanException::taskAttemptNotFound);

    OffsetDateTime leaseExpiresAt =
        transactions.execute(
            status -> {
              AttemptRow locked =
                  lockAttempt(taskId, attemptId).orElseThrow(ScanException::taskAttemptNotFound);
              requireRunningAndLeaseValid(locked);
              OffsetDateTime now = databaseNow();
              OffsetDateTime extended = now.plus(leaseDuration);
              jdbc.sql(
                      """
                      UPDATE workflow_hub.assessment_comparison_runs
                      SET lease_expires_at = :expires, updated_at = :now
                      WHERE id = :taskId
                      """)
                  .param("expires", extended)
                  .param("now", now)
                  .param("taskId", taskId)
                  .update();
              jdbc.sql(
                      """
                      UPDATE workflow_hub.assessment_comparison_attempts
                      SET lease_expires_at = :expires
                      WHERE id = :attemptId
                      """)
                  .param("expires", extended)
                  .param("attemptId", attemptId)
                  .update();
              return extended;
            });

    log.info(
        "event=analysis.comparison_worker.heartbeat taskId={} attemptId={} leaseExpiresAt={}",
        taskId,
        attemptId,
        leaseExpiresAt.toInstant());
    return new HeartbeatResult(taskId, attemptId, leaseExpiresAt.toInstant());
  }

  public ComparisonResultSubmission submitResult(
      String taskIdRaw, String attemptIdRaw, String idempotencyKey, byte[] rawBody) {
    UUID taskId = ScanService.parseId(taskIdRaw, ScanException::taskAttemptNotFound);
    UUID attemptId = ScanService.parseId(attemptIdRaw, ScanException::taskAttemptNotFound);

    validateWorkerIdempotencyKey(idempotencyKey, rawBody);
    ParsedResult payload = parseEnvelope(taskId, attemptId, rawBody);

    AttemptRow preCheck =
        queryAttempt(taskId, attemptId).orElseThrow(ScanException::taskAttemptNotFound);
    ComparisonResultSubmission replayed = checkAcceptedReplay(preCheck, idempotencyKey);
    if (replayed != null) {
      return replayed;
    }
    requireRunningAndLeaseValid(preCheck);
    verifyResultIdentity(preCheck, payload);

    if ("completed".equals(payload.outcome())) {
      // 계약 검증은 어떤 저장보다 앞선다. 위반한 결과는 S3 객체도 DB 행도 남기지 않는다.
      ValidatedComparison validated = validateComparison(preCheck, payload.comparison());
      return persistCompletedResult(preCheck, payload, validated, idempotencyKey);
    }
    return persistFailureOrTimeoutResult(taskId, attemptId, payload, idempotencyKey);
  }

  /** 출력 계약 검증과, 이 실행의 검사 쌍과의 교차 검증. 위반하면 422 INVALID_RESULT를 던진다. */
  private ValidatedComparison validateComparison(AttemptRow row, JsonNode comparison) {
    ValidatedComparison validated;
    try {
      validated = validator.validate(comparison);
    } catch (InvalidComparisonException e) {
      log.warn(
          "event=analysis.comparison_worker.result_invalid taskId={} attemptId={} reason={}",
          row.taskId(),
          row.attemptId(),
          e.getMessage());
      throw ScanException.invalidResult(
          "comparison violates the output contract: " + e.getMessage());
    }
    boolean incompatible = "incompatible_or_failed".equals(validated.basis());
    // 해시가 없는 쪽은 워커가 그 보고서를 읽지 못했다는 뜻이므로 호환 불가 비교에서만 허용한다.
    if (!matchesInput(validated.beforeSha256(), row.baseInputSha256(), incompatible)
        || !matchesInput(validated.afterSha256(), row.targetInputSha256(), incompatible)) {
      throw ScanException.invalidResult(
          "comparison beforeSha256/afterSha256 does not match the scan input hashes");
    }
    return validated;
  }

  /**
   * 백엔드가 덧붙이는 사유 코드. 워커는 assessment 안의 엔진·계약·파일별 규칙 프로필만 보므로, 검사 실행에 기록된 버전이 다르면 워커가 compared를 내도
   * 변화를 단정할 수 없다. 이때 결과를 거절하지 않고(거절하면 같은 쌍이 재시도만 반복한다) 요약 status를 낮춘다.
   */
  private static List<String> backendCodes(AttemptRow row) {
    boolean versionsDiffer =
        !Objects.equals(row.baseEngineVersion(), row.targetEngineVersion())
            || !Objects.equals(row.baseRulesVersion(), row.targetRulesVersion())
            || !Objects.equals(row.baseAssessmentVersion(), row.targetAssessmentVersion());
    return versionsDiffer ? List.of(SCAN_VERSIONS_CHANGED) : List.of();
  }

  private static boolean matchesInput(String reported, String expected, boolean nullAllowed) {
    if (reported == null) {
      return nullAllowed;
    }
    return reported.equals(expected);
  }

  private ComparisonResultSubmission persistCompletedResult(
      AttemptRow preCheck,
      ParsedResult payload,
      ValidatedComparison validated,
      String idempotencyKey) {
    // 같은 시도의 동시 재전송이 서로의 객체를 지우지 않도록 업로드마다 고유 경로를 쓴다.
    String resultKey =
        "comparison-results/"
            + preCheck.workflowId()
            + "/"
            + preCheck.taskId()
            + "/"
            + preCheck.attemptId()
            + "/"
            + UUID.randomUUID()
            + "/comparison.json";
    byte[] resultBytes =
        mapper.writeValueAsString(payload.comparison()).getBytes(StandardCharsets.UTF_8);

    cleanup.recordPendingObject(resultKey);
    try {
      store.put(resultKey, resultBytes);
    } catch (RuntimeException e) {
      log.error(
          "event=analysis.comparison_worker.result_upload_failed taskId={} attemptId={}",
          preCheck.taskId(),
          preCheck.attemptId(),
          e);
      throw ScanException.storageUnavailable();
    }

    boolean[] bodyFinished = {false};
    try {
      ComparisonResultSubmission submission =
          transactions.execute(
              status -> {
                AttemptRow locked =
                    lockAttempt(preCheck.taskId(), preCheck.attemptId())
                        .orElseThrow(ScanException::taskAttemptNotFound);
                ComparisonResultSubmission replay = checkAcceptedReplay(locked, idempotencyKey);
                if (replay != null) {
                  bodyFinished[0] = true;
                  return replay;
                }
                requireRunningAndLeaseValid(locked);
                verifyResultIdentity(locked, payload);

                if (!cleanup.releasePendingObject(resultKey)) {
                  throw ScanException.storageUnavailable();
                }
                // 잠금 읽기 때 계산한 임대 유효성은 정리 기록 해제 전 값이다. 저장 직전에 DB 시각으로 다시 확인해 만료된 임대의 결과를 받지 않는다.
                // 여기서 던지면 트랜잭션이 롤백되고 아래 catch가 미참조 객체를 정리한다.
                requireLeaseStillValid(preCheck.attemptId());

                OffsetDateTime now = databaseNow();
                ValidatedComparison.Counts c = validated.counts();
                List<String> backendCodes = backendCodes(preCheck);
                String effectiveStatus =
                    backendCodes.isEmpty() ? validated.status() : "inconclusive";
                jdbc.sql(
                        """
                        UPDATE workflow_hub.assessment_comparison_runs
                        SET execution_status = 'completed',
                            lease_expires_at = NULL,
                            comparison_version = :comparisonVersion,
                            comparison_status = :comparisonStatus,
                            basis = :basis,
                            count_before_findings = :beforeFindings,
                            count_after_findings = :afterFindings,
                            count_persisting = :persisting,
                            count_not_observed = :notObserved,
                            count_newly_observed = :newlyObserved,
                            count_inconclusive = :inconclusive,
                            codes = :codes,
                            worker_comparison_status = :workerStatus,
                            backend_codes = :backendCodes,
                            result_s3_key = :resultKey,
                            error_code = NULL,
                            error_message = NULL,
                            error_retryable = NULL,
                            updated_at = :now,
                            finished_at = :now
                        WHERE id = :taskId
                        """)
                    .param("comparisonVersion", validated.comparisonVersion())
                    .param("comparisonStatus", effectiveStatus)
                    .param("workerStatus", validated.status())
                    .param("backendCodes", backendCodes.toArray(new String[0]))
                    .param("basis", validated.basis())
                    .param("beforeFindings", c.beforeFindings())
                    .param("afterFindings", c.afterFindings())
                    .param("persisting", c.persisting())
                    .param("notObserved", c.notObserved())
                    .param("newlyObserved", c.newlyObserved())
                    .param("inconclusive", c.inconclusive())
                    .param("codes", validated.codes().toArray(new String[0]))
                    .param("resultKey", resultKey)
                    .param("now", now)
                    .param("taskId", locked.taskId())
                    .update();

                jdbc.sql(
                        """
                        UPDATE workflow_hub.assessment_comparison_attempts
                        SET status = 'accepted',
                            lease_expires_at = NULL,
                            finished_at = :now,
                            result_idempotency_key = :idempotencyKey,
                            accepted_execution_status = 'completed'
                        WHERE id = :attemptId
                        """)
                    .param("now", now)
                    .param("idempotencyKey", idempotencyKey)
                    .param("attemptId", locked.attemptId())
                    .update();

                bodyFinished[0] = true;
                return new ComparisonResultSubmission(true, locked.taskId(), "completed");
              });
      if (!submission.created()) {
        // 동시 재전송이 먼저 커밋됐으므로 방금 올린 미참조 객체는 즉시 정리한다.
        cleanup.discardPendingObject(resultKey);
      } else {
        log.info(
            "event=analysis.comparison_worker.result_completed taskId={} attemptId={} status={} basis={}",
            preCheck.taskId(),
            preCheck.attemptId(),
            validated.status(),
            validated.basis());
      }
      return submission;
    } catch (RuntimeException e) {
      if (!bodyFinished[0]) {
        // 트랜잭션 본문에서 실패해 롤백이 확실하므로 미참조 객체를 즉시 정리한다.
        cleanup.discardPendingObject(resultKey);
        throw e;
      }
      if (Boolean.TRUE.equals(isResultCommitted(preCheck.taskId(), resultKey))) {
        log.warn(
            "event=analysis.comparison_worker.result_commit_confirmed taskId={} attemptId={}",
            preCheck.taskId(),
            preCheck.attemptId());
        return new ComparisonResultSubmission(true, preCheck.taskId(), "completed");
      }
      // 커밋 결과 미확인 상태에서는 객체를 보존하고 pending_objects 정리 작업이 참조 여부를 확인하게 둔다.
      log.error(
          "event=analysis.comparison_worker.result_commit_unknown taskId={} attemptId={} objectKey={}",
          preCheck.taskId(),
          preCheck.attemptId(),
          resultKey,
          e);
      throw e;
    }
  }

  private Boolean isResultCommitted(UUID taskId, String resultKey) {
    try {
      return jdbc.sql(
              "SELECT EXISTS (SELECT 1 FROM workflow_hub.assessment_comparison_runs WHERE id = :id AND result_s3_key = :key)")
          .param("id", taskId)
          .param("key", resultKey)
          .query(Boolean.class)
          .single();
    } catch (RuntimeException e) {
      log.error("event=analysis.comparison_worker.commit_check_failed taskId={}", taskId, e);
      return null;
    }
  }

  private ComparisonResultSubmission persistFailureOrTimeoutResult(
      UUID taskId, UUID attemptId, ParsedResult payload, String idempotencyKey) {
    FailureTransition transition =
        transactions.execute(
            status -> {
              AttemptRow locked =
                  lockAttempt(taskId, attemptId).orElseThrow(ScanException::taskAttemptNotFound);
              ComparisonResultSubmission replay = checkAcceptedReplay(locked, idempotencyKey);
              if (replay != null) {
                return new FailureTransition(replay, null);
              }
              requireRunningAndLeaseValid(locked);
              verifyResultIdentity(locked, payload);

              OffsetDateTime now = databaseNow();
              boolean shouldRetry =
                  "failed".equals(payload.outcome())
                      && payload.errorRetryable()
                      && !NON_RETRYABLE_ERROR_CODES.contains(payload.errorCode())
                      && locked.attemptNumber() < locked.maxAttempts();

              if (shouldRetry) {
                UUID nextAttemptId = UUID.randomUUID();
                int nextAttemptNumber = locked.attemptNumber() + 1;

                jdbc.sql(
                        """
                        UPDATE workflow_hub.assessment_comparison_attempts
                        SET status = 'accepted',
                            lease_expires_at = NULL,
                            finished_at = :now,
                            result_idempotency_key = :idempotencyKey,
                            accepted_execution_status = 'queued'
                        WHERE id = :attemptId
                        """)
                    .param("now", now)
                    .param("idempotencyKey", idempotencyKey)
                    .param("attemptId", attemptId)
                    .update();
                jdbc.sql(
                        """
                        INSERT INTO workflow_hub.assessment_comparison_attempts (
                            id, comparison_run_id, attempt_number, status, created_at, dispatch_attempted_at)
                        VALUES (:nextAttemptId, :taskId, :nextAttemptNumber, 'queued', :now, :now)
                        """)
                    .param("nextAttemptId", nextAttemptId)
                    .param("taskId", taskId)
                    .param("nextAttemptNumber", nextAttemptNumber)
                    .param("now", now)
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
                    .param("taskId", taskId)
                    .update();

                ComparisonTaskMessage retryMessage =
                    new ComparisonTaskMessage(
                        AssessmentComparisonModels.CONTRACT_VERSION,
                        ComparisonTaskMessage.TASK_KIND,
                        taskId,
                        nextAttemptId,
                        locked.baseScanRunId(),
                        locked.targetScanRunId(),
                        locked.baseInputSha256(),
                        locked.targetInputSha256(),
                        nextAttemptNumber,
                        locked.maxAttempts(),
                        now.toInstant());
                return new FailureTransition(
                    new ComparisonResultSubmission(true, taskId, "queued"), retryMessage);
              }

              String finalStatus = "timed_out".equals(payload.outcome()) ? "timed_out" : "failed";
              String safeMessage = safeErrorMessage(payload.errorCode(), finalStatus);

              jdbc.sql(
                      """
                      UPDATE workflow_hub.assessment_comparison_runs
                      SET execution_status = :finalStatus,
                          lease_expires_at = NULL,
                          error_code = :errorCode,
                          error_message = :errorMessage,
                          error_retryable = false,
                          updated_at = :now,
                          finished_at = :now
                      WHERE id = :taskId
                      """)
                  .param("finalStatus", finalStatus)
                  .param("errorCode", payload.errorCode())
                  .param("errorMessage", safeMessage)
                  .param("now", now)
                  .param("taskId", taskId)
                  .update();
              jdbc.sql(
                      """
                      UPDATE workflow_hub.assessment_comparison_attempts
                      SET status = 'accepted',
                          lease_expires_at = NULL,
                          finished_at = :now,
                          result_idempotency_key = :idempotencyKey,
                          accepted_execution_status = :finalStatus
                      WHERE id = :attemptId
                      """)
                  .param("now", now)
                  .param("idempotencyKey", idempotencyKey)
                  .param("finalStatus", finalStatus)
                  .param("attemptId", attemptId)
                  .update();
              return new FailureTransition(
                  new ComparisonResultSubmission(true, taskId, finalStatus), null);
            });

    if (transition.retryMessage() != null) {
      ComparisonTaskMessage retryMessage = transition.retryMessage();
      log.warn(
          "event=analysis.comparison_worker.result_requeued taskId={} nextAttemptId={} attemptNumber={} errorCode={}",
          taskId,
          retryMessage.attemptId(),
          retryMessage.attemptNumber(),
          payload.errorCode());
      // 발행이 실패해도 수락한 응답(queued)은 바꾸지 않는다. 발행이 확인되지 않은 시도는 회수기가 같은 attemptId로 다시 보낸다.
      dispatcher.dispatch(retryMessage, "comparison_worker_retry");
    } else if (transition.submission().created()) {
      log.warn(
          "event=analysis.comparison_worker.result_failed taskId={} attemptId={} status={} errorCode={}",
          taskId,
          attemptId,
          transition.submission().executionStatus(),
          payload.errorCode());
    }
    return transition.submission();
  }

  private static ComparisonResultSubmission checkAcceptedReplay(
      AttemptRow row, String idempotencyKey) {
    if (!"accepted".equals(row.attemptStatus())) {
      return null;
    }
    if (idempotencyKey.equals(row.resultIdempotencyKey())) {
      return new ComparisonResultSubmission(false, row.taskId(), row.acceptedExecutionStatus());
    }
    throw ScanException.idempotencyConflict();
  }

  private static void requireQueuedAndRunnable(AttemptRow row) {
    if (row.inputsDeleted()
        || "cancelled".equals(row.runStatus())
        || "cancelled".equals(row.attemptStatus())) {
      throw ScanException.taskCancelled();
    }
    if (!row.attemptId().equals(row.currentAttemptId()) || "expired".equals(row.attemptStatus())) {
      throw ScanException.attemptExpired();
    }
    if ("running".equals(row.attemptStatus()) && !row.leaseValid()) {
      throw ScanException.attemptExpired();
    }
    if ("running".equals(row.attemptStatus()) && "running".equals(row.runStatus())) {
      throw ScanException.taskInProgress();
    }
    if (!"queued".equals(row.attemptStatus()) || !"queued".equals(row.runStatus())) {
      throw ScanException.taskNotRunnable();
    }
  }

  private void requireLeaseStillValid(UUID attemptId) {
    boolean valid =
        jdbc.sql(
                """
                SELECT lease_expires_at IS NOT NULL AND lease_expires_at > clock_timestamp()
                FROM workflow_hub.assessment_comparison_attempts
                WHERE id = :attemptId
                """)
            .param("attemptId", attemptId)
            .query(Boolean.class)
            .single();
    if (!valid) {
      throw ScanException.attemptExpired();
    }
  }

  private static void requireRunningAndLeaseValid(AttemptRow row) {
    if (row.inputsDeleted()
        || "cancelled".equals(row.runStatus())
        || "cancelled".equals(row.attemptStatus())) {
      throw ScanException.taskCancelled();
    }
    if (!row.attemptId().equals(row.currentAttemptId()) || "expired".equals(row.attemptStatus())) {
      throw ScanException.attemptExpired();
    }
    if (!"running".equals(row.attemptStatus()) || !"running".equals(row.runStatus())) {
      throw ScanException.attemptNotActive();
    }
    if (!row.leaseValid()) {
      throw ScanException.attemptExpired();
    }
  }

  private static void verifyResultIdentity(AttemptRow row, ParsedResult payload) {
    if (!row.baseScanRunId().equals(payload.baseScanRunId())
        || !row.targetScanRunId().equals(payload.targetScanRunId())) {
      throw ScanException.resultIdentityMismatch();
    }
  }

  private void validateWorkerIdempotencyKey(String idempotencyKey, byte[] rawBody) {
    if (idempotencyKey == null || !HEX_SHA256.matcher(idempotencyKey).matches()) {
      throw ScanException.badRequest(
          "Idempotency-Key header is required and must be a 64-character lowercase hex SHA-256");
    }
    if (!sha256Hex(rawBody).equals(idempotencyKey)) {
      throw ScanException.badRequest(
          "Idempotency-Key header must match the SHA-256 of the raw request body");
    }
  }

  /**
   * 본문 봉투(식별자·outcome·comparison|error)만 검사한다. comparison 내용은 식별 검증 뒤 {@link #validateComparison}이
   * 검사한다.
   */
  private ParsedResult parseEnvelope(UUID pathTaskId, UUID pathAttemptId, byte[] rawBody) {
    JsonNode root;
    try {
      root = mapper.readTree(rawBody);
    } catch (RuntimeException e) {
      throw ScanException.badRequest("Request body is not valid JSON");
    }
    if (root == null || !root.isObject()) {
      throw ScanException.invalidResult("Result body must be a JSON object");
    }
    if (!AssessmentComparisonModels.CONTRACT_VERSION.equals(
        requiredText(root, "contractVersion"))) {
      throw ScanException.invalidResult("Unsupported contractVersion");
    }
    if (!ComparisonTaskMessage.TASK_KIND.equals(requiredText(root, "taskKind"))) {
      throw ScanException.invalidResult("taskKind must be assessment_comparison");
    }
    UUID bodyTaskId = requiredUuid(root, "taskId");
    UUID bodyAttemptId = requiredUuid(root, "attemptId");
    if (!pathTaskId.equals(bodyTaskId) || !pathAttemptId.equals(bodyAttemptId)) {
      throw ScanException.resultIdentityMismatch();
    }
    UUID baseScanRunId = requiredUuid(root, "baseScanRunId");
    UUID targetScanRunId = requiredUuid(root, "targetScanRunId");

    String outcome = requiredText(root, "outcome");
    if (!ALLOWED_OUTCOMES.contains(outcome)) {
      throw ScanException.invalidResult("outcome must be completed, failed, or timed_out");
    }
    if ("completed".equals(outcome)) {
      JsonNode comparison = requiredObject(root, "comparison");
      return new ParsedResult(baseScanRunId, targetScanRunId, outcome, comparison, null, false);
    }
    JsonNode error = requiredObject(root, "error");
    String errorCode = requiredText(error, "code");
    if (!ERROR_CODE_PATTERN.matcher(errorCode).matches()) {
      throw ScanException.invalidResult("Invalid error.code format");
    }
    JsonNode retryable = error.get("retryable");
    if (retryable == null || !retryable.isBoolean()) {
      throw ScanException.invalidResult("Field 'retryable' must be a boolean");
    }
    return new ParsedResult(
        baseScanRunId, targetScanRunId, outcome, null, errorCode, retryable.booleanValue());
  }

  private static String safeErrorMessage(String errorCode, String finalStatus) {
    String mapped = SAFE_ERROR_MESSAGES.get(errorCode);
    if (mapped != null) {
      return mapped;
    }
    return "timed_out".equals(finalStatus)
        ? "Assessment comparison exceeded the allowed execution time"
        : "Assessment comparison failed";
  }

  /**
   * 트랜잭션 안에서 실행 행을 먼저 잠근 뒤 별도 문장으로 시도 상태와 임대 유효성을 읽는다. READ COMMITTED에서 잠금과 조회를 한 문장으로 하면 잠금 대기 중
   * 커밋된 시도 행의 변경을 놓치고, 임대 유효성도 잠금을 얻기 전 시각으로 계산된다.
   */
  private Optional<AttemptRow> lockAttempt(UUID taskId, UUID attemptId) {
    var locked =
        jdbc.sql(
                "SELECT id FROM workflow_hub.assessment_comparison_runs WHERE id = :taskId FOR UPDATE")
            .param("taskId", taskId)
            .query(UUID.class)
            .optional();
    if (locked.isEmpty()) {
      return Optional.empty();
    }
    return queryAttempt(taskId, attemptId);
  }

  private Optional<AttemptRow> queryAttempt(UUID taskId, UUID attemptId) {
    return jdbc.sql(
            """
            SELECT r.id AS task_id,
                   r.workflow_id,
                   r.base_scan_run_id,
                   r.target_scan_run_id,
                   bs.input_sha256 AS base_input_sha256,
                   ts.input_sha256 AS target_input_sha256,
                   bs.assessment_s3_key AS base_assessment_key,
                   ts.assessment_s3_key AS target_assessment_key,
                   bs.engine_version AS base_engine_version,
                   ts.engine_version AS target_engine_version,
                   bs.rules_version AS base_rules_version,
                   ts.rules_version AS target_rules_version,
                   bs.assessment_version AS base_assessment_version,
                   ts.assessment_version AS target_assessment_version,
                   r.execution_status AS run_status,
                   r.current_attempt_id,
                   r.attempt_number,
                   r.max_attempts,
                   a.id AS attempt_id,
                   a.status AS attempt_status,
                   a.result_idempotency_key,
                   a.accepted_execution_status,
                   a.lease_expires_at AS attempt_lease_expires_at,
                   (a.lease_expires_at IS NOT NULL AND a.lease_expires_at > clock_timestamp()) AS lease_valid,
                   (bv.deleted_at IS NOT NULL OR tv.deleted_at IS NOT NULL OR w.deleted_at IS NOT NULL) AS inputs_deleted
            FROM workflow_hub.assessment_comparison_runs r
            JOIN workflow_hub.assessment_comparison_attempts a ON a.comparison_run_id = r.id
            JOIN workflow_hub.scan_runs bs ON bs.id = r.base_scan_run_id
            JOIN workflow_hub.scan_runs ts ON ts.id = r.target_scan_run_id
            JOIN workflow_hub.workflow_versions bv ON bv.id = r.base_version_id
            JOIN workflow_hub.workflow_versions tv ON tv.id = r.target_version_id
            JOIN workflow_hub.workflows w ON w.id = r.workflow_id
            WHERE r.id = :taskId AND a.id = :attemptId
            """)
        .param("taskId", taskId)
        .param("attemptId", attemptId)
        .query(
            (rs, index) ->
                new AttemptRow(
                    rs.getObject("task_id", UUID.class),
                    rs.getObject("workflow_id", UUID.class),
                    rs.getObject("base_scan_run_id", UUID.class),
                    rs.getObject("target_scan_run_id", UUID.class),
                    rs.getString("base_input_sha256"),
                    rs.getString("target_input_sha256"),
                    rs.getString("base_assessment_key"),
                    rs.getString("target_assessment_key"),
                    rs.getString("base_engine_version"),
                    rs.getString("target_engine_version"),
                    rs.getString("base_rules_version"),
                    rs.getString("target_rules_version"),
                    rs.getString("base_assessment_version"),
                    rs.getString("target_assessment_version"),
                    rs.getString("run_status"),
                    rs.getObject("current_attempt_id", UUID.class),
                    rs.getInt("attempt_number"),
                    rs.getInt("max_attempts"),
                    rs.getObject("attempt_id", UUID.class),
                    rs.getString("attempt_status"),
                    rs.getString("result_idempotency_key"),
                    rs.getString("accepted_execution_status"),
                    rs.getObject("attempt_lease_expires_at", OffsetDateTime.class),
                    rs.getBoolean("lease_valid"),
                    rs.getBoolean("inputs_deleted")))
        .optional();
  }

  private OffsetDateTime databaseNow() {
    return jdbc.sql("SELECT clock_timestamp()")
        .query((rs, index) -> rs.getObject(1, OffsetDateTime.class))
        .single();
  }

  private static String sha256Hex(byte[] bytes) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static JsonNode requiredObject(JsonNode parent, String field) {
    JsonNode node = parent.get(field);
    if (node == null || !node.isObject()) {
      throw ScanException.invalidResult("Field '" + field + "' must be a JSON object");
    }
    return node;
  }

  private static String requiredText(JsonNode parent, String field) {
    JsonNode node = parent.get(field);
    if (node == null || !node.isString() || node.asString().isBlank()) {
      throw ScanException.invalidResult("Field '" + field + "' must be a non-blank string");
    }
    return node.asString();
  }

  private static UUID requiredUuid(JsonNode parent, String field) {
    String raw = requiredText(parent, field);
    try {
      return UUID.fromString(raw);
    } catch (IllegalArgumentException e) {
      throw ScanException.invalidResult("Field '" + field + "' must be a valid UUID");
    }
  }

  private record AttemptRow(
      UUID taskId,
      UUID workflowId,
      UUID baseScanRunId,
      UUID targetScanRunId,
      String baseInputSha256,
      String targetInputSha256,
      String baseAssessmentKey,
      String targetAssessmentKey,
      String baseEngineVersion,
      String targetEngineVersion,
      String baseRulesVersion,
      String targetRulesVersion,
      String baseAssessmentVersion,
      String targetAssessmentVersion,
      String runStatus,
      UUID currentAttemptId,
      int attemptNumber,
      int maxAttempts,
      UUID attemptId,
      String attemptStatus,
      String resultIdempotencyKey,
      String acceptedExecutionStatus,
      OffsetDateTime leaseExpiresAt,
      boolean leaseValid,
      boolean inputsDeleted) {}

  private record ParsedResult(
      UUID baseScanRunId,
      UUID targetScanRunId,
      String outcome,
      JsonNode comparison,
      String errorCode,
      boolean errorRetryable) {}

  private record FailureTransition(
      ComparisonResultSubmission submission, ComparisonTaskMessage retryMessage) {}
}
