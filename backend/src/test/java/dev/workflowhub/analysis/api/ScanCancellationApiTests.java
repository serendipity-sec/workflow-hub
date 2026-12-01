package dev.workflowhub.analysis.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.nullValue;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import dev.workflowhub.PostgresTestConfiguration;
import dev.workflowhub.analysis.AutoScanTestSupport;
import dev.workflowhub.analysis.queue.InMemoryScanTaskQueue;
import dev.workflowhub.analysis.queue.ScanTaskMessage;
import dev.workflowhub.analysis.service.ScanLeaseRecovery;
import dev.workflowhub.workflow.storage.InMemoryWorkflowObjectStore;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.OffsetDateTime;
import java.util.HexFormat;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.transaction.support.TransactionTemplate;

/** 소유자 수동 보안 검사 취소 API, 종료 상태, 권한·동시성·다중 버전 삭제 취소 테스트(#67). */
@SpringBootTest
@AutoConfigureMockMvc
@Import({PostgresTestConfiguration.class, ScanApiTests.TestDoublesConfiguration.class})
class ScanCancellationApiTests {
  private static final String OWNER = "scan-cancel-owner";
  private static final String OTHER = "scan-cancel-other";
  private static final String WORKER_TOKEN = "test-worker-token-primary";
  private static final byte[] WORKFLOW_BYTES =
      """
      {"name":"Synthetic cancel target","nodes":[{"id":"n1","name":"Start","type":"n8n-nodes-base.manualTrigger","parameters":{}}],"connections":{}}
      """
          .getBytes(StandardCharsets.UTF_8);

  @Autowired MockMvc mvc;
  @Autowired JdbcClient jdbc;
  @Autowired InMemoryWorkflowObjectStore store;
  @Autowired InMemoryScanTaskQueue queue;
  @Autowired ScanLeaseRecovery leaseRecovery;
  @Autowired TransactionTemplate transactions;

  @BeforeEach
  void reset() {
    for (String table :
        new String[] {
          "scan_request_idempotency_keys",
          "analysis_job_attempts",
          "analysis_jobs",
          "scan_runs",
          "workflow_comparisons",
          "idempotency_keys",
          "pending_objects",
          "workflow_versions",
          "workflows"
        }) {
      jdbc.sql("DELETE FROM workflow_hub." + table).update();
    }
    store.reset();
    queue.reset();
  }

  @Test
  void cancelsQueuedScanTransitionsAllTablesAllowsRescanAndBlocksWorkerAndRecovery()
      throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-cancel-queued");
    ScanTaskMessage task = requestScan(target);

    mvc.perform(post(cancelUrl(target, task.scanRunId())).with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.scanRunId").value(task.scanRunId().toString()))
        .andExpect(jsonPath("$.data.workflowId").value(target.workflowId()))
        .andExpect(jsonPath("$.data.workflowVersionId").value(target.versionId()))
        .andExpect(jsonPath("$.data.versionLabel").value("v1"))
        .andExpect(jsonPath("$.data.inputSha256").value(task.inputSha256()))
        .andExpect(jsonPath("$.data.executionStatus").value("cancelled"))
        .andExpect(jsonPath("$.data.skipReason").value(nullValue()))
        .andExpect(jsonPath("$.data.analysisCoverage").value("unknown"))
        .andExpect(jsonPath("$.data.freshness").value("unknown"))
        .andExpect(jsonPath("$.data.reportAvailable").value(false))
        .andExpect(jsonPath("$.data.summary").value(nullValue()))
        .andExpect(jsonPath("$.data.error").value(nullValue()))
        .andExpect(jsonPath("$.data.startedAt").value(nullValue()))
        .andExpect(jsonPath("$.data.finishedAt").isNotEmpty());

    assertCancelledInDb(task);

    // SQS에 남은 메시지로 워커가 접근하면 기존처럼 409 TASK_CANCELLED로 거절된다.
    mvc.perform(get(workerBase(task) + "/file").header("Authorization", "Bearer " + WORKER_TOKEN))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("TASK_CANCELLED"));

    // 회수기 만료 조건으로 과거 시각을 돌려도 취소된 실행은 재발행하지 않는다.
    queue.reset();
    jdbc.sql(
            "UPDATE workflow_hub.analysis_jobs SET updated_at = clock_timestamp() - interval '20 minutes' WHERE id = :id")
        .param("id", task.taskId())
        .update();
    jdbc.sql(
            """
            UPDATE workflow_hub.analysis_job_attempts
            SET created_at = clock_timestamp() - interval '20 minutes',
                dispatch_attempted_at = clock_timestamp() - interval '10 minutes',
                dispatched_at = NULL
            WHERE id = :id
            """)
        .param("id", task.attemptId())
        .update();
    leaseRecovery.recoverExpired();
    assertThat(queue.messages()).isEmpty();
    assertThat(statusOf("scan_runs", "execution_status", task.scanRunId())).isEqualTo("cancelled");

    // 진행 중 1건 제약이 즉시 풀려 같은 버전에 새 검사를 요청할 수 있다.
    MvcResult rescan =
        mvc.perform(post(scansUrl(target)).with(user(OWNER)))
            .andExpect(status().isAccepted())
            .andExpect(jsonPath("$.data.executionStatus").value("queued"))
            .andReturn();
    assertThat(
            (String) JsonPath.read(rescan.getResponse().getContentAsString(), "$.data.scanRunId"))
        .isNotEqualTo(task.scanRunId().toString());
    assertThat(queue.messages()).hasSize(1);
  }

  @Test
  void cancelsRunningScanAndRejectsSubsequentWorkerHeartbeatAndResultSubmission() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-cancel-running");
    ScanTaskMessage task = requestScan(target);
    startScan(task);

    mvc.perform(post(cancelUrl(target, task.scanRunId())).with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.executionStatus").value("cancelled"))
        .andExpect(jsonPath("$.data.startedAt").isNotEmpty())
        .andExpect(jsonPath("$.data.finishedAt").isNotEmpty());

    assertCancelledInDb(task);

    mvc.perform(
            post(workerBase(task) + "/heartbeat").header("Authorization", "Bearer " + WORKER_TOKEN))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("TASK_CANCELLED"));

    byte[] completed = completedResultBody(task);
    mvc.perform(
            put(workerBase(task) + "/result")
                .header("Authorization", "Bearer " + WORKER_TOKEN)
                .header("Idempotency-Key", sha256(completed))
                .contentType(MediaType.APPLICATION_JSON)
                .content(completed))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("TASK_CANCELLED"));

    queue.reset();
    leaseRecovery.recoverExpired();
    assertThat(queue.messages()).isEmpty();
    mvc.perform(post(scansUrl(target)).with(user(OWNER))).andExpect(status().isAccepted());
  }

  @Test
  void cancellingAlreadyCancelledScanIsIdempotentAndLeavesTimestampsUntouched() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-cancel-twice");
    ScanTaskMessage task = requestScan(target);

    MvcResult first =
        mvc.perform(post(cancelUrl(target, task.scanRunId())).with(user(OWNER)))
            .andExpect(status().isOk())
            .andReturn();
    OffsetDateTime scanFinished = timeOf("scan_runs", "finished_at", task.scanRunId());
    OffsetDateTime jobUpdated = timeOf("analysis_jobs", "updated_at", task.taskId());
    OffsetDateTime attemptFinished =
        timeOf("analysis_job_attempts", "finished_at", task.attemptId());

    MvcResult second =
        mvc.perform(post(cancelUrl(target, task.scanRunId())).with(user(OWNER)))
            .andExpect(status().isOk())
            .andReturn();

    assertThat(second.getResponse().getContentAsString())
        .isEqualTo(first.getResponse().getContentAsString());
    assertThat(timeOf("scan_runs", "finished_at", task.scanRunId())).isEqualTo(scanFinished);
    assertThat(timeOf("analysis_jobs", "updated_at", task.taskId())).isEqualTo(jobUpdated);
    assertThat(timeOf("analysis_job_attempts", "finished_at", task.attemptId()))
        .isEqualTo(attemptFinished);
  }

  @Test
  void rejectsCancellationOfAllNonCancelledTerminalStates() throws Exception {
    UploadedVersion completedTarget = uploadWorkflow(OWNER, "k-term-completed");
    ScanTaskMessage completedTask = requestScan(completedTarget);
    startScan(completedTask);
    submitResult(completedTask, completedResultBody(completedTask));
    assertNotCancellable(completedTarget, completedTask.scanRunId(), "completed");

    UploadedVersion failedTarget = uploadWorkflow(OWNER, "k-term-failed");
    ScanTaskMessage failedTask = requestScan(failedTarget);
    startScan(failedTask);
    submitResult(failedTask, failureResultBody(failedTask, "failed", "invalid_workflow"));
    assertNotCancellable(failedTarget, failedTask.scanRunId(), "failed");

    UploadedVersion timedOutTarget = uploadWorkflow(OWNER, "k-term-timeout");
    ScanTaskMessage timedOutTask = requestScan(timedOutTarget);
    startScan(timedOutTask);
    submitResult(timedOutTask, failureResultBody(timedOutTask, "timed_out", "assessment_timeout"));
    assertNotCancellable(timedOutTarget, timedOutTask.scanRunId(), "timed_out");

    // skipped는 자동 검사에서 파일 크기 초과로 생성되며 analysis_jobs 행이 없다.
    UploadedVersion skippedTarget = uploadOversizeWorkflow(OWNER, "k-term-skipped");
    UUID skippedRunId =
        jdbc.sql("SELECT id FROM workflow_hub.scan_runs WHERE workflow_version_id = :v")
            .param("v", UUID.fromString(skippedTarget.versionId()))
            .query(UUID.class)
            .single();
    assertNotCancellable(skippedTarget, skippedRunId, "skipped");
  }

  @Test
  void enforcesAuthenticationOwnershipDeletionAndUuidValidation() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-auth-1");
    UploadedVersion otherWorkflow = uploadWorkflow(OWNER, "k-auth-2");
    ScanTaskMessage task = requestScan(target);
    String url = cancelUrl(target, task.scanRunId());

    mvc.perform(post(url))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    mvc.perform(post(url).header("Authorization", "Bearer " + WORKER_TOKEN))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));

    // 타인 소유·다른 버전·없는 ID·잘못된 UUID 모두 404
    mvc.perform(post(url).with(user(OTHER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("SCAN_RUN_NOT_FOUND"));
    assertThat(statusOf("scan_runs", "execution_status", task.scanRunId())).isEqualTo("queued");

    for (String badPath :
        new String[] {
          cancelUrl(otherWorkflow, task.scanRunId()),
          cancelUrl(target, UUID.randomUUID()),
          "/api/workflows/bad-uuid/versions/"
              + target.versionId()
              + "/scans/"
              + task.scanRunId()
              + "/cancel",
          "/api/workflows/"
              + target.workflowId()
              + "/versions/bad-uuid/scans/"
              + task.scanRunId()
              + "/cancel",
          "/api/workflows/"
              + target.workflowId()
              + "/versions/"
              + target.versionId()
              + "/scans/bad-uuid/cancel"
        }) {
      mvc.perform(post(badPath).with(user(OWNER)))
          .andExpect(status().isNotFound())
          .andExpect(jsonPath("$.code").value("SCAN_RUN_NOT_FOUND"));
    }

    deleteVersion(target);
    mvc.perform(post(url).with(user(OWNER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("SCAN_RUN_NOT_FOUND"));
  }

  @Test
  void distinguishesConcurrentManualCancelFromDeletionDuringFirstDispatch() throws Exception {
    // 1. SQS 발행 성공 중 소유자가 수동 취소 -> 살아 있는 버전이므로 404가 아니라 202(cancelled)
    UploadedVersion sentTarget = uploadWorkflow(OWNER, "k-dispatch-sent");
    queue.beforeEnqueue = () -> cancelLatestScanFor(sentTarget);
    mvc.perform(post(scansUrl(sentTarget)).with(user(OWNER)))
        .andExpect(status().isAccepted())
        .andExpect(jsonPath("$.data.executionStatus").value("cancelled"));

    // 2. SQS 발행 결과 불명(UNKNOWN) 중 소유자가 수동 취소 -> 202(cancelled)
    queue.reset();
    UploadedVersion unknownTarget = uploadWorkflow(OWNER, "k-dispatch-unknown");
    queue.failEnqueue = true;
    queue.beforeEnqueue = () -> cancelLatestScanFor(unknownTarget);
    mvc.perform(post(scansUrl(unknownTarget)).with(user(OWNER)))
        .andExpect(status().isAccepted())
        .andExpect(jsonPath("$.data.executionStatus").value("cancelled"));

    // 3. SQS 확정 거부(REJECTED) 중 소유자가 수동 취소 -> 진행 중·후속 동일 키 재전송 모두 202(cancelled), 키 유지
    queue.reset();
    UploadedVersion rejectedTarget = uploadWorkflow(OWNER, "k-dispatch-rejected");
    queue.rejectEnqueue = true;
    queue.beforeEnqueue =
        () -> {
          cancelLatestScanFor(rejectedTarget);
          try {
            mvc.perform(
                    post(scansUrl(rejectedTarget))
                        .with(user(OWNER))
                        .header("Idempotency-Key", "req-cancel-rejected"))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.data.executionStatus").value("cancelled"));
          } catch (Exception e) {
            throw new RuntimeException(e);
          }
        };
    MvcResult rejectedRes =
        mvc.perform(
                post(scansUrl(rejectedTarget))
                    .with(user(OWNER))
                    .header("Idempotency-Key", "req-cancel-rejected"))
            .andExpect(status().isAccepted())
            .andExpect(jsonPath("$.data.executionStatus").value("cancelled"))
            .andReturn();
    UUID rejectedRunId =
        UUID.fromString(
            JsonPath.read(rejectedRes.getResponse().getContentAsString(), "$.data.scanRunId"));
    assertThat(statusOf("scan_runs", "execution_status", rejectedRunId)).isEqualTo("cancelled");
    mvc.perform(
            post(scansUrl(rejectedTarget))
                .with(user(OWNER))
                .header("Idempotency-Key", "req-cancel-rejected"))
        .andExpect(status().isAccepted())
        .andExpect(jsonPath("$.data.scanRunId").value(rejectedRunId.toString()))
        .andExpect(jsonPath("$.data.executionStatus").value("cancelled"));

    // 4. SQS 확정 거부(REJECTED) 중 버전이 삭제되면 기존과 같게 404 WORKFLOW_VERSION_NOT_FOUND
    queue.reset();
    UploadedVersion deletedTarget = uploadWorkflow(OWNER, "k-dispatch-deleted");
    queue.rejectEnqueue = true;
    queue.beforeEnqueue = () -> deleteVersion(deletedTarget);
    mvc.perform(post(scansUrl(deletedTarget)).with(user(OWNER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("WORKFLOW_VERSION_NOT_FOUND"));
  }

  @Test
  void concurrentCancelAndResultSubmissionResolveWithoutDeadlock() throws Exception {
    ExecutorService pool = Executors.newFixedThreadPool(2);
    try {
      for (int round = 0; round < 6; round++) {
        UploadedVersion target = uploadWorkflow(OWNER, "k-race-" + round);
        ScanTaskMessage task = requestScan(target);
        startScan(task);
        byte[] resultBody = completedResultBody(task);
        String bodyHash = sha256(resultBody);
        CyclicBarrier barrier = new CyclicBarrier(2);

        Future<MvcResult> cancelFuture =
            pool.submit(
                () -> {
                  barrier.await(10, TimeUnit.SECONDS);
                  return mvc.perform(post(cancelUrl(target, task.scanRunId())).with(user(OWNER)))
                      .andReturn();
                });
        Future<MvcResult> submitFuture =
            pool.submit(
                () -> {
                  barrier.await(10, TimeUnit.SECONDS);
                  return mvc.perform(
                          put(workerBase(task) + "/result")
                              .header("Authorization", "Bearer " + WORKER_TOKEN)
                              .header("Idempotency-Key", bodyHash)
                              .contentType(MediaType.APPLICATION_JSON)
                              .content(resultBody))
                      .andReturn();
                });

        MvcResult cancelRes = cancelFuture.get(15, TimeUnit.SECONDS);
        MvcResult submitRes = submitFuture.get(15, TimeUnit.SECONDS);
        if (cancelRes.getResponse().getStatus() == 200) {
          assertThat(submitRes.getResponse().getStatus()).isEqualTo(409);
          assertThat((String) JsonPath.read(submitRes.getResponse().getContentAsString(), "$.code"))
              .isEqualTo("TASK_CANCELLED");
          assertCancelledInDb(task);
        } else {
          assertThat(cancelRes.getResponse().getStatus()).isEqualTo(409);
          assertThat((String) JsonPath.read(cancelRes.getResponse().getContentAsString(), "$.code"))
              .isEqualTo("SCAN_NOT_CANCELLABLE");
          assertThat(submitRes.getResponse().getStatus()).isEqualTo(201);
          assertThat(statusOf("scan_runs", "execution_status", task.scanRunId()))
              .isEqualTo("completed");
          assertThat(statusOf("analysis_jobs", "status", task.taskId())).isEqualTo("completed");
          assertThat(statusOf("analysis_job_attempts", "status", task.attemptId()))
              .isEqualTo("accepted");
        }
      }
    } finally {
      pool.shutdownNow();
      pool.awaitTermination(5, TimeUnit.SECONDS);
    }
  }

  @Test
  void lockContentionWithResultCommitCancelCommitAndVersionDeletionResolvesDeterministically()
      throws Exception {
    // 1. 완료 커밋 뒤 대기하던 취소 -> 409 SCAN_NOT_CANCELLABLE
    UploadedVersion t1 = uploadWorkflow(OWNER, "k-lock-completed");
    ScanTaskMessage task1 = requestScan(t1);
    startScan(task1);
    MvcResult cancelAfterComplete =
        whileJobLocked(
            task1.taskId(),
            () -> {
              jdbc.sql(
                      "UPDATE workflow_hub.scan_runs SET execution_status = 'completed', analysis_coverage = 'checked', finished_at = clock_timestamp() WHERE id = :id")
                  .param("id", task1.scanRunId())
                  .update();
              jdbc.sql(
                      "UPDATE workflow_hub.analysis_jobs SET status = 'completed', lease_expires_at = NULL, updated_at = clock_timestamp() WHERE id = :id")
                  .param("id", task1.taskId())
                  .update();
              jdbc.sql(
                      "UPDATE workflow_hub.analysis_job_attempts SET status = 'accepted', lease_expires_at = NULL, finished_at = clock_timestamp() WHERE id = :id")
                  .param("id", task1.attemptId())
                  .update();
            },
            () ->
                mvc.perform(post(cancelUrl(t1, task1.scanRunId())).with(user(OWNER))).andReturn());
    assertThat(cancelAfterComplete.getResponse().getStatus()).isEqualTo(409);
    assertThat(
            (String)
                JsonPath.read(cancelAfterComplete.getResponse().getContentAsString(), "$.code"))
        .isEqualTo("SCAN_NOT_CANCELLABLE");

    // 2. 취소 커밋 뒤 대기하던 결과 제출 -> 409 TASK_CANCELLED 및 선업로드 S3 객체 즉시 정리
    UploadedVersion t2 = uploadWorkflow(OWNER, "k-lock-cancelled");
    ScanTaskMessage task2 = requestScan(t2);
    startScan(task2);
    byte[] body2 = completedResultBody(task2);
    String hash2 = sha256(body2);
    int objectsBefore = store.objects().size();
    MvcResult submitAfterCancel =
        whileJobLocked(
            task2.taskId(),
            () -> markCancelledDirectly(task2),
            () ->
                mvc.perform(
                        put(workerBase(task2) + "/result")
                            .header("Authorization", "Bearer " + WORKER_TOKEN)
                            .header("Idempotency-Key", hash2)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(body2))
                    .andReturn());
    assertThat(submitAfterCancel.getResponse().getStatus()).isEqualTo(409);
    assertThat(
            (String) JsonPath.read(submitAfterCancel.getResponse().getContentAsString(), "$.code"))
        .isEqualTo("TASK_CANCELLED");
    assertThat(store.objects()).hasSize(objectsBefore);

    // 3. 버전 삭제 커밋 뒤 대기하던 취소 -> 404 SCAN_RUN_NOT_FOUND
    UploadedVersion t3 = uploadWorkflow(OWNER, "k-lock-deleted");
    ScanTaskMessage task3 = requestScan(t3);
    MvcResult cancelAfterDelete =
        whileJobLocked(
            task3.taskId(),
            () -> {
              jdbc.sql(
                      "UPDATE workflow_hub.workflow_versions SET deleted_at = clock_timestamp(), delete_after = clock_timestamp() + interval '7 days' WHERE id = :id")
                  .param("id", UUID.fromString(t3.versionId()))
                  .update();
              markCancelledDirectly(task3);
            },
            () ->
                mvc.perform(post(cancelUrl(t3, task3.scanRunId())).with(user(OWNER))).andReturn());
    assertThat(cancelAfterDelete.getResponse().getStatus()).isEqualTo(404);
    assertThat(
            (String) JsonPath.read(cancelAfterDelete.getResponse().getContentAsString(), "$.code"))
        .isEqualTo("SCAN_RUN_NOT_FOUND");
  }

  @Test
  void multiVersionWorkflowIsolatesCrossVersionCancelVersionDeletionAndWorkflowDeletion()
      throws Exception {
    UploadedVersion v1 = uploadWorkflow(OWNER, "k-multi-v1");
    UploadedVersion v11 = registerMinorVersion(v1, "k-multi-v11", "v1.1");
    UploadedVersion v12 = registerMinorVersion(v11, "k-multi-v12", "v1.2");

    ScanTaskMessage scanV1 = requestScan(v1);
    ScanTaskMessage scanV11 = requestScan(v11);
    startScan(scanV11);
    ScanTaskMessage scanV12 = requestScan(v12);

    // 같은 워크플로의 다른 버전 경로로 scanRunId 취소 시 404
    mvc.perform(post(cancelUrl(v11, scanV1.scanRunId())).with(user(OWNER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("SCAN_RUN_NOT_FOUND"));
    assertThat(statusOf("scan_runs", "execution_status", scanV1.scanRunId())).isEqualTo("queued");

    // 단일 버전 삭제(cancelForVersion)는 해당 버전 검사만 취소한다.
    deleteVersion(v12);
    assertCancelledInDb(scanV12);
    assertThat(statusOf("scan_runs", "execution_status", scanV1.scanRunId())).isEqualTo("queued");
    assertThat(statusOf("scan_runs", "execution_status", scanV11.scanRunId())).isEqualTo("running");

    // 워크플로 삭제(cancelForWorkflow)는 남은 여러 버전의 진행 중 검사를 한꺼번에 취소한다.
    mvc.perform(delete("/api/workflows/{w}", v1.workflowId()).with(user(OWNER)))
        .andExpect(status().isOk());
    assertCancelledInDb(scanV1);
    assertCancelledInDb(scanV11);
  }

  // 도우미

  private void assertNotCancellable(UploadedVersion target, UUID scanRunId, String expectedStatus)
      throws Exception {
    assertThat(statusOf("scan_runs", "execution_status", scanRunId)).isEqualTo(expectedStatus);
    mvc.perform(post(cancelUrl(target, scanRunId)).with(user(OWNER)))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("SCAN_NOT_CANCELLABLE"));
    assertThat(statusOf("scan_runs", "execution_status", scanRunId)).isEqualTo(expectedStatus);
  }

  private void assertCancelledInDb(ScanTaskMessage task) {
    assertThat(statusOf("scan_runs", "execution_status", task.scanRunId())).isEqualTo("cancelled");
    assertThat(statusOf("analysis_jobs", "status", task.taskId())).isEqualTo("cancelled");
    assertThat(statusOf("analysis_job_attempts", "status", task.attemptId()))
        .isEqualTo("cancelled");
    assertThat(timeOf("analysis_jobs", "lease_expires_at", task.taskId())).isNull();
    assertThat(timeOf("analysis_job_attempts", "lease_expires_at", task.attemptId())).isNull();
    assertThat(timeOf("analysis_job_attempts", "finished_at", task.attemptId())).isNotNull();
  }

  private void markCancelledDirectly(ScanTaskMessage task) {
    jdbc.sql(
            "UPDATE workflow_hub.analysis_jobs SET status = 'cancelled', lease_expires_at = NULL, updated_at = clock_timestamp() WHERE id = :id")
        .param("id", task.taskId())
        .update();
    jdbc.sql(
            "UPDATE workflow_hub.analysis_job_attempts SET status = 'cancelled', lease_expires_at = NULL, finished_at = clock_timestamp() WHERE id = :id")
        .param("id", task.attemptId())
        .update();
    jdbc.sql(
            "UPDATE workflow_hub.scan_runs SET execution_status = 'cancelled', analysis_coverage = 'unknown', finished_at = clock_timestamp() WHERE id = :id")
        .param("id", task.scanRunId())
        .update();
  }

  private void deleteVersion(UploadedVersion target) {
    try {
      mvc.perform(
              delete("/api/workflows/{w}/versions/{v}", target.workflowId(), target.versionId())
                  .with(user(OWNER)))
          .andExpect(status().isOk());
    } catch (Exception e) {
      throw new RuntimeException(e);
    }
  }

  private void cancelLatestScanFor(UploadedVersion target) {
    UUID scanRunId =
        jdbc.sql(
                "SELECT id FROM workflow_hub.scan_runs WHERE workflow_version_id = :v ORDER BY created_at DESC, id DESC LIMIT 1")
            .param("v", UUID.fromString(target.versionId()))
            .query(UUID.class)
            .single();
    try {
      mvc.perform(post(cancelUrl(target, scanRunId)).with(user(OWNER))).andExpect(status().isOk());
    } catch (Exception e) {
      throw new RuntimeException(e);
    }
  }

  private MvcResult whileJobLocked(UUID taskId, Runnable whileLocked, Callable<MvcResult> request)
      throws Exception {
    CompletableFuture<Integer> lockHolderPid = new CompletableFuture<>();
    CountDownLatch release = new CountDownLatch(1);
    ExecutorService pool = Executors.newFixedThreadPool(2);
    try {
      Future<?> holder =
          pool.submit(
              () ->
                  transactions.executeWithoutResult(
                      status -> {
                        lockHolderPid.complete(
                            jdbc.sql(
                                    "SELECT pg_backend_pid() FROM workflow_hub.analysis_jobs WHERE id = :id FOR UPDATE")
                                .param("id", taskId)
                                .query(Integer.class)
                                .single());
                        awaitLatch(release);
                        whileLocked.run();
                      }));
      int blockingPid = lockHolderPid.get(10, TimeUnit.SECONDS);
      Future<MvcResult> response = pool.submit(request);
      awaitLockWaiter(blockingPid);
      release.countDown();
      holder.get(30, TimeUnit.SECONDS);
      return response.get(30, TimeUnit.SECONDS);
    } finally {
      release.countDown();
      pool.shutdownNow();
      pool.awaitTermination(5, TimeUnit.SECONDS);
    }
  }

  private void awaitLockWaiter(int blockingPid) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
    while (System.nanoTime() < deadline) {
      boolean waiting =
          Boolean.TRUE.equals(
              jdbc.sql(
                      """
                      SELECT EXISTS (
                          SELECT 1 FROM pg_stat_activity
                          WHERE datname = current_database()
                            AND wait_event_type = 'Lock'
                            AND :blockingPid = ANY (pg_blocking_pids(pid)))
                      """)
                  .param("blockingPid", blockingPid)
                  .query(Boolean.class)
                  .single());
      if (waiting) {
        return;
      }
      Thread.sleep(20);
    }
    throw new AssertionError("Timed out waiting for lock waiter blocked by pid " + blockingPid);
  }

  private static void awaitLatch(CountDownLatch latch) {
    try {
      if (!latch.await(10, TimeUnit.SECONDS)) {
        throw new AssertionError("Timed out waiting for latch");
      }
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new AssertionError(e);
    }
  }

  private UploadedVersion uploadWorkflow(String owner, String key) throws Exception {
    MvcResult result =
        mvc.perform(
                multipart("/api/workflows")
                    .file(
                        new MockMultipartFile(
                            "file",
                            "workflow.json",
                            MediaType.APPLICATION_JSON_VALUE,
                            WORKFLOW_BYTES))
                    .header("Idempotency-Key", key)
                    .with(user(owner)))
            .andExpect(status().isCreated())
            .andReturn();
    String json = result.getResponse().getContentAsString();
    UploadedVersion uploaded =
        new UploadedVersion(
            JsonPath.read(json, "$.data.workflowId"), JsonPath.read(json, "$.data.versionId"));
    AutoScanTestSupport.discardAutoScan(jdbc, queue, UUID.fromString(uploaded.versionId()));
    return uploaded;
  }

  private UploadedVersion uploadOversizeWorkflow(String owner, String key) throws Exception {
    byte[] bigBytes =
        ("""
        {"name":"Oversize","nodes":[{"id":"n1","name":"Start","type":"n8n-nodes-base.manualTrigger","parameters":{"note":"%s"}}],"connections":{}}
        """)
            .formatted("a".repeat(270_000))
            .getBytes(StandardCharsets.UTF_8);
    MvcResult result =
        mvc.perform(
                multipart("/api/workflows")
                    .file(
                        new MockMultipartFile(
                            "file", "big.json", MediaType.APPLICATION_JSON_VALUE, bigBytes))
                    .header("Idempotency-Key", key)
                    .with(user(owner)))
            .andExpect(status().isCreated())
            .andReturn();
    String json = result.getResponse().getContentAsString();
    return new UploadedVersion(
        JsonPath.read(json, "$.data.workflowId"), JsonPath.read(json, "$.data.versionId"));
  }

  private UploadedVersion registerMinorVersion(
      UploadedVersion base, String key, String expectedLabel) throws Exception {
    byte[] candidate =
        ("""
        {"name":"Target %s","nodes":[{"id":"n1","name":"Start","type":"n8n-nodes-base.manualTrigger","parameters":{}},{"id":"n2","name":"Step %s","type":"n8n-nodes-base.noOp","parameters":{}}],"connections":{}}
        """)
            .formatted(expectedLabel, expectedLabel)
            .getBytes(StandardCharsets.UTF_8);
    MvcResult compared =
        mvc.perform(
                multipart(
                        "/api/workflows/{w}/versions/{v}/comparisons",
                        base.workflowId(),
                        base.versionId())
                    .file(
                        new MockMultipartFile(
                            "file", "candidate.json", MediaType.APPLICATION_JSON_VALUE, candidate))
                    .with(user(OWNER)))
            .andExpect(status().isOk())
            .andReturn();
    String comparisonId =
        JsonPath.read(compared.getResponse().getContentAsString(), "$.data.comparisonId");
    MvcResult registered =
        mvc.perform(
                post("/api/workflows/{w}/versions", base.workflowId())
                    .header("Idempotency-Key", key)
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(
                        "{\"comparisonId\":\"%s\",\"updateType\":\"MINOR\"}"
                            .formatted(comparisonId))
                    .with(user(OWNER)))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.data.versionLabel").value(expectedLabel))
            .andReturn();
    String json = registered.getResponse().getContentAsString();
    UploadedVersion version =
        new UploadedVersion(
            JsonPath.read(json, "$.data.workflowId"), JsonPath.read(json, "$.data.versionId"));
    AutoScanTestSupport.discardAutoScan(jdbc, queue, UUID.fromString(version.versionId()));
    return version;
  }

  private ScanTaskMessage requestScan(UploadedVersion target) throws Exception {
    int before = queue.messages().size();
    mvc.perform(post(scansUrl(target)).with(user(OWNER))).andExpect(status().isAccepted());
    assertThat(queue.messages()).hasSize(before + 1);
    return (ScanTaskMessage) queue.messages().getLast();
  }

  private void startScan(ScanTaskMessage task) throws Exception {
    mvc.perform(get(workerBase(task) + "/file").header("Authorization", "Bearer " + WORKER_TOKEN))
        .andExpect(status().isOk());
  }

  private void submitResult(ScanTaskMessage task, byte[] raw) throws Exception {
    mvc.perform(
            put(workerBase(task) + "/result")
                .header("Authorization", "Bearer " + WORKER_TOKEN)
                .header("Idempotency-Key", sha256(raw))
                .contentType(MediaType.APPLICATION_JSON)
                .content(raw))
        .andExpect(status().isCreated());
  }

  private static byte[] completedResultBody(ScanTaskMessage task) {
    String h = task.inputSha256();
    return """
        {"contractVersion":"1.0.0","taskId":"%s","attemptId":"%s","scanRunId":"%s","workflowVersionId":"%s","inputSha256":"%s","versions":{"contractVersion":"1.0.0","inspectionVersion":"1.1.0","assessmentVersion":"1.0.0","engineVersion":"0.10.0","rulesVersion":"0.10.0","adapterVersion":"n8n@2.48.7/workflow-json@1"},"outcome":"completed","inspection":{"inspectionVersion":"1.1.0","inputSha256":"%s","assessment":{"assessmentVersion":"1.0.0","engineVersion":"0.10.0","inputSha256":"%s","execution":"not_run","status":"analyzed","decision":"allow"},"serviceReport":{"serviceReportVersion":"1.1.0","inputSha256":"%s","executionStatus":"completed","analysisStatus":"complete","headline":"지원 범위의 검사 결과와 사용 조건을 확인하세요","counts":{"findings":0,"observations":0,"analysisGaps":0,"environmentChecks":1,"scopeNotes":0},"serviceScope":{"highRiskFindingCount":0,"sinkReachableGapCount":0,"isolatedGapCount":0,"usageNoticeCount":1,"excludedScopeNoticeCount":0,"securityReviewRequired":false},"findings":[],"analysisGaps":[],"environmentChecks":[],"scopeNotes":[],"truncated":false},"llm":{"status":"unavailable","code":"disabled","inputSha256":"%s"}}}
        """
        .formatted(
            task.taskId(),
            task.attemptId(),
            task.scanRunId(),
            task.workflowVersionId(),
            h,
            h,
            h,
            h,
            h)
        .getBytes(StandardCharsets.UTF_8);
  }

  private static byte[] failureResultBody(ScanTaskMessage task, String outcome, String errorCode) {
    return """
        {"contractVersion":"1.0.0","taskId":"%s","attemptId":"%s","scanRunId":"%s","workflowVersionId":"%s","inputSha256":"%s","versions":{"contractVersion":"1.0.0","inspectionVersion":"1.1.0","assessmentVersion":"1.0.0","engineVersion":"0.10.0","rulesVersion":"0.10.0","adapterVersion":"n8n@2.48.7/workflow-json@1"},"outcome":"%s","error":{"code":"%s","retryable":false}}
        """
        .formatted(
            task.taskId(),
            task.attemptId(),
            task.scanRunId(),
            task.workflowVersionId(),
            task.inputSha256(),
            outcome,
            errorCode)
        .getBytes(StandardCharsets.UTF_8);
  }

  private String statusOf(String table, String column, UUID id) {
    return jdbc.sql("SELECT " + column + " FROM workflow_hub." + table + " WHERE id = :id")
        .param("id", id)
        .query(String.class)
        .single();
  }

  private OffsetDateTime timeOf(String table, String column, UUID id) {
    return jdbc.sql("SELECT " + column + " FROM workflow_hub." + table + " WHERE id = :id")
        .param("id", id)
        .query((rs, i) -> rs.getObject(1, OffsetDateTime.class))
        .optional()
        .orElse(null);
  }

  private static String scansUrl(UploadedVersion v) {
    return "/api/workflows/" + v.workflowId() + "/versions/" + v.versionId() + "/scans";
  }

  private static String cancelUrl(UploadedVersion v, UUID scanRunId) {
    return scansUrl(v) + "/" + scanRunId + "/cancel";
  }

  private static String workerBase(ScanTaskMessage task) {
    return "/internal/worker/v1/tasks/" + task.taskId() + "/attempts/" + task.attemptId();
  }

  private static RequestPostProcessor user(String subject) {
    return jwt().jwt(token -> token.subject(subject));
  }

  private static String sha256(byte[] bytes) throws Exception {
    return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
  }

  private record UploadedVersion(String workflowId, String versionId) {}
}
