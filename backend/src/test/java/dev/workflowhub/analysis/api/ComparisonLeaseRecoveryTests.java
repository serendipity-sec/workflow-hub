package dev.workflowhub.analysis.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import dev.workflowhub.PostgresTestConfiguration;
import dev.workflowhub.analysis.api.ComparisonTestSupport.Seeded;
import dev.workflowhub.analysis.api.ComparisonTestSupport.SeededScan;
import dev.workflowhub.analysis.queue.ComparisonTaskMessage;
import dev.workflowhub.analysis.queue.InMemoryScanTaskQueue;
import dev.workflowhub.analysis.service.ComparisonLeaseRecovery;
import dev.workflowhub.analysis.service.ScanLeaseRecovery;
import dev.workflowhub.workflow.storage.InMemoryWorkflowObjectStore;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import tools.jackson.databind.json.JsonMapper;

/** assessment 비교의 임대 만료·미수신·미확인 발행 회수 테스트(#63). 시간은 SQL로 타임스탬프를 당겨 흉내 낸다. */
@SpringBootTest
@AutoConfigureMockMvc
@Import({PostgresTestConfiguration.class, ScanApiTests.TestDoublesConfiguration.class})
class ComparisonLeaseRecoveryTests {
  private static final String OWNER = "comparison-recovery-owner";
  private static final String TOKEN = ComparisonTestSupport.WORKER_TOKEN;

  @Autowired MockMvc mvc;
  @Autowired JdbcClient jdbc;
  @Autowired InMemoryWorkflowObjectStore store;
  @Autowired InMemoryScanTaskQueue queue;
  @Autowired JsonMapper mapper;
  @Autowired ComparisonLeaseRecovery recovery;
  @Autowired ScanLeaseRecovery scanRecovery;

  ComparisonTestSupport support;

  @BeforeEach
  void reset() {
    support = new ComparisonTestSupport(jdbc, store, mapper);
    support.cleanUp();
    store.reset();
    queue.reset();
  }

  @AfterEach
  void cleanUp() {
    support.cleanUp();
  }

  @Test
  void expiredRunningLeaseQueuesANewAttemptAndSendsItsMessage() throws Exception {
    Seeded s = support.seedPair(OWNER);
    ComparisonTaskMessage first = createRun(s);
    startRun(first);

    // 임대가 남아 있는 동안은 건드리지 않는다
    recovery.recoverExpired();
    assertThat(queue.comparisonMessages()).hasSize(1);
    assertThat(runStatus(first.taskId())).isEqualTo("running");

    expireLease(first.taskId());
    recovery.recoverExpired();

    assertThat(runStatus(first.taskId())).isEqualTo("queued");
    assertThat(attemptStatus(first.attemptId())).isEqualTo("expired");
    UUID currentAttempt = currentAttempt(first.taskId());
    assertThat(currentAttempt).isNotEqualTo(first.attemptId());
    assertThat(
            jdbc.sql(
                    """
                    SELECT attempt_number = 2 AND lease_expires_at IS NULL
                    FROM workflow_hub.assessment_comparison_runs WHERE id = :id
                    """)
                .param("id", first.taskId())
                .query(Boolean.class)
                .single())
        .isTrue();
    assertThat(attemptStatus(currentAttempt)).isEqualTo("queued");
    assertThat(dispatched(currentAttempt)).isTrue();

    // 새 시도의 메시지는 최초 메시지와 같은 입력을 가리키고 시도 번호만 올라간다
    assertThat(queue.comparisonMessages()).hasSize(2);
    ComparisonTaskMessage retry = queue.lastComparisonMessage();
    assertThat(retry.attemptId()).isEqualTo(currentAttempt);
    assertThat(retry.attemptNumber()).isEqualTo(2);
    assertThat(retry.maxAttempts()).isEqualTo(first.maxAttempts());
    assertThat(retry.taskId()).isEqualTo(first.taskId());
    assertThat(retry.taskKind()).isEqualTo("assessment_comparison");
    assertThat(retry.contractVersion()).isEqualTo(first.contractVersion());
    assertThat(retry.baseScanRunId()).isEqualTo(first.baseScanRunId());
    assertThat(retry.targetScanRunId()).isEqualTo(first.targetScanRunId());
    assertThat(retry.baseInputSha256()).isEqualTo(s.baseScan().inputSha256());
    assertThat(retry.targetInputSha256()).isEqualTo(s.targetScan().inputSha256());

    // 만료된 시도는 더 이상 쓸 수 없고, 새 시도는 시작할 수 있다
    worker(get(workerUrl(first) + "/assessments/after"))
        .andExpect(status().isGone())
        .andExpect(jsonPath("$.code").value("ATTEMPT_EXPIRED"));
    startRun(retry);
    assertThat(runStatus(first.taskId())).isEqualTo("running");
  }

  @Test
  void exhaustedAttemptsEndAsTimedOutWithTheLeaseExpiredError() throws Exception {
    Seeded s = support.seedPair(OWNER);
    ComparisonTaskMessage message = createRun(s);
    int maxAttempts = message.maxAttempts();
    for (int attempt = 1; attempt < maxAttempts; attempt++) {
      startRun(message);
      expireLease(message.taskId());
      recovery.recoverExpired();
      assertThat(runStatus(message.taskId())).isEqualTo("queued");
      message = queue.lastComparisonMessage();
      assertThat(message.attemptNumber()).isEqualTo(attempt + 1);
    }
    startRun(message);
    expireLease(message.taskId());
    int sent = queue.comparisonMessages().size();

    recovery.recoverExpired();

    assertThat(queue.comparisonMessages()).hasSize(sent);
    assertTimedOut(message, "lease_expired");
    assertThat(attemptStatus(message.attemptId())).isEqualTo("expired");
    // 더 이상 회수 대상이 아니다
    recovery.recoverExpired();
    assertThat(queue.comparisonMessages()).hasSize(sent);
  }

  @Test
  void staleQueuedRunsMoveToTheNextAttemptThenTimeOutWithQueueTimeout() throws Exception {
    Seeded s = support.seedPair(OWNER);
    ComparisonTaskMessage message = createRun(s);

    // 발행은 확인됐지만 run.updated_at만 오래된 경우, 발행 시각부터 제한 시간을 세므로 만료하지 않는다.
    jdbc.sql(
            "UPDATE workflow_hub.assessment_comparison_runs SET updated_at = clock_timestamp() - interval '10 minutes'")
        .update();
    recovery.recoverExpired();
    assertThat(currentAttempt(message.taskId())).isEqualTo(message.attemptId());
    assertThat(queue.comparisonMessages()).hasSize(1);

    for (int attempt = 1; attempt < message.maxAttempts(); attempt++) {
      backdateConfirmedQueued(message);
      recovery.recoverExpired();
      assertThat(attemptStatus(message.attemptId())).isEqualTo("expired");
      assertThat(runStatus(message.taskId())).isEqualTo("queued");
      message = queue.lastComparisonMessage();
      assertThat(message.attemptNumber()).isEqualTo(attempt + 1);
      assertThat(currentAttempt(message.taskId())).isEqualTo(message.attemptId());
    }
    int sent = queue.comparisonMessages().size();

    backdateConfirmedQueued(message);
    recovery.recoverExpired();

    assertThat(queue.comparisonMessages()).hasSize(sent);
    assertTimedOut(message, "queue_timeout");
  }

  @Test
  void unconfirmedQueuedAttemptIsResentWithTheSameAttemptIdAfterTheRetryDelay() throws Exception {
    Seeded s = support.seedPair(OWNER);
    // 결과를 알 수 없는 발행 실패: 실행은 보존되고 시도는 발행 미확인으로 남는다
    queue.failEnqueue = true;
    UUID runId = requestRun(s).taskId();
    queue.failEnqueue = false;
    UUID attempt1 = currentAttempt(runId);
    assertThat(dispatched(attempt1)).isFalse();
    assertThat(queue.comparisonMessages()).isEmpty();

    // 재발행 간격 전에는 보내지 않는다
    recovery.recoverExpired();
    assertThat(queue.comparisonMessages()).isEmpty();

    backdateDispatchAttempt(attempt1);
    recovery.recoverExpired();
    assertThat(queue.comparisonMessages()).hasSize(1);
    ComparisonTaskMessage resent = queue.lastComparisonMessage();
    assertThat(resent.attemptId()).isEqualTo(attempt1);
    assertThat(resent.attemptNumber()).isEqualTo(1);
    assertThat(resent.taskId()).isEqualTo(runId);
    assertThat(resent.baseInputSha256()).isEqualTo(s.baseScan().inputSha256());
    assertThat(resent.targetInputSha256()).isEqualTo(s.targetScan().inputSha256());
    assertThat(dispatched(attempt1)).isTrue();
    assertThat(currentAttempt(runId)).isEqualTo(attempt1);
    assertThat(runStatus(runId)).isEqualTo("queued");

    // 확인된 뒤에는 다시 보내지 않는다
    recovery.recoverExpired();
    assertThat(queue.comparisonMessages()).hasSize(1);
  }

  @Test
  void queuedTimeoutResendsAnUnconfirmedAttemptOnceBeforeConsumingAnAttempt() throws Exception {
    Seeded s = support.seedPair(OWNER);
    queue.failEnqueue = true;
    UUID runId = requestRun(s).taskId();
    queue.failEnqueue = false;
    UUID attempt1 = currentAttempt(runId);

    // 회수 주기 때문에 재발행 구간을 건너뛰어 미수신 제한 시간까지 지난 상태를 만든다.
    jdbc.sql(
            "UPDATE workflow_hub.assessment_comparison_runs SET updated_at = clock_timestamp() - interval '10 minutes'")
        .update();
    backdateDispatchAttempt(attempt1);

    // 시도를 만료하지 않고 같은 attemptId를 먼저 다시 보낸다.
    recovery.recoverExpired();
    assertThat(queue.comparisonMessages()).hasSize(1);
    assertThat(queue.lastComparisonMessage().attemptId()).isEqualTo(attempt1);
    assertThat(queue.lastComparisonMessage().attemptNumber()).isEqualTo(1);
    assertThat(currentAttempt(runId)).isEqualTo(attempt1);

    // 재발행 직후에는 만료하지 않고, 발행 시각부터 미수신 제한 시간이 지나야 다음 시도로 넘긴다.
    recovery.recoverExpired();
    assertThat(queue.comparisonMessages()).hasSize(1);
    jdbc.sql(
            "UPDATE workflow_hub.assessment_comparison_attempts SET dispatched_at = clock_timestamp() - interval '10 minutes' WHERE id = :id")
        .param("id", attempt1)
        .update();
    recovery.recoverExpired();
    assertThat(queue.comparisonMessages()).hasSize(2);
    assertThat(queue.lastComparisonMessage().attemptNumber()).isEqualTo(2);
    assertThat(attemptStatus(attempt1)).isEqualTo("expired");
  }

  @Test
  void aFailedResendKeepsTheSameAttemptForTheNextRecoveryRun() throws Exception {
    Seeded s = support.seedPair(OWNER);
    queue.failEnqueue = true;
    UUID runId = requestRun(s).taskId();
    UUID attempt1 = currentAttempt(runId);

    backdateDispatchAttempt(attempt1);
    recovery.recoverExpired();

    // 재발행도 실패하면 시도는 그대로 두고 다음 회수에서 다시 시도한다
    assertThat(queue.comparisonMessages()).isEmpty();
    assertThat(dispatched(attempt1)).isFalse();
    assertThat(currentAttempt(runId)).isEqualTo(attempt1);
    assertThat(runStatus(runId)).isEqualTo("queued");

    queue.failEnqueue = false;
    backdateDispatchAttempt(attempt1);
    recovery.recoverExpired();
    assertThat(queue.lastComparisonMessage().attemptId()).isEqualTo(attempt1);
    assertThat(dispatched(attempt1)).isTrue();
  }

  @Test
  void recoveryCancelsRunsWhoseVersionWasDeletedWithoutResendingThem() throws Exception {
    Seeded s = support.seedPair(OWNER);
    ComparisonTaskMessage message = createRun(s);
    startRun(message);
    // 삭제 이벤트를 거치지 않고 삭제 표시만 남은 경합 상황을 흉내 낸다.
    jdbc.sql(
            "UPDATE workflow_hub.workflow_versions SET deleted_at = clock_timestamp(), delete_after = clock_timestamp() + interval '1 day' WHERE id = :id")
        .param("id", s.targetVersionId())
        .update();
    expireLease(message.taskId());

    recovery.recoverExpired();

    assertThat(runStatus(message.taskId())).isEqualTo("cancelled");
    assertThat(attemptStatus(message.attemptId())).isEqualTo("cancelled");
    assertThat(queue.comparisonMessages()).hasSize(1);
  }

  @Test
  void comparisonRecoveryAndScanRecoveryDoNotTouchEachOthersTasks() throws Exception {
    Seeded s = support.seedPair(OWNER);
    ComparisonTaskMessage message = createRun(s);
    startRun(message);
    expireLease(message.taskId());
    UUID scanJobId = expiredRunningScanJob(s);

    // 비교 회수는 비교만 회수한다
    recovery.recoverExpired();
    assertThat(runStatus(message.taskId())).isEqualTo("queued");
    assertThat(queue.comparisonMessages()).hasSize(2);
    assertThat(queue.messages()).isEmpty();
    assertThat(scanJobStatus(scanJobId)).isEqualTo("running");

    // 검사 회수는 검사만 회수한다. 비교는 확인된 미수신 상태로 만료돼도 건드리지 않는다.
    ComparisonTaskMessage retry = queue.lastComparisonMessage();
    backdateConfirmedQueued(retry);
    scanRecovery.recoverExpired();
    assertThat(scanJobStatus(scanJobId)).isEqualTo("queued");
    assertThat(queue.messages()).hasSize(1);
    assertThat(queue.comparisonMessages()).hasSize(2);
    assertThat(currentAttempt(message.taskId())).isEqualTo(retry.attemptId());
    assertThat(attemptStatus(retry.attemptId())).isEqualTo("queued");
    assertThat(runStatus(message.taskId())).isEqualTo("queued");
  }

  // 도우미

  private ComparisonTaskMessage createRun(Seeded s) throws Exception {
    requestRun(s);
    return queue.lastComparisonMessage();
  }

  /** 실행을 요청하고 실행 ID를 담은 첫 시도 정보를 돌려준다. 발행이 실패해 메시지가 없을 수도 있어 DB에서 읽는다. */
  private RunRef requestRun(Seeded s) throws Exception {
    MvcResult result =
        mvc.perform(
                post("/api/workflows/{w}/assessment-comparisons", s.workflowId())
                    .with(user())
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(
                        "{\"baseVersionId\":\""
                            + s.baseVersionId()
                            + "\",\"targetVersionId\":\""
                            + s.targetVersionId()
                            + "\"}"))
            .andExpect(status().isAccepted())
            .andReturn();
    return new RunRef(
        UUID.fromString(
            JsonPath.read(result.getResponse().getContentAsString(), "$.data.comparisonRunId")));
  }

  private record RunRef(UUID taskId) {}

  private void startRun(ComparisonTaskMessage message) throws Exception {
    worker(get(workerUrl(message) + "/assessments/before")).andExpect(status().isOk());
  }

  private ResultActions worker(MockHttpServletRequestBuilder builder) throws Exception {
    return mvc.perform(builder.header("Authorization", "Bearer " + TOKEN));
  }

  private static String workerUrl(ComparisonTaskMessage message) {
    return "/internal/worker/v1/comparison-tasks/"
        + message.taskId()
        + "/attempts/"
        + message.attemptId();
  }

  private static RequestPostProcessor user() {
    return jwt().jwt(token -> token.subject(OWNER));
  }

  private void expireLease(UUID runId) {
    jdbc.sql(
            "UPDATE workflow_hub.assessment_comparison_runs SET lease_expires_at = clock_timestamp() - interval '5 seconds' WHERE id = :id")
        .param("id", runId)
        .update();
    jdbc.sql(
            "UPDATE workflow_hub.assessment_comparison_attempts SET lease_expires_at = clock_timestamp() - interval '5 seconds' WHERE id = :id")
        .param("id", currentAttempt(runId))
        .update();
  }

  /** 발행이 확인된 queued 시도의 발행 시각과 실행 갱신 시각을 미수신 제한 시간보다 오래전으로 당긴다. */
  private void backdateConfirmedQueued(ComparisonTaskMessage message) {
    jdbc.sql(
            "UPDATE workflow_hub.assessment_comparison_runs SET updated_at = clock_timestamp() - interval '10 minutes' WHERE id = :id")
        .param("id", message.taskId())
        .update();
    jdbc.sql(
            "UPDATE workflow_hub.assessment_comparison_attempts SET dispatched_at = clock_timestamp() - interval '10 minutes' WHERE id = :id")
        .param("id", message.attemptId())
        .update();
  }

  private void backdateDispatchAttempt(UUID attemptId) {
    jdbc.sql(
            "UPDATE workflow_hub.assessment_comparison_attempts SET dispatch_attempted_at = clock_timestamp() - interval '10 minutes' WHERE id = :id")
        .param("id", attemptId)
        .update();
  }

  private void assertTimedOut(ComparisonTaskMessage message, String errorCode) {
    assertThat(runStatus(message.taskId())).isEqualTo("timed_out");
    assertThat(
            jdbc.sql(
                    """
                    SELECT error_code = :code AND error_message IS NOT NULL
                           AND error_retryable = false
                           AND finished_at IS NOT NULL AND lease_expires_at IS NULL
                    FROM workflow_hub.assessment_comparison_runs WHERE id = :id
                    """)
                .param("code", errorCode)
                .param("id", message.taskId())
                .query(Boolean.class)
                .single())
        .isTrue();
  }

  /** 비교와 무관한 임대 만료 running 보안 검사 작업을 직접 만든다. */
  private UUID expiredRunningScanJob(Seeded s) {
    UUID versionId = support.version(s.workflowId(), "scan-only");
    SeededScan scan = support.scan(s.workflowId(), versionId, "running", support.fixtureLikeScan());
    UUID jobId = UUID.randomUUID();
    UUID attemptId = UUID.randomUUID();
    jdbc.sql(
            """
            INSERT INTO workflow_hub.analysis_jobs (
                id, scan_run_id, workflow_version_id, input_sha256, size_bytes, status,
                current_attempt_id, attempt_number, max_attempts, lease_expires_at)
            VALUES (:id, :scanRunId, :versionId, :sha, 100, 'running',
                    :attemptId, 1, 3, clock_timestamp() - interval '5 seconds')
            """)
        .param("id", jobId)
        .param("scanRunId", scan.scanRunId())
        .param("versionId", versionId)
        .param("sha", scan.inputSha256())
        .param("attemptId", attemptId)
        .update();
    jdbc.sql(
            """
            INSERT INTO workflow_hub.analysis_job_attempts (
                id, job_id, attempt_number, status, started_at, lease_expires_at, dispatched_at)
            VALUES (:id, :jobId, 1, 'running', clock_timestamp(),
                    clock_timestamp() - interval '5 seconds', clock_timestamp())
            """)
        .param("id", attemptId)
        .param("jobId", jobId)
        .update();
    return jobId;
  }

  private String scanJobStatus(UUID jobId) {
    return jdbc.sql("SELECT status FROM workflow_hub.analysis_jobs WHERE id = :id")
        .param("id", jobId)
        .query(String.class)
        .single();
  }

  private String runStatus(UUID runId) {
    return jdbc.sql(
            "SELECT execution_status FROM workflow_hub.assessment_comparison_runs WHERE id = :id")
        .param("id", runId)
        .query(String.class)
        .single();
  }

  private UUID currentAttempt(UUID runId) {
    return jdbc.sql(
            "SELECT current_attempt_id FROM workflow_hub.assessment_comparison_runs WHERE id = :id")
        .param("id", runId)
        .query(UUID.class)
        .single();
  }

  private String attemptStatus(UUID attemptId) {
    return jdbc.sql("SELECT status FROM workflow_hub.assessment_comparison_attempts WHERE id = :id")
        .param("id", attemptId)
        .query(String.class)
        .single();
  }

  private boolean dispatched(UUID attemptId) {
    return jdbc.sql(
            "SELECT dispatched_at IS NOT NULL FROM workflow_hub.assessment_comparison_attempts WHERE id = :id")
        .param("id", attemptId)
        .query(Boolean.class)
        .single();
  }
}
