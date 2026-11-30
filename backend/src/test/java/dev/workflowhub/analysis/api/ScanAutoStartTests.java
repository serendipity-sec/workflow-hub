package dev.workflowhub.analysis.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import dev.workflowhub.PostgresTestConfiguration;
import dev.workflowhub.analysis.queue.InMemoryScanTaskQueue;
import dev.workflowhub.analysis.service.ScanLeaseRecovery;
import dev.workflowhub.analysis.service.ScanTaskDispatcher;
import dev.workflowhub.workflow.storage.InMemoryWorkflowObjectStore;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.UUID;
import java.util.function.BooleanSupplier;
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
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/** 버전 등록(v1 업로드, MINOR·MAJOR 등록)이 보안 검사를 자동으로 시작하는지 확인한다(#62). */
@SpringBootTest
@AutoConfigureMockMvc
@Import({PostgresTestConfiguration.class, ScanApiTests.TestDoublesConfiguration.class})
class ScanAutoStartTests {
  private static final String OWNER = "auto-scan-owner";
  private static final String VERSIONS = "/api/workflows/{workflowId}/versions";
  private static final String COMPARISONS = VERSIONS + "/{versionId}/comparisons";

  @Autowired MockMvc mvc;
  @Autowired JdbcClient jdbc;
  @Autowired InMemoryWorkflowObjectStore store;
  @Autowired InMemoryScanTaskQueue queue;
  @Autowired ScanLeaseRecovery leaseRecovery;
  @Autowired ScanTaskDispatcher taskDispatcher;

  @BeforeEach
  void reset() {
    jdbc.sql("DELETE FROM workflow_hub.scan_request_idempotency_keys").update();
    jdbc.sql("DELETE FROM workflow_hub.analysis_job_attempts").update();
    jdbc.sql("DELETE FROM workflow_hub.analysis_jobs").update();
    jdbc.sql("DELETE FROM workflow_hub.scan_runs").update();
    jdbc.sql("DELETE FROM workflow_hub.workflow_comparisons").update();
    jdbc.sql("DELETE FROM workflow_hub.idempotency_keys").update();
    jdbc.sql("DELETE FROM workflow_hub.pending_objects").update();
    jdbc.sql("DELETE FROM workflow_hub.workflow_versions").update();
    jdbc.sql("DELETE FROM workflow_hub.workflows").update();
    store.reset();
    queue.reset();
  }

  @Test
  void uploadingV1StartsOneQueuedScanAndDispatchesItAfterCommit() throws Exception {
    Registered v1 = upload("auto-v1", workflow("first", 0));

    awaitTrue(() -> dispatchedAt(v1.versionId()), "auto scan dispatch");
    assertThat(scanRuns(v1.versionId())).isEqualTo(1);
    assertThat(jobs(v1.versionId())).isEqualTo(1);
    assertThat(attempts(v1.versionId())).isEqualTo(1);
    assertThat(
            jdbc.sql(
                    "SELECT execution_status FROM workflow_hub.scan_runs WHERE workflow_version_id = :id")
                .param("id", v1.versionId())
                .query(String.class)
                .single())
        .isEqualTo("queued");
    assertThat(queue.messages()).hasSize(1);
    assertThat(queue.lastMessage().workflowVersionId()).isEqualTo(v1.versionId());
    assertThat(queue.lastMessage().attemptNumber()).isEqualTo(1);
    // 자동 시작은 최초 요청의 거부 처리 기록(request_dispatch_finished_at)을 쓰지 않는다.
    assertThat(
            jdbc.sql(
                    "SELECT count(*) FROM workflow_hub.analysis_job_attempts WHERE request_dispatch_finished_at IS NOT NULL")
                .query(Long.class)
                .single())
        .isZero();

    mvc.perform(
            get("/api/workflows/{w}/versions/{v}/scans/latest", v1.workflowId(), v1.versionId())
                .with(user()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.executionStatus").value("queued"))
        .andExpect(jsonPath("$.data.skipReason").value((Object) null))
        .andExpect(jsonPath("$.data.freshness").value("unknown"));

    // 진행 중인 자동 검사가 있으면 수동 요청은 기존처럼 거절한다.
    mvc.perform(
            post("/api/workflows/{w}/versions/{v}/scans", v1.workflowId(), v1.versionId())
                .with(user()))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("SCAN_ALREADY_IN_PROGRESS"));
  }

  @Test
  void minorAndMajorRegistrationsEachStartOneScan() throws Exception {
    Registered v1 = upload("auto-base", workflow("base", 0));
    awaitTrue(() -> dispatchedAt(v1.versionId()), "v1 dispatch");

    Registered minor = register(v1, "MINOR", "v1.1", workflow("minor", 1));
    awaitTrue(() -> dispatchedAt(minor.versionId()), "minor dispatch");
    assertThat(scanRuns(minor.versionId())).isEqualTo(1);
    assertThat(queue.messages()).hasSize(2);

    Registered major = register(minor, "MAJOR", "v2", workflow("major", 2));
    awaitTrue(() -> dispatchedAt(major.versionId()), "major dispatch");
    assertThat(scanRuns(major.versionId())).isEqualTo(1);
    assertThat(queue.messages()).hasSize(3);
    assertThat(queue.lastMessage().workflowVersionId()).isEqualTo(major.versionId());
    assertThat(count("SELECT count(*) FROM workflow_hub.scan_runs")).isEqualTo(3);
  }

  @Test
  void idempotentReplayOfUploadAndRegistrationDoesNotStartAnotherScan() throws Exception {
    byte[] bytes = workflow("replay", 0);
    Registered v1 = upload("replay-upload", bytes);
    awaitTrue(() -> dispatchedAt(v1.versionId()), "v1 dispatch");

    mvc.perform(
            multipart("/api/workflows")
                .file(file(bytes))
                .header("Idempotency-Key", "replay-upload")
                .with(user()))
        .andExpect(status().isCreated())
        .andExpect(jsonPath("$.data.versionId").value(v1.versionId().toString()));
    assertThat(count("SELECT count(*) FROM workflow_hub.scan_runs")).isEqualTo(1);
    assertThat(queue.messages()).hasSize(1);

    UUID comparisonId = compare(v1, workflow("replay-next", 1));
    String registerKey = "replay-register";
    UUID registeredVersion = registerWithComparison(v1, comparisonId, "MINOR", registerKey);
    awaitTrue(() -> dispatchedAt(registeredVersion), "minor dispatch");
    assertThat(count("SELECT count(*) FROM workflow_hub.scan_runs")).isEqualTo(2);

    mvc.perform(registration(v1, comparisonId, "MINOR", registerKey).with(user()))
        .andExpect(status().isCreated())
        .andExpect(jsonPath("$.data.versionId").value(registeredVersion.toString()));
    assertThat(count("SELECT count(*) FROM workflow_hub.scan_runs")).isEqualTo(2);
    assertThat(queue.messages()).hasSize(2);
  }

  @Test
  void unknownDispatchFailureKeepsRegistrationAndRecoveryResendsTheSameAttempt() throws Exception {
    queue.failEnqueue = true;
    Registered v1 = upload("auto-unknown", workflow("unknown", 0));
    awaitTrue(() -> queue.enqueueAttempts.get() >= 1, "failing dispatch attempt");

    assertRunStaysQueuedAndRecoveryResends(v1);
  }

  @Test
  void rejectedDispatchKeepsRegistrationAndTheRunQueuedForRecovery() throws Exception {
    queue.rejectEnqueue = true;
    Registered v1 = upload("auto-rejected", workflow("rejected", 0));
    awaitTrue(() -> queue.enqueueAttempts.get() >= 1, "rejected dispatch attempt");

    // 수동 요청과 달리 거부돼도 실행을 failed로 마감하지 않는다.
    assertRunStaysQueuedAndRecoveryResends(v1);
  }

  @Test
  void firstSendIsNoLongerPendingOnceRecoveryResendsOrTheSendIsConfirmed() throws Exception {
    queue.failEnqueue = true;
    Registered v1 = upload("auto-superseded", workflow("superseded", 0));
    awaitTrue(() -> queue.enqueueAttempts.get() >= 1, "failing dispatch attempt");
    UUID attemptId = attemptId(v1.versionId());

    // 첫 발행이 확인되지 않은 동안에만 풀에서 기다린 메시지를 보낼 수 있다.
    assertThat(taskDispatcher.isFirstSendPending(attemptId)).isTrue();

    // 회수기가 같은 시도를 다시 보내면 dispatch_attempted_at이 created_at보다 늦어진다.
    jdbc.sql(
            "UPDATE workflow_hub.analysis_job_attempts SET dispatch_attempted_at = created_at + interval '1 minute' WHERE id = :id")
        .param("id", attemptId)
        .update();
    assertThat(taskDispatcher.isFirstSendPending(attemptId)).isFalse();

    jdbc.sql(
            "UPDATE workflow_hub.analysis_job_attempts SET dispatch_attempted_at = created_at, dispatched_at = clock_timestamp() WHERE id = :id")
        .param("id", attemptId)
        .update();
    assertThat(taskDispatcher.isFirstSendPending(attemptId)).isFalse();
  }

  private UUID attemptId(UUID versionId) {
    return jdbc.sql(
            """
            SELECT a.id
            FROM workflow_hub.analysis_job_attempts a
            JOIN workflow_hub.analysis_jobs j ON j.id = a.job_id
            WHERE j.workflow_version_id = :id
            """)
        .param("id", versionId)
        .query(UUID.class)
        .single();
  }

  private void assertRunStaysQueuedAndRecoveryResends(Registered v1) {
    UUID attemptId =
        jdbc.sql(
                """
                SELECT a.id
                FROM workflow_hub.analysis_job_attempts a
                JOIN workflow_hub.analysis_jobs j ON j.id = a.job_id
                WHERE j.workflow_version_id = :id
                """)
            .param("id", v1.versionId())
            .query(UUID.class)
            .single();
    assertThat(dispatchedAt(v1.versionId())).isFalse();
    assertThat(queue.messages()).isEmpty();
    assertThat(
            jdbc.sql(
                    "SELECT execution_status FROM workflow_hub.scan_runs WHERE workflow_version_id = :id")
                .param("id", v1.versionId())
                .query(String.class)
                .single())
        .isEqualTo("queued");

    // 재발행 간격이 지나면 회수기가 같은 attemptId로 다시 보낸다.
    queue.failEnqueue = false;
    queue.rejectEnqueue = false;
    jdbc.sql(
            "UPDATE workflow_hub.analysis_job_attempts SET dispatch_attempted_at = clock_timestamp() - interval '10 minutes' WHERE id = :id")
        .param("id", attemptId)
        .update();
    leaseRecovery.recoverExpired();

    assertThat(queue.messages()).hasSize(1);
    assertThat(queue.lastMessage().attemptId()).isEqualTo(attemptId);
    assertThat(dispatchedAt(v1.versionId())).isTrue();
  }

  @Test
  void oversizedFileIsRecordedAsSkippedWithoutJobOrMessage() throws Exception {
    byte[] big = workflowWithBlob("big", 300 * 1024);
    assertThat(big.length).isGreaterThan(262_144).isLessThan(5 * 1024 * 1024);

    Registered v1 = upload("auto-big", big);

    var row =
        jdbc.sql(
                """
                SELECT execution_status, skip_reason, analysis_coverage,
                       started_at IS NULL AS not_started, finished_at = created_at AS same_instant,
                       size_bytes
                FROM workflow_hub.scan_runs WHERE workflow_version_id = :id
                """)
            .param("id", v1.versionId())
            .query()
            .singleRow();
    assertThat(row)
        .containsEntry("execution_status", "skipped")
        .containsEntry("skip_reason", "file_too_large")
        .containsEntry("analysis_coverage", "unknown")
        .containsEntry("not_started", true)
        .containsEntry("same_instant", true)
        .containsEntry("size_bytes", (long) big.length);
    assertThat(jobs(v1.versionId())).isZero();
    assertThat(attempts(v1.versionId())).isZero();
    assertThat(queue.messages()).isEmpty();
    assertThat(queue.enqueueAttempts.get()).isZero();

    String base = "/api/workflows/" + v1.workflowId() + "/versions/" + v1.versionId() + "/scans";
    MvcResult latest =
        mvc.perform(get(base + "/latest").with(user()))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.data.executionStatus").value("skipped"))
            .andExpect(jsonPath("$.data.skipReason").value("file_too_large"))
            .andExpect(jsonPath("$.data.freshness").value("unknown"))
            .andExpect(jsonPath("$.data.reportAvailable").value(false))
            .andExpect(jsonPath("$.data.startedAt").value((Object) null))
            .andExpect(jsonPath("$.data.finishedAt").isNotEmpty())
            .andReturn();
    String scanRunId = JsonPath.read(latest.getResponse().getContentAsString(), "$.data.scanRunId");
    mvc.perform(get(base + "/" + scanRunId).with(user()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.skipReason").value("file_too_large"));
    mvc.perform(get(base).with(user()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.items[0].executionStatus").value("skipped"))
        .andExpect(jsonPath("$.data.items[0].skipReason").value("file_too_large"));
    mvc.perform(get(base + "/" + scanRunId + "/report").with(user()))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("SCAN_REPORT_NOT_AVAILABLE"));

    // 수동 요청은 그대로 422로 거절하고 행을 만들지 않는다.
    mvc.perform(post(base).with(user()))
        .andExpect(status().isUnprocessableContent())
        .andExpect(jsonPath("$.code").value("SCAN_FILE_TOO_LARGE"));
    assertThat(scanRuns(v1.versionId())).isEqualTo(1);
  }

  @Test
  void skippedAndQueuedRunsCoexistAndTheNewChecksRejectInconsistentRows() throws Exception {
    Registered v1 = upload("auto-coexist", workflowWithBlob("coexist", 300 * 1024));
    UUID versionId = v1.versionId();

    insertRun(versionId, "queued", null);
    assertThat(scanRuns(versionId)).isEqualTo(2);

    assertCheckViolation(() -> insertRun(versionId, "skipped", null));
    assertCheckViolation(() -> insertRun(versionId, "failed", "file_too_large"));
    assertCheckViolation(() -> insertRun(versionId, "skipped", "something_else"));
    assertThat(scanRuns(versionId)).isEqualTo(2);
  }

  @Test
  void failureInsideTheListenerFailsTheRegistration() throws Exception {
    jdbc.sql(
            "ALTER TABLE workflow_hub.scan_runs ADD CONSTRAINT scan_runs_test_always_fail CHECK (false) NOT VALID")
        .update();
    try {
      mvc.perform(
              multipart("/api/workflows")
                  .file(file(workflow("fail", 0)))
                  .header("Idempotency-Key", "auto-fail")
                  .with(user()))
          .andExpect(status().isInternalServerError());
    } finally {
      jdbc.sql("ALTER TABLE workflow_hub.scan_runs DROP CONSTRAINT scan_runs_test_always_fail")
          .update();
    }
    assertThat(count("SELECT count(*) FROM workflow_hub.workflows")).isZero();
    assertThat(count("SELECT count(*) FROM workflow_hub.workflow_versions")).isZero();
    assertThat(queue.messages()).isEmpty();
  }

  @Test
  void completedRunsHaveUnknownFreshnessWhenCurrentVersionsAreNotConfigured() throws Exception {
    Registered v1 = upload("auto-fresh-unset", workflow("fresh", 0));
    awaitTrue(() -> dispatchedAt(v1.versionId()), "dispatch");
    jdbc.sql(
            """
            UPDATE workflow_hub.scan_runs
            SET execution_status = 'completed', analysis_coverage = 'checked',
                engine_version = 'engine-1', rules_version = 'rules-1', finished_at = clock_timestamp()
            WHERE workflow_version_id = :id
            """)
        .param("id", v1.versionId())
        .update();

    mvc.perform(
            get("/api/workflows/{w}/versions/{v}/scans/latest", v1.workflowId(), v1.versionId())
                .with(user()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.executionStatus").value("completed"))
        .andExpect(jsonPath("$.data.freshness").value("unknown"));
  }

  // ---- 도우미 ----

  private void insertRun(UUID versionId, String status, String skipReason) {
    jdbc.sql(
            """
            INSERT INTO workflow_hub.scan_runs (
                workflow_id, workflow_version_id, input_sha256, size_bytes,
                execution_status, skip_reason, analysis_coverage)
            SELECT workflow_id, id, repeat('a', 64), 1, :status, :reason, 'unknown'
            FROM workflow_hub.workflow_versions WHERE id = :id
            """)
        .param("id", versionId)
        .param("status", status)
        .param("reason", skipReason)
        .update();
  }

  private static void assertCheckViolation(Runnable action) {
    assertThatThrownBy(action::run)
        .rootCause()
        .isInstanceOfSatisfying(
            SQLException.class, error -> assertThat(error.getSQLState()).isEqualTo("23514"));
  }

  private long count(String sql) {
    return jdbc.sql(sql).query(Long.class).single();
  }

  private long scanRuns(UUID versionId) {
    return countFor("scan_runs", versionId);
  }

  private long jobs(UUID versionId) {
    return countFor("analysis_jobs", versionId);
  }

  private long attempts(UUID versionId) {
    return jdbc.sql(
            """
            SELECT count(*)
            FROM workflow_hub.analysis_job_attempts a
            JOIN workflow_hub.analysis_jobs j ON j.id = a.job_id
            WHERE j.workflow_version_id = :id
            """)
        .param("id", versionId)
        .query(Long.class)
        .single();
  }

  private long countFor(String table, UUID versionId) {
    return jdbc.sql(
            "SELECT count(*) FROM workflow_hub." + table + " WHERE workflow_version_id = :id")
        .param("id", versionId)
        .query(Long.class)
        .single();
  }

  private boolean dispatchedAt(UUID versionId) {
    return Boolean.TRUE.equals(
        jdbc.sql(
                """
                SELECT EXISTS (
                    SELECT 1
                    FROM workflow_hub.analysis_jobs j
                    JOIN workflow_hub.analysis_job_attempts a ON a.id = j.current_attempt_id
                    WHERE j.workflow_version_id = :id AND a.dispatched_at IS NOT NULL)
                """)
            .param("id", versionId)
            .query(Boolean.class)
            .single());
  }

  /** 발행은 커밋 뒤 별도 스레드에서 일어나므로 조건이 참이 될 때까지 짧게 기다린다. */
  private static void awaitTrue(BooleanSupplier condition, String what)
      throws InterruptedException {
    long deadline = System.nanoTime() + 10_000_000_000L;
    while (System.nanoTime() < deadline) {
      if (condition.getAsBoolean()) {
        return;
      }
      Thread.sleep(20);
    }
    throw new AssertionError("timed out waiting for " + what);
  }

  private Registered upload(String key, byte[] bytes) throws Exception {
    MvcResult result =
        mvc.perform(
                multipart("/api/workflows")
                    .file(file(bytes))
                    .header("Idempotency-Key", key)
                    .with(user()))
            .andExpect(status().isCreated())
            .andReturn();
    return registered(result);
  }

  private Registered register(Registered base, String updateType, String label, byte[] candidate)
      throws Exception {
    UUID comparisonId = compare(base, candidate);
    MvcResult result =
        mvc.perform(
                registration(base, comparisonId, updateType, UUID.randomUUID().toString())
                    .with(user()))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.data.versionLabel").value(label))
            .andReturn();
    return registered(result);
  }

  private UUID registerWithComparison(
      Registered base, UUID comparisonId, String updateType, String key) throws Exception {
    MvcResult result =
        mvc.perform(registration(base, comparisonId, updateType, key).with(user()))
            .andExpect(status().isCreated())
            .andReturn();
    return registered(result).versionId();
  }

  private UUID compare(Registered base, byte[] candidate) throws Exception {
    MvcResult result =
        mvc.perform(
                multipart(COMPARISONS, base.workflowId(), base.versionId())
                    .file(file(candidate))
                    .with(user()))
            .andExpect(status().isOk())
            .andReturn();
    return UUID.fromString(
        JsonPath.read(result.getResponse().getContentAsString(), "$.data.comparisonId"));
  }

  private static MockHttpServletRequestBuilder registration(
      Registered base, UUID comparisonId, String updateType, String key) {
    return post(VERSIONS, base.workflowId())
        .header("Idempotency-Key", key)
        .contentType(MediaType.APPLICATION_JSON)
        .content(
            """
            {"comparisonId":"%s","updateType":"%s"}
            """
                .formatted(comparisonId, updateType));
  }

  private static Registered registered(MvcResult result) throws Exception {
    String json = result.getResponse().getContentAsString();
    return new Registered(
        UUID.fromString(JsonPath.read(json, "$.data.workflowId")),
        UUID.fromString(JsonPath.read(json, "$.data.versionId")));
  }

  private static byte[] workflow(String name, int extraNodes) {
    StringBuilder nodes =
        new StringBuilder(
            "{\"id\":\"n0\",\"name\":\"Start\",\"type\":\"n8n-nodes-base.manualTrigger\",\"parameters\":{}}");
    for (int i = 0; i < extraNodes; i++) {
      nodes
          .append(",{\"id\":\"x")
          .append(i)
          .append("\",\"name\":\"Step ")
          .append(i)
          .append("\",\"type\":\"n8n-nodes-base.noOp\",\"parameters\":{}}");
    }
    return ("{\"name\":\"" + name + "\",\"nodes\":[" + nodes + "],\"connections\":{}}")
        .getBytes(StandardCharsets.UTF_8);
  }

  /** 노드 한도 안에서 긴 문자열 파라미터 하나로 크기만 키운다. */
  private static byte[] workflowWithBlob(String name, int blobChars) {
    return ("{\"name\":\""
            + name
            + "\",\"nodes\":[{\"id\":\"n0\",\"name\":\"Start\",\"type\":\"n8n-nodes-base.manualTrigger\",\"parameters\":{\"blob\":\""
            + "a".repeat(blobChars)
            + "\"}}],\"connections\":{}}")
        .getBytes(StandardCharsets.UTF_8);
  }

  private static MockMultipartFile file(byte[] bytes) {
    return new MockMultipartFile("file", "workflow.json", MediaType.APPLICATION_JSON_VALUE, bytes);
  }

  private static RequestPostProcessor user() {
    return jwt().jwt(token -> token.subject(OWNER));
  }

  private record Registered(UUID workflowId, UUID versionId) {}
}
