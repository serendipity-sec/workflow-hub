package dev.workflowhub.analysis.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import dev.workflowhub.PostgresTestConfiguration;
import dev.workflowhub.analysis.api.ComparisonTestSupport.Seeded;
import dev.workflowhub.analysis.queue.ComparisonTaskMessage;
import dev.workflowhub.analysis.queue.InMemoryScanTaskQueue;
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
import tools.jackson.databind.node.ObjectNode;

/** 워크플로·버전 삭제가 진행 중인 assessment 비교를 취소하는 동작 테스트(#63). */
@SpringBootTest
@AutoConfigureMockMvc
@Import({PostgresTestConfiguration.class, ScanApiTests.TestDoublesConfiguration.class})
class ComparisonCancellationTests {
  private static final String OWNER = "comparison-cancel-owner";
  private static final String TOKEN = ComparisonTestSupport.WORKER_TOKEN;

  @Autowired MockMvc mvc;
  @Autowired JdbcClient jdbc;
  @Autowired InMemoryWorkflowObjectStore store;
  @Autowired InMemoryScanTaskQueue queue;
  @Autowired JsonMapper mapper;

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
  void deletingTheBaseVersionCancelsOnlyRunsThatUseItAndLeavesCompletedRunsAlone()
      throws Exception {
    Seeded s = support.seedPair(OWNER);
    UUID v3 = support.version(s.workflowId(), "v3");
    support.scan(s.workflowId(), v3, "completed", support.fixtureLikeScan());

    // v1 -> v2는 queued, v2 -> v3는 running, v1 -> v3는 completed
    ComparisonTaskMessage queued =
        createRun(s.workflowId(), s.baseVersionId(), s.targetVersionId());
    ComparisonTaskMessage unrelated = createRun(s.workflowId(), s.targetVersionId(), v3);
    startRun(unrelated);
    ComparisonTaskMessage completed = createRun(s.workflowId(), s.baseVersionId(), v3);
    completeDirectly(completed);

    deleteVersion(s.workflowId(), s.baseVersionId());

    assertCancelled(queued);
    // 삭제한 버전을 쓰지 않는 실행은 그대로 진행한다
    assertThat(runStatus(unrelated)).isEqualTo("running");
    assertThat(attemptStatus(unrelated)).isEqualTo("running");
    assertThat(leaseCleared(unrelated)).isFalse();
    worker(post(workerUrl(unrelated) + "/heartbeat")).andExpect(status().isOk());
    // 완료된 실행은 요약과 상태를 보존한다
    assertThat(runStatus(completed)).isEqualTo("completed");
    assertThat(attemptStatus(completed)).isEqualTo("accepted");
  }

  @Test
  void deletingTheTargetVersionCancelsQueuedAndRunningRunsAndTheWorkerGets409() throws Exception {
    Seeded s = support.seedPair(OWNER);

    // v1 -> v2는 running(v2가 대상), v2 -> v1은 queued(v2가 기준)
    ComparisonTaskMessage running =
        createRun(s.workflowId(), s.baseVersionId(), s.targetVersionId());
    startRun(running);
    ComparisonTaskMessage queued =
        createRun(s.workflowId(), s.targetVersionId(), s.baseVersionId());

    deleteVersion(s.workflowId(), s.targetVersionId());

    assertCancelled(running);
    assertCancelled(queued);

    // 워커의 모든 호출은 취소됨(409 TASK_CANCELLED)으로 답한다
    worker(get(workerUrl(running) + "/assessments/after"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("TASK_CANCELLED"));
    worker(post(workerUrl(running) + "/heartbeat"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("TASK_CANCELLED"));
    byte[] body = failedBody(running);
    worker(
            put(workerUrl(running) + "/result")
                .header("Idempotency-Key", ComparisonTestSupport.sha256Hex(body))
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("TASK_CANCELLED"));
    worker(get(workerUrl(queued) + "/assessments/before"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("TASK_CANCELLED"));

    // 취소된 실행은 소유자에게도 보이지 않는다
    mvc.perform(get(runUrl(s, running)).with(user()))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("COMPARISON_NOT_FOUND"));
    mvc.perform(get(runUrl(s, queued)).with(user())).andExpect(status().isNotFound());
  }

  @Test
  void restoringTheVersionDoesNotReviveCancelledRunsAndAllowsANewRun() throws Exception {
    Seeded s = support.seedPair(OWNER);
    ComparisonTaskMessage running =
        createRun(s.workflowId(), s.baseVersionId(), s.targetVersionId());
    startRun(running);

    deleteVersion(s.workflowId(), s.baseVersionId());
    assertCancelled(running);

    // 복구는 원본이 있어야 하므로 기록된 크기(100바이트)와 같은 객체를 둔다.
    String originalKey =
        jdbc.sql("SELECT s3_object_key FROM workflow_hub.workflow_versions WHERE id = :id")
            .param("id", s.baseVersionId())
            .query(String.class)
            .single();
    store.put(originalKey, new byte[100]);
    mvc.perform(
            post("/api/workflows/{w}/versions/{v}/restore", s.workflowId(), s.baseVersionId())
                .with(user()))
        .andExpect(status().isOk());

    assertCancelled(running);
    // 버전이 되살아나면 실행은 다시 조회되지만 취소된 채로 남는다.
    mvc.perform(get(runUrl(s, running)).with(user()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.executionStatus").value("cancelled"));
    worker(get(workerUrl(running) + "/assessments/after"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("TASK_CANCELLED"));

    // 취소된 실행은 새 실행을 막지 않는다
    ComparisonTaskMessage fresh = createRun(s.workflowId(), s.baseVersionId(), s.targetVersionId());
    assertThat(fresh.taskId()).isNotEqualTo(running.taskId());
    assertThat(runStatus(fresh)).isEqualTo("queued");
  }

  @Test
  void deletingTheWorkflowCancelsItsRunsButNotThoseOfOtherWorkflows() throws Exception {
    Seeded s = support.seedPair(OWNER);
    Seeded other = support.seedPair(OWNER);
    ComparisonTaskMessage running =
        createRun(s.workflowId(), s.baseVersionId(), s.targetVersionId());
    startRun(running);
    ComparisonTaskMessage queued =
        createRun(s.workflowId(), s.targetVersionId(), s.baseVersionId());
    ComparisonTaskMessage untouched =
        createRun(other.workflowId(), other.baseVersionId(), other.targetVersionId());

    mvc.perform(delete("/api/workflows/{w}", s.workflowId()).with(user()))
        .andExpect(status().isOk());

    assertCancelled(running);
    assertCancelled(queued);
    assertThat(runStatus(untouched)).isEqualTo("queued");
    assertThat(attemptStatus(untouched)).isEqualTo("queued");
    worker(get(workerUrl(running) + "/assessments/after"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("TASK_CANCELLED"));
  }

  // 도우미

  private ComparisonTaskMessage createRun(UUID workflowId, UUID base, UUID target)
      throws Exception {
    MvcResult result =
        mvc.perform(
                post("/api/workflows/{w}/assessment-comparisons", workflowId)
                    .with(user())
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(
                        "{\"baseVersionId\":\""
                            + base
                            + "\",\"targetVersionId\":\""
                            + target
                            + "\"}"))
            .andExpect(status().isAccepted())
            .andReturn();
    UUID runId =
        UUID.fromString(
            JsonPath.read(result.getResponse().getContentAsString(), "$.data.comparisonRunId"));
    return queue.comparisonMessages().stream()
        .filter(message -> message.taskId().equals(runId))
        .findFirst()
        .orElseThrow();
  }

  private void startRun(ComparisonTaskMessage message) throws Exception {
    worker(get(workerUrl(message) + "/assessments/before")).andExpect(status().isOk());
  }

  private void deleteVersion(UUID workflowId, UUID versionId) throws Exception {
    mvc.perform(delete("/api/workflows/{w}/versions/{v}", workflowId, versionId).with(user()))
        .andExpect(status().isOk());
  }

  /** 워커 흐름 없이 completed 요약만 직접 기록한다. */
  private void completeDirectly(ComparisonTaskMessage message) {
    jdbc.sql(
            """
            UPDATE workflow_hub.assessment_comparison_runs
            SET execution_status = 'completed', comparison_version = '1.0.0',
                comparison_status = 'compared', basis = 'same_assessment_contract',
                count_before_findings = 1, count_after_findings = 1, count_persisting = 1,
                count_not_observed = 0, count_newly_observed = 0, count_inconclusive = 0,
                codes = ARRAY[]::text[], worker_comparison_status = 'compared',
                backend_codes = ARRAY[]::text[], finished_at = clock_timestamp()
            WHERE id = :id
            """)
        .param("id", message.taskId())
        .update();
    jdbc.sql(
            "UPDATE workflow_hub.assessment_comparison_attempts SET status = 'accepted' WHERE id = :id")
        .param("id", message.attemptId())
        .update();
  }

  private void assertCancelled(ComparisonTaskMessage message) {
    assertThat(runStatus(message)).isEqualTo("cancelled");
    assertThat(attemptStatus(message)).isEqualTo("cancelled");
    assertThat(leaseCleared(message)).isTrue();
    assertThat(
            jdbc.sql(
                    "SELECT finished_at IS NOT NULL FROM workflow_hub.assessment_comparison_runs WHERE id = :id")
                .param("id", message.taskId())
                .query(Boolean.class)
                .single())
        .isTrue();
  }

  private byte[] failedBody(ComparisonTaskMessage message) {
    ObjectNode node = mapper.createObjectNode();
    node.put("contractVersion", "1.0.0");
    node.put("taskKind", "assessment_comparison");
    node.put("taskId", message.taskId().toString());
    node.put("attemptId", message.attemptId().toString());
    node.put("baseScanRunId", message.baseScanRunId().toString());
    node.put("targetScanRunId", message.targetScanRunId().toString());
    node.put("outcome", "failed");
    ObjectNode error = node.putObject("error");
    error.put("code", "comparison_failed");
    error.put("retryable", false);
    return mapper.writeValueAsBytes(node);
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

  private static String runUrl(Seeded s, ComparisonTaskMessage message) {
    return "/api/workflows/" + s.workflowId() + "/assessment-comparisons/" + message.taskId();
  }

  private static RequestPostProcessor user() {
    return jwt().jwt(token -> token.subject(OWNER));
  }

  private String runStatus(ComparisonTaskMessage message) {
    return jdbc.sql(
            "SELECT execution_status FROM workflow_hub.assessment_comparison_runs WHERE id = :id")
        .param("id", message.taskId())
        .query(String.class)
        .single();
  }

  private String attemptStatus(ComparisonTaskMessage message) {
    return jdbc.sql("SELECT status FROM workflow_hub.assessment_comparison_attempts WHERE id = :id")
        .param("id", message.attemptId())
        .query(String.class)
        .single();
  }

  private boolean leaseCleared(ComparisonTaskMessage message) {
    return jdbc.sql(
            "SELECT lease_expires_at IS NULL FROM workflow_hub.assessment_comparison_runs WHERE id = :id")
        .param("id", message.taskId())
        .query(Boolean.class)
        .single();
  }
}
