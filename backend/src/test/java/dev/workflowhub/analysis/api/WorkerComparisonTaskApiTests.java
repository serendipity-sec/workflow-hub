package dev.workflowhub.analysis.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.head;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import dev.workflowhub.PostgresTestConfiguration;
import dev.workflowhub.analysis.api.ComparisonTestSupport.Fixture;
import dev.workflowhub.analysis.api.ComparisonTestSupport.Seeded;
import dev.workflowhub.analysis.queue.ComparisonTaskMessage;
import dev.workflowhub.analysis.queue.InMemoryScanTaskQueue;
import dev.workflowhub.workflow.storage.InMemoryWorkflowObjectStore;
import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;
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
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** assessment 비교 워커 내부 API의 인증·시작·임대·결과 제출·재시도 테스트(#63). */
@SpringBootTest
@AutoConfigureMockMvc
@Import({PostgresTestConfiguration.class, ScanApiTests.TestDoublesConfiguration.class})
class WorkerComparisonTaskApiTests {
  private static final String OWNER = "worker-comparison-owner";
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
  void requiresTheWorkerTokenAndRejectsUserJwts() throws Exception {
    Queued q = queuedRun(support.seedPair(OWNER));
    String before = q.base() + "/assessments/before";

    mvc.perform(get(before))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.code").value("WORKER_UNAUTHORIZED"));
    mvc.perform(get(before).header("Authorization", "Bearer eyJhbGciOiJFUzI1NiJ9.user.jwt"))
        .andExpect(status().isUnauthorized());
    mvc.perform(get(before).with(jwt().jwt(token -> token.subject(OWNER))))
        .andExpect(status().isForbidden())
        .andExpect(jsonPath("$.code").value("WORKER_FORBIDDEN"));
    mvc.perform(post(q.base() + "/heartbeat").with(jwt().jwt(token -> token.subject(OWNER))))
        .andExpect(status().isForbidden());
    mvc.perform(
            put(q.base() + "/result")
                .with(jwt().jwt(token -> token.subject(OWNER)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{}"))
        .andExpect(status().isForbidden());

    // 거절된 호출은 상태를 바꾸지 않는다
    assertThat(runStatus(q.runId())).isEqualTo("queued");
    worker(get(before)).andExpect(status().isOk());
  }

  @Test
  void startsOnBeforeDownloadAndServesAfterWithinTheLease() throws Exception {
    Seeded s = support.seedPair(OWNER);
    Queued q = queuedRun(s);
    String before = q.base() + "/assessments/before";
    String after = q.base() + "/assessments/after";
    byte[] baseBytes = store.get(s.baseScan().assessmentKey());
    byte[] targetBytes = store.get(s.targetScan().assessmentKey());

    // 시작 전에는 after도 heartbeat도 쓸 수 없다
    worker(get(after))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("ATTEMPT_NOT_ACTIVE"));
    worker(post(q.base() + "/heartbeat"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("ATTEMPT_NOT_ACTIVE"));
    // 시작 전 결과 조회는 409
    mvc.perform(get(runUrl(s, q.runId()) + "/result").with(user()))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("COMPARISON_NOT_COMPLETED"));
    assertThat(runStatus(q.runId())).isEqualTo("queued");

    // HEAD는 405이고 상태를 바꾸지 않는다
    worker(head(before)).andExpect(status().isMethodNotAllowed());
    worker(head(after)).andExpect(status().isMethodNotAllowed());
    assertThat(runStatus(q.runId())).isEqualTo("queued");

    // before = 시작 호출: running + 임대, 기준 검사의 assessment 원문
    MvcResult started =
        worker(get(before))
            .andExpect(status().isOk())
            .andExpect(header().string("X-Scan-Run-Id", s.baseScan().scanRunId().toString()))
            .andExpect(header().string("X-Input-Sha256", s.baseScan().inputSha256()))
            .andExpect(header().exists("X-Lease-Expires-At"))
            .andExpect(content().bytes(baseBytes))
            .andReturn();
    OffsetDateTime lease =
        OffsetDateTime.parse(started.getResponse().getHeader("X-Lease-Expires-At"));
    assertThat(runStatus(q.runId())).isEqualTo("running");
    assertThat(
            jdbc.sql(
                    "SELECT started_at IS NOT NULL FROM workflow_hub.assessment_comparison_runs WHERE id = :id")
                .param("id", q.runUuid())
                .query(Boolean.class)
                .single())
        .isTrue();
    assertThat(attemptStatus(q.attemptId())).isEqualTo("running");
    mvc.perform(get(runUrl(s, q.runId())).with(user()))
        .andExpect(jsonPath("$.data.executionStatus").value("running"))
        .andExpect(jsonPath("$.data.startedAt").isNotEmpty());

    // 두 번째 before 호출은 409
    worker(get(before))
        .andExpect(status().isConflict())
        .andExpect(header().doesNotExist("X-Attempt-Terminal"))
        .andExpect(jsonPath("$.code").value("TASK_IN_PROGRESS"));

    // after는 임대 안에서 반복할 수 있고 임대를 바꾸지 않는다
    for (int i = 0; i < 2; i++) {
      worker(get(after))
          .andExpect(status().isOk())
          .andExpect(header().string("X-Scan-Run-Id", s.targetScan().scanRunId().toString()))
          .andExpect(header().string("X-Input-Sha256", s.targetScan().inputSha256()))
          .andExpect(header().string("X-Lease-Expires-At", lease.toInstant().toString()))
          .andExpect(content().bytes(targetBytes));
    }
    assertThat(leaseOf(q.attemptId()).toInstant()).isEqualTo(lease.toInstant());

    // heartbeat는 임대를 연장한다
    worker(post(q.base() + "/heartbeat"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.taskId").value(q.runId()))
        .andExpect(jsonPath("$.data.attemptId").value(q.attemptId().toString()));
    assertThat(leaseOf(q.attemptId())).isAfter(lease);
  }

  @Test
  void rejectsExpiredCancelledAndUnknownAttempts() throws Exception {
    Seeded s = support.seedPair(OWNER);
    Queued q = queuedRun(s);
    worker(get(q.base() + "/assessments/before")).andExpect(status().isOk());

    // 알 수 없는 시도·형식이 잘못된 ID는 404
    worker(get(base(q.runId(), UUID.randomUUID()) + "/assessments/after"))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("TASK_ATTEMPT_NOT_FOUND"));
    worker(get(base(UUID.randomUUID().toString(), q.attemptId()) + "/assessments/after"))
        .andExpect(status().isNotFound());
    worker(get("/internal/worker/v1/comparison-tasks/bad/attempts/bad/assessments/after"))
        .andExpect(status().isNotFound());
    // 스캔 작업 경로와 섞이지 않는다
    worker(get("/internal/worker/v1/tasks/" + q.runId() + "/attempts/" + q.attemptId() + "/file"))
        .andExpect(status().isNotFound());

    // 임대 만료 -> 410
    expireLease(q.attemptId());
    worker(get(q.base() + "/assessments/after"))
        .andExpect(status().isGone())
        .andExpect(jsonPath("$.code").value("ATTEMPT_EXPIRED"));
    worker(post(q.base() + "/heartbeat"))
        .andExpect(status().isGone())
        .andExpect(jsonPath("$.code").value("ATTEMPT_EXPIRED"));
    worker(resultRequest(q, failedBody(q, "failed", "comparison_failed", false)))
        .andExpect(status().isGone());

    // 취소 -> 409
    Seeded cancelled = support.seedPair(OWNER);
    Queued c = queuedRun(cancelled);
    worker(get(c.base() + "/assessments/before")).andExpect(status().isOk());
    jdbc.sql(
            "UPDATE workflow_hub.assessment_comparison_runs SET execution_status = 'cancelled' WHERE id = :id")
        .param("id", c.runUuid())
        .update();
    jdbc.sql(
            "UPDATE workflow_hub.assessment_comparison_attempts SET status = 'cancelled' WHERE id = :id")
        .param("id", c.attemptId())
        .update();
    worker(get(c.base() + "/assessments/after"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("TASK_CANCELLED"));
    worker(post(c.base() + "/heartbeat"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("TASK_CANCELLED"));
    worker(resultRequest(c, failedBody(c, "failed", "comparison_failed", false)))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("TASK_CANCELLED"));

    // 입력 버전이 삭제되면 시작·진행 호출은 취소로 취급한다
    Seeded deleted = support.seedPair(OWNER);
    Queued d = queuedRun(deleted);
    mvc.perform(
            delete(
                    "/api/workflows/{w}/versions/{v}",
                    deleted.workflowId(),
                    deleted.targetVersionId())
                .with(user()))
        .andExpect(status().isOk());
    worker(get(d.base() + "/assessments/before"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("TASK_CANCELLED"));
  }

  @Test
  void acceptsAValidCompletedResultAndServesItBackIdempotently() throws Exception {
    Fixture fixture = support.fixture("persisting");
    Seeded s = support.seedPair(OWNER, fixture);
    Queued q = queuedRun(s);
    worker(get(q.base() + "/assessments/before")).andExpect(status().isOk());
    byte[] body = completedBody(q, fixture.comparison());
    String key = ComparisonTestSupport.sha256Hex(body);

    worker(putResult(q, key, body))
        .andExpect(status().isCreated())
        .andExpect(jsonPath("$.data.comparisonRunId").value(q.runId()))
        .andExpect(jsonPath("$.data.executionStatus").value("completed"));

    // 요약은 DB에서, 본문은 S3에서
    mvc.perform(get(runUrl(s, q.runId())).with(user()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.executionStatus").value("completed"))
        .andExpect(jsonPath("$.data.result.comparisonVersion").value("1.0.0"))
        .andExpect(jsonPath("$.data.result.status").value("compared"))
        .andExpect(jsonPath("$.data.result.basis").value("same_assessment_contract"))
        .andExpect(jsonPath("$.data.result.counts.beforeFindings").value(6))
        .andExpect(jsonPath("$.data.result.counts.afterFindings").value(6))
        .andExpect(jsonPath("$.data.result.counts.persisting").value(6))
        .andExpect(jsonPath("$.data.result.counts.notObserved").value(0))
        .andExpect(jsonPath("$.data.result.counts.newlyObserved").value(0))
        .andExpect(jsonPath("$.data.result.counts.inconclusive").value(0))
        .andExpect(jsonPath("$.data.result.codes.length()").value(0))
        .andExpect(jsonPath("$.data.result.limitations.securityEquivalent").value("not_claimed"))
        .andExpect(jsonPath("$.data.error").value(org.hamcrest.Matchers.nullValue()))
        .andExpect(jsonPath("$.data.finishedAt").isNotEmpty());
    String resultKey =
        jdbc.sql("SELECT result_s3_key FROM workflow_hub.assessment_comparison_runs WHERE id = :id")
            .param("id", q.runUuid())
            .query(String.class)
            .single();
    assertThat(resultKey)
        .startsWith(
            "comparison-results/" + s.workflowId() + "/" + q.runId() + "/" + q.attemptId() + "/")
        .endsWith("/comparison.json");
    assertThat(mapper.readTree(store.get(resultKey))).isEqualTo(fixture.comparison());
    // 저장은 compact JSON이다
    assertThat(new String(store.get(resultKey), StandardCharsets.UTF_8)).doesNotContain("\n");
    assertThat(pendingObjectCount(resultKey)).isZero();

    MvcResult result =
        mvc.perform(get(runUrl(s, q.runId()) + "/result").with(user()))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.data.comparisonRunId").value(q.runId()))
            .andReturn();
    JsonNode returned = mapper.readTree(result.getResponse().getContentAsString());
    assertThat(returned.get("data").get("comparison")).isEqualTo(fixture.comparison());

    // 같은 키 재전송 -> 200, 객체는 늘지 않는다
    int objects = store.objects().size();
    worker(putResult(q, key, body))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.executionStatus").value("completed"));
    assertThat(store.objects()).hasSize(objects);

    // 다른 본문·다른 키 -> 409 IDEMPOTENCY_KEY_CONFLICT
    byte[] other = completedBody(q, fixture.comparison(), "extra");
    worker(putResult(q, ComparisonTestSupport.sha256Hex(other), other))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("IDEMPOTENCY_KEY_CONFLICT"));

    // 완료 후 같은 쌍을 다시 요청하면 200으로 이 실행을 돌려주고 발행하지 않는다
    queue.reset();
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
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.comparisonRunId").value(q.runId()));
    assertThat(queue.comparisonMessages()).isEmpty();
  }

  @Test
  void exposesNotObservedAsAnObservationStateNotAsAFix() throws Exception {
    Fixture fixture = support.fixture("secret-removed");
    Seeded s = support.seedPair(OWNER, fixture);
    Queued q = queuedRun(s);
    worker(get(q.base() + "/assessments/before")).andExpect(status().isOk());
    sendComparison(q, fixture.comparison()).andExpect(status().isCreated());

    mvc.perform(get(runUrl(s, q.runId())).with(user()))
        .andExpect(jsonPath("$.data.result.status").value("compared"))
        .andExpect(jsonPath("$.data.result.counts.beforeFindings").value(2))
        .andExpect(jsonPath("$.data.result.counts.afterFindings").value(1))
        .andExpect(jsonPath("$.data.result.counts.persisting").value(1))
        .andExpect(jsonPath("$.data.result.counts.notObserved").value(1))
        .andExpect(jsonPath("$.data.result.counts.newlyObserved").value(0))
        .andExpect(jsonPath("$.data.result.counts.inconclusive").value(0));
    MvcResult result =
        mvc.perform(get(runUrl(s, q.runId()) + "/result").with(user()))
            .andExpect(status().isOk())
            .andReturn();
    JsonNode comparison =
        mapper.readTree(result.getResponse().getContentAsString()).get("data").get("comparison");
    assertThat(comparison).isEqualTo(fixture.comparison());
    long notObserved =
        comparison
            .get("rechecks")
            .valueStream()
            .filter(e -> "not_observed".equals(e.get("status").asString()))
            .count();
    assertThat(notObserved).isEqualTo(1);
    assertThat(comparison.get("securityEquivalent").asString()).isEqualTo("not_claimed");
  }

  @Test
  void keepsEveryEntryInconclusiveWhenAScopeCouldNotBeChecked() throws Exception {
    Fixture fixture = support.fixture("unsupported-node");
    Seeded s = support.seedPair(OWNER, fixture);
    Queued q = queuedRun(s);
    worker(get(q.base() + "/assessments/before")).andExpect(status().isOk());
    sendComparison(q, fixture.comparison()).andExpect(status().isCreated());

    mvc.perform(get(runUrl(s, q.runId())).with(user()))
        .andExpect(jsonPath("$.data.result.status").value("inconclusive"))
        .andExpect(jsonPath("$.data.result.counts.notObserved").value(0))
        .andExpect(jsonPath("$.data.result.counts.inconclusive").value(6));
    MvcResult result = mvc.perform(get(runUrl(s, q.runId()) + "/result").with(user())).andReturn();
    JsonNode comparison =
        mapper.readTree(result.getResponse().getContentAsString()).get("data").get("comparison");
    // noneMatch/allMatch는 빈 배열에서도 통과하므로 항목 수를 먼저 고정한다.
    assertThat(comparison.get("rechecks").size())
        .isEqualTo(fixture.comparison().get("rechecks").size());
    assertThat(comparison.get("newFindings").size())
        .isEqualTo(fixture.comparison().get("newFindings").size());
    List<JsonNode> entries =
        Stream.concat(
                comparison.get("rechecks").valueStream(),
                comparison.get("newFindings").valueStream())
            .toList();
    assertThat(entries).hasSize(6);
    assertThat(entries)
        .noneMatch(e -> "not_observed".equals(e.get("status").asString()))
        .allMatch(e -> "inconclusive".equals(e.get("status").asString()));
  }

  @Test
  void acceptsAnInconclusiveComparisonForScansFromDifferentEngines() throws Exception {
    Fixture fixture = support.fixture("engine-changed");
    Seeded s = support.seedPair(OWNER, fixture);
    Queued q = queuedRun(s);
    worker(get(q.base() + "/assessments/before")).andExpect(status().isOk());
    byte[] body = completedBody(q, fixture.comparison());

    worker(putResult(q, ComparisonTestSupport.sha256Hex(body), body))
        .andExpect(status().isCreated());
    mvc.perform(get(runUrl(s, q.runId())).with(user()))
        .andExpect(jsonPath("$.data.result.status").value("inconclusive"))
        .andExpect(jsonPath("$.data.result.basis").value("incompatible_or_failed"))
        .andExpect(jsonPath("$.data.result.codes[0]").value("assessment_engine_changed"))
        .andExpect(jsonPath("$.data.result.counts.notObserved").value(0))
        .andExpect(jsonPath("$.data.result.counts.inconclusive").isNumber());
    assertThat(
            jdbc.sql(
                    "SELECT (SELECT engine_version FROM workflow_hub.scan_runs WHERE id = r.base_scan_run_id) <> (SELECT engine_version FROM workflow_hub.scan_runs WHERE id = r.target_scan_run_id) FROM workflow_hub.assessment_comparison_runs r WHERE r.id = :id")
                .param("id", q.runUuid())
                .query(Boolean.class)
                .single())
        .isTrue();
  }

  @Test
  void rejectsResultsThatDoNotMatchTheRecordedTask() throws Exception {
    Fixture fixture = support.fixture("persisting");
    Seeded s = support.seedPair(OWNER, fixture);
    Queued q = queuedRun(s);
    worker(get(q.base() + "/assessments/before")).andExpect(status().isOk());

    // 기준·대상 검사 ID가 다르다 -> 409
    ObjectNode wrongBase = envelope(q, "completed");
    wrongBase.put("baseScanRunId", UUID.randomUUID().toString());
    wrongBase.set("comparison", fixture.comparison());
    sendEnvelope(q, wrongBase)
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("RESULT_IDENTITY_MISMATCH"));
    ObjectNode wrongTarget = envelope(q, "completed");
    wrongTarget.put("targetScanRunId", UUID.randomUUID().toString());
    wrongTarget.set("comparison", fixture.comparison());
    sendEnvelope(q, wrongTarget)
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("RESULT_IDENTITY_MISMATCH"));

    // 본문의 taskId·attemptId가 경로와 다르다 -> 409
    ObjectNode wrongAttempt = envelope(q, "completed");
    wrongAttempt.put("attemptId", UUID.randomUUID().toString());
    wrongAttempt.set("comparison", fixture.comparison());
    sendEnvelope(q, wrongAttempt)
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("RESULT_IDENTITY_MISMATCH"));

    assertNothingStored(q);
  }

  @Test
  void rejectsContractViolationsAndStoresNothing() throws Exception {
    Fixture fixture = support.fixture("persisting");
    Seeded s = support.seedPair(OWNER, fixture);
    Queued q = queuedRun(s);
    worker(get(q.base() + "/assessments/before")).andExpect(status().isOk());

    // 안전 동등성을 주장한다
    ObjectNode claimed = copy(fixture.comparison());
    claimed.put("securityEquivalent", "claimed");
    sendComparison(q, claimed).andExpect(status().isUnprocessableContent()).andExpect(invalid());

    // 집계가 항목과 맞지 않는다
    ObjectNode wrongCounts = copy(fixture.comparison());
    ((ObjectNode) wrongCounts.get("counts")).put("persisting", 5);
    sendComparison(q, wrongCounts)
        .andExpect(status().isUnprocessableContent())
        .andExpect(invalid());

    // 임의 필드를 덧붙인다
    ObjectNode extra = copy(fixture.comparison());
    extra.put("verdict", "safe");
    sendComparison(q, extra).andExpect(status().isUnprocessableContent()).andExpect(invalid());

    // comparison이 객체가 아니다 / 없다
    ObjectNode notObject = envelope(q, "completed");
    notObject.put("comparison", "nope");
    sendEnvelope(q, notObject).andExpect(status().isUnprocessableContent());
    sendEnvelope(q, envelope(q, "completed")).andExpect(status().isUnprocessableContent());

    // beforeSha256 / afterSha256이 검사의 입력 해시와 다르다(계약 안에서는 유효한 값)
    ObjectNode wrongBefore = copy(fixture.comparison());
    String replaced = "f".repeat(64);
    rewriteHash(wrongBefore, "beforeSha256", fixture.baseScan().inputSha256(), replaced);
    sendComparison(q, wrongBefore).andExpect(status().isUnprocessableContent());
    ObjectNode wrongAfter = copy(fixture.comparison());
    rewriteHash(wrongAfter, "afterSha256", fixture.targetScan().inputSha256(), replaced);
    sendComparison(q, wrongAfter).andExpect(status().isUnprocessableContent());

    assertNothingStored(q);
  }

  @Test
  void downgradesToInconclusiveWhenOnlyTheScanRulesVersionDiffers() throws Exception {
    Fixture fixture = support.fixture("persisting");
    // 워커는 assessment 안의 버전만 보므로 compared를 낸다. 검사 실행의 규칙 버전이 다르면 서버가 요약을 inconclusive로 낮춘다.
    Fixture different =
        new Fixture(
            fixture.comparison(),
            fixture.baseScan(),
            fixture.targetScan().withRulesVersion("0.10.1"));
    Seeded s = support.seedPair(OWNER, different);
    Queued q = queuedRun(s);
    worker(get(q.base() + "/assessments/before")).andExpect(status().isOk());

    sendComparison(q, fixture.comparison()).andExpect(status().isCreated());

    mvc.perform(get(runUrl(s, q.runId())).with(user()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.executionStatus").value("completed"))
        .andExpect(jsonPath("$.data.result.status").value("inconclusive"))
        .andExpect(jsonPath("$.data.result.workerStatus").value("compared"))
        .andExpect(jsonPath("$.data.result.backendCodes[0]").value("scan_versions_changed"))
        .andExpect(jsonPath("$.data.result.backendCodes.length()").value(1))
        .andExpect(jsonPath("$.data.result.codes.length()").value(0));
    // 원문은 워커 출력 그대로 둔다.
    mvc.perform(get(runUrl(s, q.runId()) + "/result").with(user()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.comparison.status").value("compared"))
        .andExpect(jsonPath("$.data.status").value("inconclusive"))
        .andExpect(jsonPath("$.data.backendCodes[0]").value("scan_versions_changed"));
  }

  @Test
  void downgradesToInconclusiveWhenTheScanEngineVersionDiffers() throws Exception {
    Fixture fixture = support.fixture("persisting");
    Fixture different =
        new Fixture(
            fixture.comparison(),
            fixture.baseScan(),
            fixture.targetScan().withEngineVersion("0.9.0"));
    Seeded s = support.seedPair(OWNER, different);
    Queued q = queuedRun(s);
    worker(get(q.base() + "/assessments/before")).andExpect(status().isOk());

    sendComparison(q, fixture.comparison()).andExpect(status().isCreated());
    mvc.perform(get(runUrl(s, q.runId())).with(user()))
        .andExpect(jsonPath("$.data.result.status").value("inconclusive"))
        .andExpect(jsonPath("$.data.result.backendCodes[0]").value("scan_versions_changed"));
  }

  @Test
  void keepsTheWorkerStatusWhenTheScanVersionsMatch() throws Exception {
    Fixture fixture = support.fixture("persisting");
    Seeded s = support.seedPair(OWNER, fixture);
    Queued q = queuedRun(s);
    worker(get(q.base() + "/assessments/before")).andExpect(status().isOk());

    sendComparison(q, fixture.comparison()).andExpect(status().isCreated());
    mvc.perform(get(runUrl(s, q.runId())).with(user()))
        .andExpect(jsonPath("$.data.result.status").value("compared"))
        .andExpect(jsonPath("$.data.result.workerStatus").value("compared"))
        .andExpect(jsonPath("$.data.result.backendCodes.length()").value(0));
  }

  @Test
  void rejectsUnreadableOversizedAndMistypedResultBodies() throws Exception {
    Seeded s = support.seedPair(OWNER);
    Queued q = queuedRun(s);
    worker(get(q.base() + "/assessments/before")).andExpect(status().isOk());

    // Idempotency-Key 누락·형식 오류·본문 해시 불일치 -> 400
    byte[] body = failedBody(q, "failed", "comparison_failed", false);
    worker(put(q.base() + "/result").contentType(MediaType.APPLICATION_JSON).content(body))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("BAD_REQUEST"));
    worker(putResult(q, "not-a-hash", body)).andExpect(status().isBadRequest());
    worker(putResult(q, "a".repeat(64), body)).andExpect(status().isBadRequest());
    // JSON이 아닌 본문 -> 400
    byte[] garbage = "{not json".getBytes(StandardCharsets.UTF_8);
    worker(putResult(q, ComparisonTestSupport.sha256Hex(garbage), garbage))
        .andExpect(status().isBadRequest());
    // 다른 계약 버전·작업 종류·허용되지 않는 outcome -> 422
    for (String[] bad :
        new String[][] {
          {"contractVersion", "2.0.0"}, {"taskKind", "security_scan"}, {"outcome", "partial"}
        }) {
      ObjectNode e = envelope(q, "failed");
      e.set("error", mapper.readTree("{\"code\":\"comparison_failed\",\"retryable\":false}"));
      e.put(bad[0], bad[1]);
      sendEnvelope(q, e).andExpect(status().isUnprocessableContent());
    }

    // 크기 한도(기본 3 MiB) 초과 -> 413
    byte[] oversized = new byte[3 * 1024 * 1024 + 1];
    Arrays.fill(oversized, (byte) ' ');
    worker(putResult(q, ComparisonTestSupport.sha256Hex(oversized), oversized))
        .andExpect(status().isContentTooLarge())
        .andExpect(jsonPath("$.code").value("PAYLOAD_TOO_LARGE"));
    // Content-Type -> 415
    worker(
            put(q.base() + "/result")
                .header("Idempotency-Key", ComparisonTestSupport.sha256Hex(body))
                .contentType(MediaType.TEXT_PLAIN)
                .content(body))
        .andExpect(status().isUnsupportedMediaType());

    assertThat(runStatus(q.runId())).isEqualTo("running");
  }

  @Test
  void keepsTheRunRunningWhenTheResultCannotBeStored() throws Exception {
    Fixture fixture = support.fixture("persisting");
    Seeded s = support.seedPair(OWNER, fixture);
    Queued q = queuedRun(s);
    worker(get(q.base() + "/assessments/before")).andExpect(status().isOk());

    store.failPuts = true;
    sendComparison(q, fixture.comparison())
        .andExpect(status().isServiceUnavailable())
        .andExpect(jsonPath("$.code").value("STORAGE_UNAVAILABLE"));
    store.failPuts = false;
    assertThat(runStatus(q.runId())).isEqualTo("running");

    // 저장소가 돌아오면 같은 시도로 다시 제출할 수 있다
    sendComparison(q, fixture.comparison()).andExpect(status().isCreated());
    assertThat(runStatus(q.runId())).isEqualTo("completed");
  }

  @Test
  void requeuesRetryableFailuresUntilTheAttemptsRunOut() throws Exception {
    Seeded s = support.seedPair(OWNER);
    Queued q = queuedRun(s);
    worker(get(q.base() + "/assessments/before")).andExpect(status().isOk());

    // 재시도 가능 실패 + 남은 시도 -> 새 시도가 큐에 들어가고 실행은 queued
    byte[] first = failedBody(q, "failed", "comparison_failed", true);
    worker(putResult(q, ComparisonTestSupport.sha256Hex(first), first))
        .andExpect(status().isCreated())
        .andExpect(jsonPath("$.data.executionStatus").value("queued"));
    assertThat(runStatus(q.runId())).isEqualTo("queued");
    assertThat(queue.comparisonMessages()).hasSize(2);
    ComparisonTaskMessage second = queue.lastComparisonMessage();
    assertThat(second.taskId()).hasToString(q.runId());
    assertThat(second.attemptNumber()).isEqualTo(2);
    assertThat(second.attemptId()).isNotEqualTo(q.attemptId());
    assertThat(second.baseScanRunId()).isEqualTo(s.baseScan().scanRunId());
    assertThat(second.targetInputSha256()).isEqualTo(s.targetScan().inputSha256());
    assertThat(attemptStatus(q.attemptId())).isEqualTo("accepted");
    // 같은 키 재전송은 새 발행 없이 200
    worker(putResult(q, ComparisonTestSupport.sha256Hex(first), first))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.executionStatus").value("queued"));
    assertThat(queue.comparisonMessages()).hasSize(2);
    // 이전 시도는 더 쓸 수 없다
    worker(get(q.base() + "/assessments/after"))
        .andExpect(status().isGone())
        .andExpect(jsonPath("$.code").value("ATTEMPT_EXPIRED"));

    // 두 번째 시도를 시작해 한 번 더 실패 -> 세 번째 시도
    Queued q2 = q.next(second);
    worker(get(q2.base() + "/assessments/before")).andExpect(status().isOk());
    byte[] body2 = failedBody(q2, "failed", "comparison_failed", true);
    worker(putResult(q2, ComparisonTestSupport.sha256Hex(body2), body2))
        .andExpect(status().isCreated())
        .andExpect(jsonPath("$.data.executionStatus").value("queued"));
    assertThat(queue.comparisonMessages()).hasSize(3);

    // 마지막 시도(3/3)의 재시도 가능 실패는 더 큐에 넣지 않고 failed로 마감한다
    Queued q3 = q.next(queue.lastComparisonMessage());
    worker(get(q3.base() + "/assessments/before")).andExpect(status().isOk());
    byte[] body3 = failedBody(q3, "failed", "comparison_failed", true);
    worker(putResult(q3, ComparisonTestSupport.sha256Hex(body3), body3))
        .andExpect(status().isCreated())
        .andExpect(jsonPath("$.data.executionStatus").value("failed"));
    assertThat(queue.comparisonMessages()).hasSize(3);
    mvc.perform(get(runUrl(s, q.runId())).with(user()))
        .andExpect(jsonPath("$.data.executionStatus").value("failed"))
        .andExpect(jsonPath("$.data.error.code").value("comparison_failed"))
        .andExpect(jsonPath("$.data.error.retryable").value(false));
  }

  @Test
  void marksNonRetryableFailuresAndTimeoutsAsFinalAndAllowsANewRun() throws Exception {
    Seeded s = support.seedPair(OWNER);
    Queued q = queuedRun(s);
    worker(get(q.base() + "/assessments/before")).andExpect(status().isOk());

    byte[] body = failedBody(q, "failed", "comparison_failed", false);
    worker(putResult(q, ComparisonTestSupport.sha256Hex(body), body))
        .andExpect(status().isCreated())
        .andExpect(jsonPath("$.data.executionStatus").value("failed"));
    assertThat(queue.comparisonMessages()).hasSize(1);
    mvc.perform(get(runUrl(s, q.runId())).with(user()))
        .andExpect(jsonPath("$.data.executionStatus").value("failed"))
        .andExpect(jsonPath("$.data.result").value(org.hamcrest.Matchers.nullValue()))
        .andExpect(jsonPath("$.data.error.code").value("comparison_failed"))
        .andExpect(jsonPath("$.data.error.retryable").value(false))
        .andExpect(jsonPath("$.data.finishedAt").isNotEmpty());
    mvc.perform(get(runUrl(s, q.runId()) + "/result").with(user()))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("COMPARISON_NOT_COMPLETED"));

    // 실패한 쌍은 다시 요청하면 새 실행이 만들어진다
    MvcResult again = requestRun(s).andExpect(status().isAccepted()).andReturn();
    String newRunId =
        JsonPath.read(again.getResponse().getContentAsString(), "$.data.comparisonRunId");
    assertThat(newRunId).isNotEqualTo(q.runId());
    assertThat(queue.comparisonMessages()).hasSize(2);

    // 재시도 가능으로 표시해도 재시도 불가 코드(cancelled)는 큐에 넣지 않는다
    Queued q2 = q.next(queue.lastComparisonMessage());
    worker(get(q2.base() + "/assessments/before")).andExpect(status().isOk());
    byte[] cancelled = failedBody(q2, "failed", "cancelled", true);
    worker(putResult(q2, ComparisonTestSupport.sha256Hex(cancelled), cancelled))
        .andExpect(status().isCreated())
        .andExpect(jsonPath("$.data.executionStatus").value("failed"));
    assertThat(queue.comparisonMessages()).hasSize(2);

    // 시간 초과는 timed_out으로 마감한다
    MvcResult third = requestRun(s).andExpect(status().isAccepted()).andReturn();
    assertThat(
            JsonPath.<String>read(
                third.getResponse().getContentAsString(), "$.data.comparisonRunId"))
        .isNotEqualTo(newRunId);
    Queued q3 = q.next(queue.lastComparisonMessage());
    worker(get(q3.base() + "/assessments/before")).andExpect(status().isOk());
    byte[] timedOut = failedBody(q3, "timed_out", "comparison_timeout", true);
    worker(putResult(q3, ComparisonTestSupport.sha256Hex(timedOut), timedOut))
        .andExpect(status().isCreated())
        .andExpect(jsonPath("$.data.executionStatus").value("timed_out"));
    mvc.perform(get(runUrl(s, q3.runId())).with(user()))
        .andExpect(jsonPath("$.data.executionStatus").value("timed_out"))
        .andExpect(jsonPath("$.data.error.code").value("comparison_timeout"));
    assertThat(queue.comparisonMessages()).hasSize(3);
  }

  // 도우미

  /** 큐에 들어간 비교 한 건과 워커 경로. */
  private record Queued(ComparisonTaskMessage message, UUID workflowId) {
    String runId() {
      return message.taskId().toString();
    }

    UUID runUuid() {
      return message.taskId();
    }

    UUID attemptId() {
      return message.attemptId();
    }

    String base() {
      return WorkerComparisonTaskApiTests.base(runId(), attemptId());
    }

    Queued next(ComparisonTaskMessage nextMessage) {
      return new Queued(nextMessage, workflowId);
    }
  }

  private static String base(String runId, UUID attemptId) {
    return "/internal/worker/v1/comparison-tasks/" + runId + "/attempts/" + attemptId;
  }

  private static String base(UUID runId, UUID attemptId) {
    return base(runId.toString(), attemptId);
  }

  private Queued queuedRun(Seeded s) throws Exception {
    requestRun(s).andExpect(status().isAccepted());
    return new Queued(queue.lastComparisonMessage(), s.workflowId());
  }

  private ResultActions requestRun(Seeded s) throws Exception {
    return mvc.perform(
        post("/api/workflows/{w}/assessment-comparisons", s.workflowId())
            .with(user())
            .contentType(MediaType.APPLICATION_JSON)
            .content(
                "{\"baseVersionId\":\""
                    + s.baseVersionId()
                    + "\",\"targetVersionId\":\""
                    + s.targetVersionId()
                    + "\"}"));
  }

  private static RequestPostProcessor user() {
    return jwt().jwt(token -> token.subject(OWNER));
  }

  private ResultActions worker(
      org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder builder)
      throws Exception {
    return mvc.perform(builder.header("Authorization", "Bearer " + TOKEN));
  }

  private static org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder
      putResult(Queued q, String key, byte[] body) {
    return put(q.base() + "/result")
        .header("Idempotency-Key", key)
        .contentType(MediaType.APPLICATION_JSON)
        .content(body);
  }

  private static org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder
      resultRequest(Queued q, byte[] body) {
    return putResult(q, ComparisonTestSupport.sha256Hex(body), body);
  }

  private ResultActions sendEnvelope(Queued q, ObjectNode envelope) throws Exception {
    byte[] body = mapper.writeValueAsBytes(envelope);
    return worker(putResult(q, ComparisonTestSupport.sha256Hex(body), body));
  }

  private ResultActions sendComparison(Queued q, JsonNode comparison) throws Exception {
    byte[] body = completedBody(q, comparison);
    return worker(putResult(q, ComparisonTestSupport.sha256Hex(body), body));
  }

  private ObjectNode envelope(Queued q, String outcome) {
    ObjectNode node = mapper.createObjectNode();
    node.put("contractVersion", "1.0.0");
    node.put("taskKind", "assessment_comparison");
    node.put("taskId", q.runId());
    node.put("attemptId", q.attemptId().toString());
    node.put("baseScanRunId", q.message().baseScanRunId().toString());
    node.put("targetScanRunId", q.message().targetScanRunId().toString());
    node.put("outcome", outcome);
    return node;
  }

  private byte[] completedBody(Queued q, JsonNode comparison) {
    ObjectNode node = envelope(q, "completed");
    node.set("comparison", comparison);
    return mapper.writeValueAsBytes(node);
  }

  /** 요청 본문 해시가 달라지도록 최상위에 필드를 하나 더 붙인다. */
  private byte[] completedBody(Queued q, JsonNode comparison, String extraField) {
    ObjectNode node = envelope(q, "completed");
    node.set("comparison", comparison);
    node.put(extraField, true);
    return mapper.writeValueAsBytes(node);
  }

  private byte[] failedBody(Queued q, String outcome, String code, boolean retryable) {
    ObjectNode node = envelope(q, outcome);
    ObjectNode error = node.putObject("error");
    error.put("code", code);
    error.put("retryable", retryable);
    return mapper.writeValueAsBytes(node);
  }

  private static ObjectNode copy(JsonNode node) {
    return (ObjectNode) node.deepCopy();
  }

  private static void rewriteHash(ObjectNode comparison, String field, String from, String to) {
    comparison.put(field, to);
    // 루트 파일 대응의 해시도 함께 바꿔 계약 내부 일관성은 유지한다.
    for (JsonNode pair : comparison.get("files")) {
      String side = "beforeSha256".equals(field) ? "before" : "after";
      JsonNode ref = pair.get(side);
      if (ref != null && !ref.isNull() && from.equals(ref.get("inputSha256").asString())) {
        ((ObjectNode) ref).put("inputSha256", to);
      }
    }
  }

  private org.springframework.test.web.servlet.ResultMatcher invalid() {
    return jsonPath("$.code").value("INVALID_RESULT");
  }

  /** 거절된 결과는 객체도 요약도 남기지 않고 실행·시도를 그대로 둔다. */
  private void assertNothingStored(Queued q) {
    assertThat(store.objects().keySet()).noneMatch(key -> key.startsWith("comparison-results/"));
    assertThat(runStatus(q.runId())).isEqualTo("running");
    assertThat(attemptStatus(q.attemptId())).isEqualTo("running");
    assertThat(
            jdbc.sql(
                    "SELECT result_s3_key IS NULL AND comparison_status IS NULL FROM workflow_hub.assessment_comparison_runs WHERE id = :id")
                .param("id", q.runUuid())
                .query(Boolean.class)
                .single())
        .isTrue();
    assertThat(
            jdbc.sql(
                    "SELECT count(*) FROM workflow_hub.pending_objects WHERE object_key LIKE 'comparison-results/%'")
                .query(Long.class)
                .single())
        .isZero();
  }

  private long pendingObjectCount(String key) {
    return jdbc.sql("SELECT count(*) FROM workflow_hub.pending_objects WHERE object_key = :key")
        .param("key", key)
        .query(Long.class)
        .single();
  }

  private static String runUrl(Seeded s, String runId) {
    return "/api/workflows/" + s.workflowId() + "/assessment-comparisons/" + runId;
  }

  private String runStatus(String runId) {
    return jdbc.sql(
            "SELECT execution_status FROM workflow_hub.assessment_comparison_runs WHERE id = :id")
        .param("id", UUID.fromString(runId))
        .query(String.class)
        .single();
  }

  private String attemptStatus(UUID attemptId) {
    return jdbc.sql("SELECT status FROM workflow_hub.assessment_comparison_attempts WHERE id = :id")
        .param("id", attemptId)
        .query(String.class)
        .single();
  }

  private OffsetDateTime leaseOf(UUID attemptId) {
    return jdbc.sql(
            "SELECT lease_expires_at FROM workflow_hub.assessment_comparison_attempts WHERE id = :id")
        .param("id", attemptId)
        .query((rs, i) -> rs.getObject(1, OffsetDateTime.class))
        .single();
  }

  private void expireLease(UUID attemptId) {
    jdbc.sql(
            "UPDATE workflow_hub.assessment_comparison_attempts SET lease_expires_at = clock_timestamp() - interval '5 seconds' WHERE id = :id")
        .param("id", attemptId)
        .update();
  }
}
