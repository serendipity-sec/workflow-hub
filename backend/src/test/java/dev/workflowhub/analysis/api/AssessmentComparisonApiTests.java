package dev.workflowhub.analysis.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.nullValue;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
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
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import tools.jackson.databind.json.JsonMapper;

/** 소유자용 assessment 비교 API의 인가·검증·생성/재사용·발행 실패 테스트(#63). */
@SpringBootTest
@AutoConfigureMockMvc
@Import({PostgresTestConfiguration.class, ScanApiTests.TestDoublesConfiguration.class})
class AssessmentComparisonApiTests {
  private static final String OWNER = "comparison-owner";
  private static final String OTHER = "comparison-other-owner";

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
  void requiresAuthentication() throws Exception {
    Seeded s = support.seedPair(OWNER);
    mvc.perform(
            post("/api/workflows/{w}/assessment-comparisons", s.workflowId())
                .contentType(MediaType.APPLICATION_JSON)
                .content(body(s.baseVersionId(), s.targetVersionId())))
        .andExpect(status().isUnauthorized());
    mvc.perform(
            get("/api/workflows/{w}/assessment-comparisons/{c}", s.workflowId(), UUID.randomUUID()))
        .andExpect(status().isUnauthorized());
    mvc.perform(
            get(
                "/api/workflows/{w}/assessment-comparisons/{c}/result",
                s.workflowId(),
                UUID.randomUUID()))
        .andExpect(status().isUnauthorized());
    assertThat(queue.comparisonMessages()).isEmpty();
  }

  @Test
  void hidesWorkflowsAndVersionsThatAreNotAvailableToTheCaller() throws Exception {
    Seeded s = support.seedPair(OWNER);

    // 다른 소유자의 워크플로
    request(OTHER, s.workflowId(), s.baseVersionId(), s.targetVersionId())
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("WORKFLOW_NOT_FOUND"));
    // 존재하지 않는 워크플로·버전
    request(OWNER, UUID.randomUUID(), s.baseVersionId(), s.targetVersionId())
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("WORKFLOW_NOT_FOUND"));
    request(OWNER, s.workflowId(), UUID.randomUUID(), s.targetVersionId())
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("WORKFLOW_VERSION_NOT_FOUND"));
    request(OWNER, s.workflowId(), s.baseVersionId(), UUID.randomUUID())
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("WORKFLOW_VERSION_NOT_FOUND"));
    // 경로의 workflowId가 UUID가 아니다
    mvc.perform(
            post("/api/workflows/not-a-uuid/assessment-comparisons")
                .with(user(OWNER))
                .contentType(MediaType.APPLICATION_JSON)
                .content(body(s.baseVersionId(), s.targetVersionId())))
        .andExpect(status().isNotFound());

    // 같은 소유자의 다른 워크플로에 속한 버전
    Seeded foreign = support.seedPair(OWNER);
    request(OWNER, s.workflowId(), s.baseVersionId(), foreign.targetVersionId())
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("WORKFLOW_VERSION_NOT_FOUND"));

    assertThat(queue.comparisonMessages()).isEmpty();
    assertThat(runCount()).isZero();
  }

  @Test
  void rejectsDeletedBaseVersionDeletedTargetVersionAndDeletedWorkflow() throws Exception {
    Seeded baseDeleted = support.seedPair(OWNER);
    mvc.perform(
            delete(
                    "/api/workflows/{w}/versions/{v}",
                    baseDeleted.workflowId(),
                    baseDeleted.baseVersionId())
                .with(user(OWNER)))
        .andExpect(status().isOk());
    request(
            OWNER,
            baseDeleted.workflowId(),
            baseDeleted.baseVersionId(),
            baseDeleted.targetVersionId())
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("WORKFLOW_VERSION_NOT_FOUND"));

    Seeded targetDeleted = support.seedPair(OWNER);
    mvc.perform(
            delete(
                    "/api/workflows/{w}/versions/{v}",
                    targetDeleted.workflowId(),
                    targetDeleted.targetVersionId())
                .with(user(OWNER)))
        .andExpect(status().isOk());
    request(
            OWNER,
            targetDeleted.workflowId(),
            targetDeleted.baseVersionId(),
            targetDeleted.targetVersionId())
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("WORKFLOW_VERSION_NOT_FOUND"));

    Seeded workflowDeleted = support.seedPair(OWNER);
    mvc.perform(delete("/api/workflows/{w}", workflowDeleted.workflowId()).with(user(OWNER)))
        .andExpect(status().isOk());
    request(
            OWNER,
            workflowDeleted.workflowId(),
            workflowDeleted.baseVersionId(),
            workflowDeleted.targetVersionId())
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("WORKFLOW_NOT_FOUND"));

    assertThat(queue.comparisonMessages()).isEmpty();
    assertThat(runCount()).isZero();
  }

  @Test
  void hidesExistingRunsOnceTheCallerCannotSeeThemAnymore() throws Exception {
    Seeded s = support.seedPair(OWNER);
    String runId = createRun(s);

    mvc.perform(get(runUrl(s, runId)).with(user(OTHER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("COMPARISON_NOT_FOUND"));
    mvc.perform(get(runUrl(s, runId) + "/result").with(user(OTHER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("COMPARISON_NOT_FOUND"));
    mvc.perform(get(runUrl(s, UUID.randomUUID().toString())).with(user(OWNER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("COMPARISON_NOT_FOUND"));
    mvc.perform(get(runUrl(s, "not-a-uuid")).with(user(OWNER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("COMPARISON_NOT_FOUND"));
    mvc.perform(
            get("/api/workflows/{w}/assessment-comparisons/{c}", UUID.randomUUID(), runId)
                .with(user(OWNER)))
        .andExpect(status().isNotFound());

    // 기준 버전이 삭제되면 이미 만든 실행도 보이지 않는다.
    mvc.perform(
            delete("/api/workflows/{w}/versions/{v}", s.workflowId(), s.baseVersionId())
                .with(user(OWNER)))
        .andExpect(status().isOk());
    mvc.perform(get(runUrl(s, runId)).with(user(OWNER))).andExpect(status().isNotFound());
    mvc.perform(get(runUrl(s, runId) + "/result").with(user(OWNER)))
        .andExpect(status().isNotFound());
  }

  @Test
  void rejectsMalformedRequests() throws Exception {
    Seeded s = support.seedPair(OWNER);
    String url = "/api/workflows/" + s.workflowId() + "/assessment-comparisons";

    // 같은 버전
    request(OWNER, s.workflowId(), s.baseVersionId(), s.baseVersionId())
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("SAME_VERSION_COMPARISON"));
    // UUID가 아님
    send(url, "{\"baseVersionId\":\"nope\",\"targetVersionId\":\"" + s.targetVersionId() + "\"}")
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("BAD_REQUEST"));
    // 필드 누락·빈 값
    send(url, "{\"baseVersionId\":\"" + s.baseVersionId() + "\"}")
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("BAD_REQUEST"));
    send(url, "{}").andExpect(status().isBadRequest());
    send(url, "{\"baseVersionId\":\"\",\"targetVersionId\":\"\"}")
        .andExpect(status().isBadRequest());
    send(url, "{\"baseVersionId\":1,\"targetVersionId\":2}").andExpect(status().isBadRequest());
    // 깨진 JSON, 배열, 빈 본문
    send(url, "{not json").andExpect(status().isBadRequest());
    send(url, "[]").andExpect(status().isBadRequest());
    mvc.perform(post(url).with(user(OWNER)).contentType(MediaType.APPLICATION_JSON))
        .andExpect(status().isBadRequest());
    // JSON이 아닌 Content-Type
    mvc.perform(post(url).with(user(OWNER)).contentType(MediaType.TEXT_PLAIN).content("x"))
        .andExpect(status().isUnsupportedMediaType());

    assertThat(queue.comparisonMessages()).isEmpty();
    assertThat(runCount()).isZero();
  }

  @Test
  void requiresACompletedScanForBothVersions() throws Exception {
    UUID workflowId = support.workflow(OWNER);
    UUID base = support.version(workflowId, "v1");
    UUID target = support.version(workflowId, "v2");

    // 검사가 전혀 없다
    request(OWNER, workflowId, base, target)
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("COMPLETED_SCAN_REQUIRED"))
        .andExpect(jsonPath("$.details.missing[0]").value("base"))
        .andExpect(jsonPath("$.details.missing[1]").value("target"));

    // 기준만 completed, 대상은 failed·running뿐
    support.scan(workflowId, base, "completed", support.fixtureLikeScan());
    support.scan(workflowId, target, "failed", support.fixtureLikeScan());
    request(OWNER, workflowId, base, target)
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.details.missing.length()").value(1))
        .andExpect(jsonPath("$.details.missing[0]").value("target"));
    support.scan(workflowId, target, "running", support.fixtureLikeScan());
    request(OWNER, workflowId, base, target)
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.details.missing[0]").value("target"));

    // 방향이 바뀌어도 부족한 쪽이 base로 보고된다
    request(OWNER, workflowId, target, base)
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.details.missing[0]").value("base"));

    assertThat(queue.comparisonMessages()).isEmpty();
    assertThat(runCount()).isZero();
  }

  @Test
  void createsReusesAndRecreatesRunsPerScanPair() throws Exception {
    Seeded s = support.seedPair(OWNER);

    // 새 실행 -> 202, 메시지 정확히 한 건
    MvcResult created =
        request(OWNER, s.workflowId(), s.baseVersionId(), s.targetVersionId())
            .andExpect(status().isAccepted())
            .andExpect(jsonPath("$.data.executionStatus").value("queued"))
            .andExpect(jsonPath("$.data.workflowId").value(s.workflowId().toString()))
            .andExpect(jsonPath("$.data.base.versionId").value(s.baseVersionId().toString()))
            .andExpect(jsonPath("$.data.base.versionLabel").value("v1"))
            .andExpect(jsonPath("$.data.base.scanRunId").value(s.baseScan().scanRunId().toString()))
            .andExpect(jsonPath("$.data.target.versionLabel").value("v2"))
            .andExpect(
                jsonPath("$.data.target.scanRunId").value(s.targetScan().scanRunId().toString()))
            .andExpect(jsonPath("$.data.result").value(nullValue()))
            .andExpect(jsonPath("$.data.error").value(nullValue()))
            .andExpect(jsonPath("$.data.startedAt").value(nullValue()))
            .andReturn();
    String runId =
        JsonPath.read(created.getResponse().getContentAsString(), "$.data.comparisonRunId");
    assertThat(queue.comparisonMessages()).hasSize(1);
    ComparisonTaskMessage message = queue.lastComparisonMessage();
    assertThat(message.taskKind()).isEqualTo("assessment_comparison");
    assertThat(message.contractVersion()).isEqualTo("1.0.0");
    assertThat(message.taskId()).hasToString(runId);
    assertThat(message.baseScanRunId()).isEqualTo(s.baseScan().scanRunId());
    assertThat(message.targetScanRunId()).isEqualTo(s.targetScan().scanRunId());
    assertThat(message.baseInputSha256()).isEqualTo(s.baseScan().inputSha256());
    assertThat(message.targetInputSha256()).isEqualTo(s.targetScan().inputSha256());
    assertThat(message.attemptNumber()).isEqualTo(1);
    assertThat(message.maxAttempts()).isEqualTo(3);
    assertThat(message.attemptId()).isNotNull();
    assertThat(message.enqueuedAt()).isNotNull();
    // 발행 확인이 시도 행에 기록된다
    assertThat(
            jdbc.sql(
                    "SELECT dispatched_at IS NOT NULL FROM workflow_hub.assessment_comparison_attempts WHERE id = :id")
                .param("id", message.attemptId())
                .query(Boolean.class)
                .single())
        .isTrue();

    // 큐에 있는 동안 같은 쌍을 다시 요청 -> 202 같은 id, 메시지 없음
    request(OWNER, s.workflowId(), s.baseVersionId(), s.targetVersionId())
        .andExpect(status().isAccepted())
        .andExpect(jsonPath("$.data.comparisonRunId").value(runId));
    assertThat(queue.comparisonMessages()).hasSize(1);

    // 폴링 조회
    mvc.perform(get(runUrl(s, runId)).with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.comparisonRunId").value(runId))
        .andExpect(jsonPath("$.data.executionStatus").value("queued"));

    // running 중에도 같은 실행을 202로 돌려준다
    setRunStatus(runId, "running");
    request(OWNER, s.workflowId(), s.baseVersionId(), s.targetVersionId())
        .andExpect(status().isAccepted())
        .andExpect(jsonPath("$.data.comparisonRunId").value(runId))
        .andExpect(jsonPath("$.data.executionStatus").value("running"));
    assertThat(queue.comparisonMessages()).hasSize(1);

    // 방향이 반대인 쌍은 다른 비교다
    request(OWNER, s.workflowId(), s.targetVersionId(), s.baseVersionId())
        .andExpect(status().isAccepted())
        .andExpect(jsonPath("$.data.comparisonRunId").value(org.hamcrest.Matchers.not(runId)));
    assertThat(queue.comparisonMessages()).hasSize(2);
    UUID reversed = queue.lastComparisonMessage().taskId();
    queue.reset();

    // completed 후 같은 쌍 -> 200 같은 id, 메시지 없음
    markCompleted(runId);
    request(OWNER, s.workflowId(), s.baseVersionId(), s.targetVersionId())
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.comparisonRunId").value(runId))
        .andExpect(jsonPath("$.data.executionStatus").value("completed"))
        .andExpect(jsonPath("$.data.result.status").value("compared"))
        .andExpect(jsonPath("$.data.result.basis").value("same_assessment_contract"))
        .andExpect(jsonPath("$.data.result.counts.notObserved").value(2))
        .andExpect(jsonPath("$.data.result.codes.length()").value(0))
        .andExpect(
            jsonPath("$.data.result.limitations.scope").value("all_reported_static_findings"))
        .andExpect(jsonPath("$.data.result.limitations.execution").value("not_run"))
        .andExpect(jsonPath("$.data.result.limitations.behaviorPreserved").value("not_verified"))
        .andExpect(jsonPath("$.data.result.limitations.exploitBlocked").value("not_verified"))
        .andExpect(jsonPath("$.data.result.limitations.securityEquivalent").value("not_claimed"));
    assertThat(queue.comparisonMessages()).isEmpty();

    // 대상 버전에 새 completed 검사가 생기면 다른 쌍이므로 새 실행 -> 202, 메시지 한 건
    var newerTarget =
        support.scan(s.workflowId(), s.targetVersionId(), "completed", support.fixtureLikeScan());
    MvcResult second =
        request(OWNER, s.workflowId(), s.baseVersionId(), s.targetVersionId())
            .andExpect(status().isAccepted())
            .andExpect(jsonPath("$.data.executionStatus").value("queued"))
            .andExpect(
                jsonPath("$.data.target.scanRunId").value(newerTarget.scanRunId().toString()))
            .andReturn();
    String secondId =
        JsonPath.read(second.getResponse().getContentAsString(), "$.data.comparisonRunId");
    assertThat(secondId).isNotEqualTo(runId).isNotEqualTo(reversed.toString());
    assertThat(queue.comparisonMessages()).hasSize(1);
    assertThat(queue.lastComparisonMessage().targetScanRunId()).isEqualTo(newerTarget.scanRunId());
    assertThat(queue.lastComparisonMessage().targetInputSha256())
        .isEqualTo(newerTarget.inputSha256());
    queue.reset();

    // failed 실행만 남은 쌍은 새 실행 -> 202, 메시지 한 건
    jdbc.sql(
            "UPDATE workflow_hub.assessment_comparison_runs SET execution_status = 'failed', error_code = 'x', error_message = 'x', error_retryable = false, finished_at = clock_timestamp() WHERE id = :id")
        .param("id", UUID.fromString(secondId))
        .update();
    MvcResult third =
        request(OWNER, s.workflowId(), s.baseVersionId(), s.targetVersionId())
            .andExpect(status().isAccepted())
            .andExpect(jsonPath("$.data.executionStatus").value("queued"))
            .andReturn();
    String thirdId =
        JsonPath.read(third.getResponse().getContentAsString(), "$.data.comparisonRunId");
    assertThat(thirdId).isNotEqualTo(secondId);
    assertThat(queue.comparisonMessages()).hasSize(1);
    // 이전 failed 실행의 오류 정보는 그 실행에 그대로 남는다
    mvc.perform(get(runUrl(s, secondId)).with(user(OWNER)))
        .andExpect(jsonPath("$.data.executionStatus").value("failed"))
        .andExpect(jsonPath("$.data.error.code").value("x"));
  }

  @Test
  void usesTheMostRecentCompletedScanOfEachVersion() throws Exception {
    Seeded s = support.seedPair(OWNER);
    var newerBase =
        support.scan(s.workflowId(), s.baseVersionId(), "completed", support.fixtureLikeScan());
    // 더 새로운 failed 검사는 입력이 되지 않는다
    support.scan(s.workflowId(), s.baseVersionId(), "failed", support.fixtureLikeScan());

    request(OWNER, s.workflowId(), s.baseVersionId(), s.targetVersionId())
        .andExpect(status().isAccepted())
        .andExpect(jsonPath("$.data.base.scanRunId").value(newerBase.scanRunId().toString()))
        .andExpect(
            jsonPath("$.data.target.scanRunId").value(s.targetScan().scanRunId().toString()));
    assertThat(queue.lastComparisonMessage().baseScanRunId()).isEqualTo(newerBase.scanRunId());
    assertThat(queue.lastComparisonMessage().baseInputSha256()).isEqualTo(newerBase.inputSha256());
  }

  @Test
  void failsTheRunAndAllowsRetryWhenTheQueueDefinitelyRejectsTheFirstDispatch() throws Exception {
    Seeded s = support.seedPair(OWNER);

    queue.rejectEnqueue = true;
    request(OWNER, s.workflowId(), s.baseVersionId(), s.targetVersionId())
        .andExpect(status().isServiceUnavailable())
        .andExpect(jsonPath("$.code").value("COMPARISON_DISPATCH_UNAVAILABLE"));
    assertThat(queue.comparisonMessages()).isEmpty();
    var failed =
        jdbc.sql(
                "SELECT id, execution_status, error_code, error_retryable FROM workflow_hub.assessment_comparison_runs")
            .query(
                (rs, i) ->
                    new String[] {
                      rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4)
                    })
            .single();
    assertThat(failed[1]).isEqualTo("failed");
    assertThat(failed[2]).isEqualTo("comparison_dispatch_failed");
    assertThat(failed[3]).isEqualTo("f");
    mvc.perform(get(runUrl(s, failed[0])).with(user(OWNER)))
        .andExpect(jsonPath("$.data.executionStatus").value("failed"))
        .andExpect(jsonPath("$.data.error.code").value("comparison_dispatch_failed"))
        .andExpect(jsonPath("$.data.error.retryable").value(false));

    // 큐가 복구되면 같은 쌍을 다시 요청할 수 있다
    queue.rejectEnqueue = false;
    request(OWNER, s.workflowId(), s.baseVersionId(), s.targetVersionId())
        .andExpect(status().isAccepted())
        .andExpect(jsonPath("$.data.comparisonRunId").value(org.hamcrest.Matchers.not(failed[0])))
        .andExpect(jsonPath("$.data.executionStatus").value("queued"));
    assertThat(queue.comparisonMessages()).hasSize(1);
  }

  @Test
  void keepsTheRunWhenTheDispatchOutcomeIsUnknown() throws Exception {
    Seeded s = support.seedPair(OWNER);

    queue.failEnqueue = true;
    MvcResult result =
        request(OWNER, s.workflowId(), s.baseVersionId(), s.targetVersionId())
            .andExpect(status().isAccepted())
            .andExpect(jsonPath("$.data.executionStatus").value("queued"))
            .andReturn();
    String runId =
        JsonPath.read(result.getResponse().getContentAsString(), "$.data.comparisonRunId");
    assertThat(queue.comparisonMessages()).isEmpty();
    // 발행이 확인되지 않은 시도로 남아 회수기가 다시 보낼 수 있다
    assertThat(
            jdbc.sql(
                    "SELECT dispatched_at IS NULL AND dispatch_attempted_at = created_at FROM workflow_hub.assessment_comparison_attempts WHERE comparison_run_id = :id")
                .param("id", UUID.fromString(runId))
                .query(Boolean.class)
                .single())
        .isTrue();

    // 같은 쌍을 다시 요청해도 같은 실행이고 새 발행은 없다
    queue.failEnqueue = false;
    request(OWNER, s.workflowId(), s.baseVersionId(), s.targetVersionId())
        .andExpect(status().isAccepted())
        .andExpect(jsonPath("$.data.comparisonRunId").value(runId));
    assertThat(queue.comparisonMessages()).isEmpty();
  }

  @Test
  void rejectsResultBeforeTheComparisonCompletes() throws Exception {
    Seeded s = support.seedPair(OWNER);
    String runId = createRun(s);

    mvc.perform(get(runUrl(s, runId) + "/result").with(user(OWNER)))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("COMPARISON_NOT_COMPLETED"));
  }

  @Test
  void reportsStorageOutageAndPurgedResultsWhenReadingTheResult() throws Exception {
    Seeded s = support.seedPair(OWNER);
    String runId = createRun(s);
    markCompleted(runId);

    // 결과 키가 없으면(정리됨) 404
    mvc.perform(get(runUrl(s, runId) + "/result").with(user(OWNER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("COMPARISON_RESULT_NOT_FOUND"));

    // 키는 있지만 객체를 읽을 수 없으면 503
    jdbc.sql(
            "UPDATE workflow_hub.assessment_comparison_runs SET result_s3_key = 'comparison-results/missing.json' WHERE id = :id")
        .param("id", UUID.fromString(runId))
        .update();
    mvc.perform(get(runUrl(s, runId) + "/result").with(user(OWNER)))
        .andExpect(status().isServiceUnavailable())
        .andExpect(jsonPath("$.code").value("STORAGE_UNAVAILABLE"));

    // 정상 객체는 그대로 돌려준다
    store.put("comparison-results/ok.json", "{\"comparisonVersion\":\"1.0.0\"}".getBytes());
    jdbc.sql(
            "UPDATE workflow_hub.assessment_comparison_runs SET result_s3_key = 'comparison-results/ok.json' WHERE id = :id")
        .param("id", UUID.fromString(runId))
        .update();
    mvc.perform(get(runUrl(s, runId) + "/result").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.comparisonRunId").value(runId))
        .andExpect(jsonPath("$.data.comparison.comparisonVersion").value("1.0.0"));
  }

  // 도우미

  private static RequestPostProcessor user(String owner) {
    return jwt().jwt(token -> token.subject(owner));
  }

  private ResultActions request(String owner, UUID workflowId, UUID base, UUID target)
      throws Exception {
    return send(
        "/api/workflows/" + workflowId + "/assessment-comparisons", owner, body(base, target));
  }

  private ResultActions send(String url, String json) throws Exception {
    return send(url, OWNER, json);
  }

  private ResultActions send(String url, String owner, String json) throws Exception {
    return mvc.perform(
        post(url).with(user(owner)).contentType(MediaType.APPLICATION_JSON).content(json));
  }

  private static String body(UUID base, UUID target) {
    return "{\"baseVersionId\":\"" + base + "\",\"targetVersionId\":\"" + target + "\"}";
  }

  private static String runUrl(Seeded s, String runId) {
    return "/api/workflows/" + s.workflowId() + "/assessment-comparisons/" + runId;
  }

  private String createRun(Seeded s) throws Exception {
    MvcResult result =
        request(OWNER, s.workflowId(), s.baseVersionId(), s.targetVersionId())
            .andExpect(status().isAccepted())
            .andReturn();
    return JsonPath.read(result.getResponse().getContentAsString(), "$.data.comparisonRunId");
  }

  private long runCount() {
    return jdbc.sql("SELECT count(*) FROM workflow_hub.assessment_comparison_runs")
        .query(Long.class)
        .single();
  }

  private void setRunStatus(String runId, String status) {
    jdbc.sql(
            "UPDATE workflow_hub.assessment_comparison_runs SET execution_status = :status WHERE id = :id")
        .param("status", status)
        .param("id", UUID.fromString(runId))
        .update();
  }

  /** 워커 흐름 없이 completed 요약만 직접 기록한다. 워커 흐름은 WorkerComparisonTaskApiTests가 검증한다. */
  private void markCompleted(String runId) {
    jdbc.sql(
            """
            UPDATE workflow_hub.assessment_comparison_runs
            SET execution_status = 'completed', comparison_version = '1.0.0',
                comparison_status = 'compared', basis = 'same_assessment_contract',
                count_before_findings = 3, count_after_findings = 2, count_persisting = 1,
                count_not_observed = 2, count_newly_observed = 0, count_inconclusive = 0,
                codes = ARRAY[]::text[], worker_comparison_status = 'compared',
                backend_codes = ARRAY[]::text[], finished_at = clock_timestamp()
            WHERE id = :id
            """)
        .param("id", UUID.fromString(runId))
        .update();
  }
}
