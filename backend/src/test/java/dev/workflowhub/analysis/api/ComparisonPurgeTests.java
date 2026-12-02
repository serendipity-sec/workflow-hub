package dev.workflowhub.analysis.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.workflowhub.PostgresTestConfiguration;
import dev.workflowhub.analysis.api.ComparisonTestSupport.Seeded;
import dev.workflowhub.analysis.api.ComparisonTestSupport.SeededScan;
import dev.workflowhub.analysis.queue.InMemoryScanTaskQueue;
import dev.workflowhub.workflow.service.WorkflowObjectCleanup;
import dev.workflowhub.workflow.service.WorkflowVersionPurge;
import dev.workflowhub.workflow.storage.InMemoryWorkflowObjectStore;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import tools.jackson.databind.json.JsonMapper;

/** 버전 purge·객체 정리가 assessment 비교 결과 객체를 다루는 방식 테스트(#63). */
@SpringBootTest
@AutoConfigureMockMvc
@Import({PostgresTestConfiguration.class, ScanApiTests.TestDoublesConfiguration.class})
class ComparisonPurgeTests {
  private static final String OWNER = "comparison-purge-owner";
  private static final byte[] RESULT =
      "{\"comparisonVersion\":\"1.0.0\"}".getBytes(StandardCharsets.UTF_8);

  @Autowired MockMvc mvc;
  @Autowired JdbcClient jdbc;
  @Autowired InMemoryWorkflowObjectStore store;
  @Autowired InMemoryScanTaskQueue queue;
  @Autowired JsonMapper mapper;
  @Autowired WorkflowVersionPurge purge;
  @Autowired WorkflowObjectCleanup cleanup;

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
  void purgingTheBaseVersionDeletesTheComparisonResultObjectAndClearsItsKey() throws Exception {
    Seeded s = support.seedPair(OWNER);
    UUID runId = completedComparison(s, s.baseScan(), s.targetScan());
    String key = resultKey(runId);
    String originalKey = originalKey(s.baseVersionId());
    store.put(originalKey, new byte[100]);

    deleteAndExpire(s.workflowId(), s.baseVersionId());
    purge.purgeDue();

    assertThat(store.objects()).doesNotContainKey(key).doesNotContainKey(originalKey);
    assertThat(resultKey(runId)).isNull();
    // 요약과 상태는 남는다
    assertThat(runStatus(runId)).isEqualTo("completed");
    assertThat(purged(s.baseVersionId())).isTrue();
    // 다른 버전과 그 검사 결과는 그대로다
    assertThat(purged(s.targetVersionId())).isFalse();
    assertThat(store.objects()).containsKey(s.targetScan().assessmentKey());
  }

  @Test
  void purgingTheTargetVersionDeletesTheComparisonResultObjectAndClearsItsKey() throws Exception {
    Seeded s = support.seedPair(OWNER);
    UUID runId = completedComparison(s, s.baseScan(), s.targetScan());
    String key = resultKey(runId);

    deleteAndExpire(s.workflowId(), s.targetVersionId());
    purge.purgeDue();

    assertThat(store.objects()).doesNotContainKey(key);
    assertThat(resultKey(runId)).isNull();
    assertThat(runStatus(runId)).isEqualTo("completed");
    assertThat(purged(s.targetVersionId())).isTrue();
    assertThat(purged(s.baseVersionId())).isFalse();
    assertThat(store.objects()).containsKey(s.baseScan().assessmentKey());
  }

  @Test
  void aComparisonThatOnlyReferencesOtherAliveVersionsKeepsItsObject() throws Exception {
    Seeded s = support.seedPair(OWNER);
    UUID v3 = support.version(s.workflowId(), "v3");
    SeededScan scan3 = support.scan(s.workflowId(), v3, "completed", support.fixtureLikeScan());
    UUID unrelated = comparison(s.workflowId(), s.targetVersionId(), v3, s.targetScan(), scan3);
    String key = resultKey(unrelated);

    deleteAndExpire(s.workflowId(), s.baseVersionId());
    purge.purgeDue();

    assertThat(purged(s.baseVersionId())).isTrue();
    assertThat(store.objects()).containsKey(key);
    assertThat(resultKey(unrelated)).isEqualTo(key);
  }

  @Test
  void aFailedResultObjectDeleteKeepsTheKeyAndTheVersionUntilTheRetrySucceeds() throws Exception {
    Seeded s = support.seedPair(OWNER);
    UUID runId = completedComparison(s, s.baseScan(), s.targetScan());
    String key = resultKey(runId);
    store.failDeleteKeys.add(key);

    deleteAndExpire(s.workflowId(), s.baseVersionId());
    purge.purgeDue();

    // 객체가 거부되면 키와 삭제 시작 표시가 남고, 버전은 정리 완료로 표시하지 않는다.
    assertThat(purged(s.baseVersionId())).isFalse();
    assertThat(resultKey(runId)).isEqualTo(key);
    assertThat(store.objects()).containsKey(key);

    store.failDeleteKeys.clear();
    jdbc.sql(
            "UPDATE workflow_hub.workflow_versions SET delete_started_at = clock_timestamp() - interval '1 hour' WHERE id = :id")
        .param("id", s.baseVersionId())
        .update();
    purge.purgeDue();

    assertThat(purged(s.baseVersionId())).isTrue();
    assertThat(resultKey(runId)).isNull();
    assertThat(store.objects()).doesNotContainKey(key);
  }

  @Test
  void deleteCallLimitCountsScanAndComparisonObjectsAndResumesFromRecordedProgress()
      throws Exception {
    Seeded s = support.seedPair(OWNER);
    // 기준 버전에 결과 객체 2개씩인 완료 검사 40건을 더하고, 객체 없는 검사 150건을 기준으로 한 완료 비교 150건을 만든다.
    for (int i = 0; i < 40; i++) {
      support.scan(s.workflowId(), s.baseVersionId(), "completed", support.fixtureLikeScan());
    }
    for (int i = 0; i < 150; i++) {
      SeededScan scan =
          support.scan(s.workflowId(), s.baseVersionId(), "failed", support.fixtureLikeScan());
      comparison(s.workflowId(), s.baseVersionId(), s.targetVersionId(), scan, s.targetScan());
    }
    long scanObjectCalls = 2L * scanKeyRows(s.baseVersionId());
    assertThat(scanObjectCalls).isEqualTo(82);
    deleteAndExpire(s.workflowId(), s.baseVersionId());
    store.deleteCalls.set(0);

    // 한 실행의 삭제 호출은 200회를 넘지 않는다. 검사 객체(82회) 뒤 비교 객체 118건을 지우고 나머지는 미룬다.
    purge.purgeDue();
    assertThat(store.deleteCalls.get()).isEqualTo(200);
    assertThat(purged(s.baseVersionId())).isFalse();
    assertThat(remainingScanKeys(s.baseVersionId())).isZero();
    assertThat(remainingComparisonKeys()).isEqualTo(32L);
    assertThat(deferred(s.baseVersionId())).isTrue();

    // 다음 실행은 남은 비교 객체(32건)와 원본(1건)을 지운 뒤에만 정리 완료로 표시한다.
    purge.purgeDue();
    assertThat(store.deleteCalls.get()).isEqualTo(200 + 33);
    assertThat(purged(s.baseVersionId())).isTrue();
    assertThat(remainingComparisonKeys()).isZero();
    assertThat(store.objects().keySet()).noneMatch(key -> key.startsWith("comparison-results/"));
  }

  @Test
  void objectCleanupKeepsAPendingObjectReferencedByAComparisonRunAndDeletesOrphans()
      throws Exception {
    Seeded s = support.seedPair(OWNER);
    UUID runId = completedComparison(s, s.baseScan(), s.targetScan());
    String referenced = resultKey(runId);
    String orphan = "comparison-results/orphan/comparison.json";
    store.put(orphan, RESULT);
    for (String key : List.of(referenced, orphan)) {
      jdbc.sql(
              "INSERT INTO workflow_hub.pending_objects (object_key, cleanup_after) VALUES (:k, clock_timestamp() - interval '1 minute')")
          .param("k", key)
          .update();
    }

    cleanup.cleanDue();

    assertThat(store.objects()).containsKey(referenced).doesNotContainKey(orphan);
    assertThat(resultKey(runId)).isEqualTo(referenced);
    assertThat(
            jdbc.sql("SELECT count(*) FROM workflow_hub.pending_objects")
                .query(Long.class)
                .single())
        .isZero();
  }

  // 도우미

  /** 결과 객체를 가진 completed 비교 실행. 객체도 저장소에 둔다. */
  private UUID completedComparison(Seeded s, SeededScan base, SeededScan target) {
    return comparison(s.workflowId(), s.baseVersionId(), s.targetVersionId(), base, target);
  }

  private UUID comparison(
      UUID workflowId, UUID baseVersion, UUID targetVersion, SeededScan base, SeededScan target) {
    UUID runId = UUID.randomUUID();
    UUID attemptId = UUID.randomUUID();
    String key =
        "comparison-results/" + workflowId + "/" + runId + "/" + attemptId + "/comparison.json";
    store.put(key, RESULT);
    jdbc.sql(
            """
            INSERT INTO workflow_hub.assessment_comparison_runs (
                id, workflow_id, base_version_id, target_version_id, base_scan_run_id, target_scan_run_id,
                execution_status, current_attempt_id, attempt_number, max_attempts,
                comparison_version, comparison_status, basis,
                count_before_findings, count_after_findings, count_persisting,
                count_not_observed, count_newly_observed, count_inconclusive, codes,
                worker_comparison_status, backend_codes, result_s3_key, finished_at)
            VALUES (
                :id, :workflowId, :baseVersion, :targetVersion, :baseScan, :targetScan,
                'completed', :attemptId, 1, 3,
                '1.0.0', 'compared', 'same_assessment_contract',
                1, 1, 1, 0, 0, 0, ARRAY[]::text[],
                'compared', ARRAY[]::text[], :key, clock_timestamp())
            """)
        .param("id", runId)
        .param("workflowId", workflowId)
        .param("baseVersion", baseVersion)
        .param("targetVersion", targetVersion)
        .param("baseScan", base.scanRunId())
        .param("targetScan", target.scanRunId())
        .param("attemptId", attemptId)
        .param("key", key)
        .update();
    return runId;
  }

  private void deleteAndExpire(UUID workflowId, UUID versionId) throws Exception {
    mvc.perform(delete("/api/workflows/{w}/versions/{v}", workflowId, versionId).with(user()))
        .andExpect(status().isOk());
    jdbc.sql(
            "UPDATE workflow_hub.workflow_versions SET delete_after = clock_timestamp() - interval '1 minute' WHERE id = :id")
        .param("id", versionId)
        .update();
  }

  private static RequestPostProcessor user() {
    return jwt().jwt(token -> token.subject(OWNER));
  }

  private String resultKey(UUID runId) {
    return jdbc.sql(
            "SELECT result_s3_key FROM workflow_hub.assessment_comparison_runs WHERE id = :id")
        .param("id", runId)
        .query(String.class)
        .optional()
        .orElse(null);
  }

  private String runStatus(UUID runId) {
    return jdbc.sql(
            "SELECT execution_status FROM workflow_hub.assessment_comparison_runs WHERE id = :id")
        .param("id", runId)
        .query(String.class)
        .single();
  }

  private String originalKey(UUID versionId) {
    return jdbc.sql("SELECT s3_object_key FROM workflow_hub.workflow_versions WHERE id = :id")
        .param("id", versionId)
        .query(String.class)
        .single();
  }

  private boolean purged(UUID versionId) {
    return jdbc.sql(
            "SELECT purged_at IS NOT NULL FROM workflow_hub.workflow_versions WHERE id = :id")
        .param("id", versionId)
        .query(Boolean.class)
        .single();
  }

  private boolean deferred(UUID versionId) {
    return jdbc.sql("SELECT purge_deferred FROM workflow_hub.workflow_versions WHERE id = :id")
        .param("id", versionId)
        .query(Boolean.class)
        .single();
  }

  private long scanKeyRows(UUID versionId) {
    return jdbc.sql(
            "SELECT count(*) FROM workflow_hub.scan_runs WHERE workflow_version_id = :id AND service_report_s3_key IS NOT NULL")
        .param("id", versionId)
        .query(Long.class)
        .single();
  }

  private long remainingScanKeys(UUID versionId) {
    return scanKeyRows(versionId);
  }

  private long remainingComparisonKeys() {
    return jdbc.sql(
            "SELECT count(*) FROM workflow_hub.assessment_comparison_runs WHERE result_s3_key IS NOT NULL")
        .query(Long.class)
        .single();
  }
}
