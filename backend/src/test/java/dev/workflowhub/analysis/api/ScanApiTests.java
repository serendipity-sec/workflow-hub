package dev.workflowhub.analysis.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasSize;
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
import dev.workflowhub.workflow.service.WorkflowObjectCleanup;
import dev.workflowhub.workflow.service.WorkflowVersionPurge;
import dev.workflowhub.workflow.storage.InMemoryWorkflowObjectStore;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.transaction.support.TransactionTemplate;

/** 소유자용 보안 검사 API, 지연 리포트 조회, 삭제 취소, 정리 통합 테스트(#57). */
@SpringBootTest(
    properties = {
      "app.analysis.current-engine-version=0.10.0",
      "app.analysis.current-rules-version=0.10.0"
    })
@AutoConfigureMockMvc
@Import({PostgresTestConfiguration.class, ScanApiTests.TestDoublesConfiguration.class})
class ScanApiTests {
  private static final String OWNER = "scan-owner-a";
  private static final String OTHER = "scan-owner-b";
  private static final String WORKER_TOKEN = "test-worker-token-primary";
  private static final byte[] WORKFLOW_BYTES =
      """
      {
        "name": "Synthetic scan target",
        "nodes": [
          {"id":"n1","name":"Start","type":"n8n-nodes-base.manualTrigger","parameters":{}}
        ],
        "connections": {}
      }
      """
          .getBytes(StandardCharsets.UTF_8);

  @TestConfiguration(proxyBeanMethods = false)
  public static class TestDoublesConfiguration {
    @Bean
    @Primary
    InMemoryWorkflowObjectStore inMemoryWorkflowObjectStore() {
      return new InMemoryWorkflowObjectStore();
    }

    @Bean
    @Primary
    InMemoryScanTaskQueue inMemoryScanTaskQueue() {
      return new InMemoryScanTaskQueue();
    }
  }

  @Autowired MockMvc mvc;
  @Autowired JdbcClient jdbc;
  @Autowired InMemoryWorkflowObjectStore store;
  @Autowired InMemoryScanTaskQueue queue;
  @Autowired WorkflowVersionPurge purge;
  @Autowired WorkflowObjectCleanup cleanup;
  @Autowired ScanLeaseRecovery leaseRecovery;
  @Autowired TransactionTemplate transactions;

  @BeforeEach
  void reset() {
    jdbc.sql("DELETE FROM workflow_hub.workflow_version_publications").update();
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
  void requiresAuthenticationAndBlocksWorkerTokenOnUserScanEndpoints() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-auth");
    String base = scansUrl(target);

    mvc.perform(post(base))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    mvc.perform(get(base))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    mvc.perform(get(base + "/latest"))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    mvc.perform(get(base + "/" + UUID.randomUUID()))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    mvc.perform(get(base + "/" + UUID.randomUUID() + "/report"))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));

    // 워커 전용 토큰으로는 사용자 API에 접근할 수 없다.
    mvc.perform(get(base + "/latest").header("Authorization", "Bearer " + WORKER_TOKEN))
        .andExpect(status().isUnauthorized())
        .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
  }

  @Test
  void enforcesOwnershipAndHidesMissingInvalidOrDeletedVersions() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-owner");
    String base = scansUrl(target);

    // 타인 소유 버전
    mvc.perform(post(base).with(user(OTHER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("WORKFLOW_VERSION_NOT_FOUND"));
    mvc.perform(get(base).with(user(OTHER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("WORKFLOW_VERSION_NOT_FOUND"));
    mvc.perform(get(base + "/latest").with(user(OTHER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("WORKFLOW_VERSION_NOT_FOUND"));

    // 잘못된 UUID
    mvc.perform(post("/api/workflows/bad-uuid/versions/bad-uuid/scans").with(user(OWNER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("WORKFLOW_VERSION_NOT_FOUND"));
    mvc.perform(get(base + "/bad-uuid").with(user(OWNER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("SCAN_RUN_NOT_FOUND"));

    // 삭제된 버전
    mvc.perform(
            delete("/api/workflows/{w}/versions/{v}", target.workflowId(), target.versionId())
                .with(user(OWNER)))
        .andExpect(status().isOk());
    mvc.perform(post(base).with(user(OWNER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("WORKFLOW_VERSION_NOT_FOUND"));
    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("WORKFLOW_VERSION_NOT_FOUND"));
  }

  @Test
  void rejectsVersionWithoutHashOrOverScanFileSizeLimit() throws Exception {
    UploadedVersion missingHash = uploadWorkflow(OWNER, "k-nohash");
    jdbc.sql(
            "UPDATE workflow_hub.workflow_versions SET content_sha256 = NULL, size_bytes = NULL WHERE id = :id")
        .param("id", UUID.fromString(missingHash.versionId()))
        .update();

    mvc.perform(post(scansUrl(missingHash)).with(user(OWNER)))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("VERSION_HASH_UNAVAILABLE"));

    UploadedVersion tooLarge = uploadWorkflow(OWNER, "k-large");
    jdbc.sql("UPDATE workflow_hub.workflow_versions SET size_bytes = 262145 WHERE id = :id")
        .param("id", UUID.fromString(tooLarge.versionId()))
        .update();

    mvc.perform(post(scansUrl(tooLarge)).with(user(OWNER)))
        .andExpect(status().isUnprocessableContent())
        .andExpect(jsonPath("$.code").value("SCAN_FILE_TOO_LARGE"));
    assertThat(queue.messages()).isEmpty();
  }

  @Test
  void handlesLatestNullBeforeScanRequestIdempotencyActiveConflictAndSqsRollback()
      throws Exception {
    UploadedVersion first = uploadWorkflow(OWNER, "k-flow-1");
    UploadedVersion second = uploadWorkflow(OWNER, "k-flow-2");
    String base = scansUrl(first);

    // 아직 검사 이력이 없는 살아 있는 버전은 200 OK + data: null
    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data").value(nullValue()));

    // SQS가 발행을 명확히 거부하면 503을 반환하고 실행은 지우지 않고 failed로 마감한다. 멱등성 키는 해제된다.
    queue.rejectEnqueue = true;
    mvc.perform(post(base).with(user(OWNER)).header("Idempotency-Key", "req-001"))
        .andExpect(status().isServiceUnavailable())
        .andExpect(jsonPath("$.code").value("SCAN_DISPATCH_UNAVAILABLE"));
    String rejectedId =
        jdbc.sql("SELECT id::text FROM workflow_hub.scan_runs").query(String.class).single();
    mvc.perform(get(base + "/" + rejectedId).with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.executionStatus").value("failed"))
        .andExpect(jsonPath("$.data.analysisCoverage").value("unknown"))
        .andExpect(jsonPath("$.data.error.code").value("scan_dispatch_failed"))
        .andExpect(jsonPath("$.data.error.retryable").value(false));

    // 같은 키로 다시 요청하면 새 검사가 만들어진다.
    queue.rejectEnqueue = false;
    MvcResult created =
        mvc.perform(post(base).with(user(OWNER)).header("Idempotency-Key", "req-001"))
            .andExpect(status().isAccepted())
            .andExpect(jsonPath("$.data.executionStatus").value("queued"))
            .andExpect(jsonPath("$.data.analysisCoverage").value("unknown"))
            .andExpect(jsonPath("$.data.policy.evaluationStatus").value("not_applicable"))
            .andExpect(jsonPath("$.data.publicationStatus").value("private"))
            .andExpect(jsonPath("$.data.llm.status").value("not_requested"))
            .andExpect(jsonPath("$.data.reportAvailable").value(false))
            .andReturn();
    String scanRunId =
        JsonPath.read(created.getResponse().getContentAsString(), "$.data.scanRunId");
    assertThat(scanRunId).isNotEqualTo(rejectedId);
    assertThat(queue.messages()).hasSize(1);

    // 같은 Idempotency-Key 재전송은 202와 동일 scanRunId를 돌려주고 SQS에 중복 발행하지 않는다.
    mvc.perform(post(base).with(user(OWNER)).header("Idempotency-Key", "req-001"))
        .andExpect(status().isAccepted())
        .andExpect(jsonPath("$.data.scanRunId").value(scanRunId));
    assertThat(queue.messages()).hasSize(1);

    // 같은 키를 다른 버전에 재사용하면 409 IDEMPOTENCY_KEY_CONFLICT
    mvc.perform(post(scansUrl(second)).with(user(OWNER)).header("Idempotency-Key", "req-001"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("IDEMPOTENCY_KEY_CONFLICT"));

    // 진행 중(queued) 검사가 있는 버전에 새 요청을 보내면 409 SCAN_ALREADY_IN_PROGRESS + details
    mvc.perform(post(base).with(user(OWNER)))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("SCAN_ALREADY_IN_PROGRESS"))
        .andExpect(jsonPath("$.details.scanRunId").value(scanRunId))
        .andExpect(jsonPath("$.details.executionStatus").value("queued"));

    // 완료 전에는 report 조회 불가(409 SCAN_REPORT_NOT_AVAILABLE)
    mvc.perform(get(base + "/" + scanRunId + "/report").with(user(OWNER)))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("SCAN_REPORT_NOT_AVAILABLE"));

    // 잘못된 Idempotency-Key 형식은 400 INVALID_IDEMPOTENCY_KEY
    mvc.perform(post(base).with(user(OWNER)).header("Idempotency-Key", "   "))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("INVALID_IDEMPOTENCY_KEY"));
    mvc.perform(post(base).with(user(OWNER)).header("Idempotency-Key", "x".repeat(129)))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("INVALID_IDEMPOTENCY_KEY"));
  }

  @Test
  void objectCleanupKeepsReferencedScanResultObjectsAndDeletesOrphans() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-cleanup");
    String base = scansUrl(target);

    mvc.perform(post(base).with(user(OWNER))).andExpect(status().isAccepted());
    ScanTaskMessage task = queue.lastMessage();
    completeScan(task, "analyzed", "completed", "complete", "allow", 0, 0, false);

    String referencedReportKey =
        jdbc.sql("SELECT service_report_s3_key FROM workflow_hub.scan_runs WHERE id = :id")
            .param("id", task.scanRunId())
            .query(String.class)
            .single();
    String orphanKey = "scan-results/orphan/service-report.json";
    store.put(orphanKey, "{}".getBytes(StandardCharsets.UTF_8));

    // 참조 중인 결과 키와 미참조 고아 키 모두 만료된 pending_objects에 넣고 정리 실행
    jdbc.sql(
            "INSERT INTO workflow_hub.pending_objects (object_key, cleanup_after) VALUES (:k, clock_timestamp() - interval '1 minute')")
        .param("k", referencedReportKey)
        .update();
    jdbc.sql(
            "INSERT INTO workflow_hub.pending_objects (object_key, cleanup_after) VALUES (:k, clock_timestamp() - interval '1 minute')")
        .param("k", orphanKey)
        .update();

    cleanup.cleanDue();

    assertThat(store.objects()).containsKey(referencedReportKey);
    assertThat(store.objects()).doesNotContainKey(orphanKey);
    assertThat(
            jdbc.sql("SELECT count(*) FROM workflow_hub.pending_objects")
                .query(Long.class)
                .single())
        .isZero();
  }

  @Test
  @ExtendWith(OutputCaptureExtension.class)
  void latestScanWarnsForMediumPersonalDataCandidatesAndAppliesPublicationPolicy(
      CapturedOutput output) throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-personal-data-warning");
    String base = scansUrl(target);
    String publishUrl =
        "/api/workflows/%s/versions/%s/publish".formatted(target.workflowId(), target.versionId());
    String review =
        """
        {"redistributionType":"MIT","sensitiveDataReview":{
          "noSecrets":true,"noDirectAuthHeaders":true,"noPinData":true,
          "noPersonalData":true,"noInternalAddresses":true}}
        """;
    mvc.perform(post(base).with(user(OWNER))).andExpect(status().isAccepted());
    ScanTaskMessage first = queue.lastMessage();
    completeScan(
        first,
        "analyzed",
        "completed",
        "review_required",
        "inconclusive",
        2,
        1,
        0,
        true,
        """
        [{
          "base":{"status":"analyzed","rules":[
            {"ruleId":"CONTENT_PII_CANDIDATE","category":"pii","coverage":[{"status":"checked"}],
             "findings":[{"id":"%s","severity":"high","category":"pii","claim":"candidate","evidence":[{"code":"email_candidate"}]}]},
            {"ruleId":"CONTENT_SECRET_CANDIDATE","category":"secrets","coverage":[{"status":"checked"}],
             "findings":[{"id":"%s","severity":"medium","category":"secrets","claim":"candidate","evidence":[{"code":"secret_candidate"}]}]}
          ]},
          "extensionRules":[{"ruleId":"PRESIDIO_PII_CANDIDATES","category":"pii",
            "coverage":[{"status":"checked"}],"findings":[]}]
        }]
        """
            .formatted("a".repeat(64), "b".repeat(64)));
    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.summary.personalDataWarning").value(false));
    mvc.perform(
            post(publishUrl)
                .with(user(OWNER))
                .contentType(MediaType.APPLICATION_JSON)
                .content(review))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("PUBLISH_POLICY_BLOCKED"));

    jdbc.sql(
            """
            UPDATE workflow_hub.scan_runs
            SET summary_personal_data_warning = NULL, summary_personal_data_warning_checked_at = NULL
            WHERE id = :id
            """)
        .param("id", first.scanRunId())
        .update();
    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.summary.personalDataWarning").value(false));
    assertThat(
            jdbc.sql(
                    "SELECT summary_personal_data_warning FROM workflow_hub.scan_runs WHERE id = :id")
                .param("id", first.scanRunId())
                .query(Boolean.class)
                .single())
        .isFalse();

    mvc.perform(post(base).with(user(OWNER))).andExpect(status().isAccepted());
    ScanTaskMessage latest = queue.lastMessage();
    completeScan(
        latest,
        "analyzed",
        "completed",
        "review_required",
        "inconclusive",
        1,
        0,
        0,
        true,
        """
        [{"base":{"status":"analyzed","rules":[{"findings":[]}]},"extensionRules":[{"findings":[
          {"id":"%s","severity":"medium","category":"pii","claim":"candidate","evidence":[{"code":"email_candidate"}]}
        ]}]}]
        """
            .formatted("c".repeat(64)));
    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.scanRunId").value(latest.scanRunId().toString()))
        .andExpect(jsonPath("$.data.summary.personalDataWarning").value(true));
    assertThat(
            jdbc.sql(
                    "SELECT summary_personal_data_warning FROM workflow_hub.scan_runs WHERE id = :id")
                .param("id", latest.scanRunId())
                .query(Boolean.class)
                .single())
        .isTrue();

    jdbc.sql(
            """
            UPDATE workflow_hub.scan_runs
            SET summary_personal_data_warning = NULL, summary_personal_data_warning_checked_at = NULL
            WHERE id = :id
            """)
        .param("id", latest.scanRunId())
        .update();
    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.summary.personalDataWarning").value(true));
    mvc.perform(
            post(publishUrl)
                .with(user(OWNER))
                .contentType(MediaType.APPLICATION_JSON)
                .content(review.replace("\"noPersonalData\":true,", "")))
        .andExpect(status().isUnprocessableContent())
        .andExpect(jsonPath("$.code").value("SENSITIVE_REVIEW_REQUIRED"));
    mvc.perform(
            post(publishUrl)
                .with(user(OWNER))
                .contentType(MediaType.APPLICATION_JSON)
                .content(review))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.publicationStatus").value("published"));

    String assessmentKey =
        jdbc.sql("SELECT assessment_s3_key FROM workflow_hub.scan_runs WHERE id = :id")
            .param("id", latest.scanRunId())
            .query(String.class)
            .single();
    byte[] mediumAssessment = store.get(assessmentKey);
    store.delete(assessmentKey);
    // A resolved legacy warning is persisted and does not depend on the assessment on later reads.
    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.summary.personalDataWarning").value(true));

    jdbc.sql(
            """
            UPDATE workflow_hub.scan_runs
            SET summary_personal_data_warning = NULL, summary_finding_count = NULL,
                summary_personal_data_warning_checked_at = NULL
            WHERE id = :id
            """)
        .param("id", latest.scanRunId())
        .update();
    store.objects().put(assessmentKey, "{}".getBytes(StandardCharsets.UTF_8));
    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.summary.findingCount").value(0))
        .andExpect(jsonPath("$.data.summary.personalDataWarning").value(nullValue()));
    // An unknown result is recorded as checked, so later reads do not fetch the assessment again.
    assertThat(personalDataWarningChecked(latest.scanRunId())).isTrue();
    store.objects().put(assessmentKey, mediumAssessment);
    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.summary.personalDataWarning").value(nullValue()));

    // A storage failure leaves the check open so a later read can retry it.
    jdbc.sql(
            """
            UPDATE workflow_hub.scan_runs SET summary_personal_data_warning_checked_at = NULL
            WHERE id = :id
            """)
        .param("id", latest.scanRunId())
        .update();
    store.delete(assessmentKey);
    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.summary.personalDataWarning").value(nullValue()));
    assertThat(personalDataWarningChecked(latest.scanRunId())).isFalse();
    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.executionStatus").value("completed"))
        .andExpect(jsonPath("$.data.publicationStatus").value("published"))
        .andExpect(jsonPath("$.data.summary.personalDataWarning").value(nullValue()));

    String syntheticAssessmentValue = "synthetic-private-assessment-value";
    store.put(
        assessmentKey,
        ("{\"files\": " + syntheticAssessmentValue).getBytes(StandardCharsets.UTF_8));
    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.summary.personalDataWarning").value(nullValue()));
    assertThat(personalDataWarningChecked(latest.scanRunId())).isTrue();
    assertThat(output.getAll())
        .contains(
            "event=analysis.scan.assessment_read_failed",
            "event=analysis.scan.assessment_parse_failed")
        .contains("at dev.workflowhub.analysis.service.ScanService.addLegacyPersonalDataWarning(")
        .doesNotContain(syntheticAssessmentValue);

    mvc.perform(post(base).with(user(OWNER)))
        .andExpect(status().isAccepted())
        .andExpect(jsonPath("$.data.publicationStatus").value("published"));
    mvc.perform(
            post(
                    "/api/workflows/{workflowId}/versions/{versionId}/withdraw",
                    target.workflowId(),
                    target.versionId())
                .with(user(OWNER)))
        .andExpect(status().isOk());
    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.publicationStatus").value("withdrawn"));
  }

  @Test
  void freshWorkerResultWithZeroCountAndMalformedAssessmentKeepsWarningUnknown() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-malformed-warning");
    String base = scansUrl(target);
    mvc.perform(post(base).with(user(OWNER))).andExpect(status().isAccepted());
    ScanTaskMessage task = queue.lastMessage();
    completeScan(task, "analyzed", "completed", "complete", "allow", 0, 0, 0, false, "[]");

    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.summary.findingCount").value(0))
        .andExpect(jsonPath("$.data.summary.personalDataWarning").value(nullValue()));
    assertThat(
            jdbc.sql(
                    """
                    SELECT summary_personal_data_warning IS NULL
                    FROM workflow_hub.scan_runs WHERE id = :id
                    """)
                .param("id", task.scanRunId())
                .query(Boolean.class)
                .single())
        .isTrue();
    // The worker already checked this result, so the latest view never re-reads the assessment.
    assertThat(personalDataWarningChecked(task.scanRunId())).isTrue();
  }

  @Test
  void freshAndLegacyResultsWithPartialPresidioCoverageKeepWarningUnknown() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-partial-presidio-warning");
    String base = scansUrl(target);
    mvc.perform(post(base).with(user(OWNER))).andExpect(status().isAccepted());
    ScanTaskMessage task = queue.lastMessage();
    completeScan(
        task,
        "partial",
        "completed",
        "review_required",
        "inconclusive",
        0,
        0,
        1,
        true,
        """
        [{
          "base":{"status":"analyzed","rules":[{
            "ruleId":"CONTENT_PII_CANDIDATE","category":"pii",
            "coverage":[{"status":"checked"}],"findings":[]
          }]},
          "extensionRules":[{
            "ruleId":"PRESIDIO_PII_CANDIDATES","category":"pii",
            "coverage":[{"status":"partial"}],"findings":[]
          }]
        }]
        """);
    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.summary.findingCount").value(0))
        .andExpect(jsonPath("$.data.summary.personalDataWarning").value(nullValue()));
    assertThat(personalDataWarningChecked(task.scanRunId())).isTrue();

    jdbc.sql(
            """
            UPDATE workflow_hub.scan_runs
            SET summary_personal_data_warning_checked_at = NULL
            WHERE id = :id
            """)
        .param("id", task.scanRunId())
        .update();
    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.summary.personalDataWarning").value(nullValue()));
    assertThat(personalDataWarningChecked(task.scanRunId())).isTrue();
  }

  private boolean personalDataWarningChecked(UUID scanRunId) {
    return jdbc.sql(
            """
            SELECT summary_personal_data_warning_checked_at IS NOT NULL
            FROM workflow_hub.scan_runs WHERE id = :id
            """)
        .param("id", scanRunId)
        .query(Boolean.class)
        .single();
  }

  @Test
  void servesDbOnlySummaryOnDetailAndLazyLoadsServiceReportFromPrivateS3() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-report");
    String base = scansUrl(target);

    mvc.perform(post(base).with(user(OWNER))).andExpect(status().isAccepted());
    ScanTaskMessage task = queue.lastMessage();

    // 워커가 파일을 받아 완료 결과 제출 (checked + findings 0)
    completeScan(task, "analyzed", "completed", "complete", "allow", 0, 0, false);

    // 단건 상세와 latest는 DB 요약만 반환하고 reportAvailable=true를 표시 (S3 키 노출 없음)
    MvcResult detail =
        mvc.perform(get(base + "/" + task.scanRunId()).with(user(OWNER)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.data.executionStatus").value("completed"))
            .andExpect(jsonPath("$.data.analysisCoverage").value("checked"))
            .andExpect(jsonPath("$.data.policy.advisoryDecision").value("allow"))
            .andExpect(jsonPath("$.data.summary.findingCount").value(0))
            .andExpect(jsonPath("$.data.summary.analysisGapCount").value(0))
            .andExpect(jsonPath("$.data.summary.analysisStatus").value("complete"))
            .andExpect(jsonPath("$.data.summary.securityReviewRequired").value(false))
            .andExpect(jsonPath("$.data.reportAvailable").value(true))
            .andExpect(jsonPath("$.data.serviceReport").doesNotExist())
            .andReturn();
    assertThat(detail.getResponse().getContentAsString()).doesNotContain("scan-results/");

    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.scanRunId").value(task.scanRunId().toString()))
        .andExpect(jsonPath("$.data.summary.personalDataWarning").value(false))
        .andExpect(jsonPath("$.data.reportAvailable").value(true));

    // 자세히 보기: 별도 /report 경로에서 비공개 S3의 serviceReport를 소유권 확인 후 반환
    MvcResult report =
        mvc.perform(get(base + "/" + task.scanRunId() + "/report").with(user(OWNER)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.data.scanRunId").value(task.scanRunId().toString()))
            .andExpect(jsonPath("$.data.inputSha256").value(task.inputSha256()))
            .andExpect(jsonPath("$.data.serviceReport.serviceReportVersion").value("1.1.0"))
            .andExpect(jsonPath("$.data.serviceReport.analysisStatus").value("complete"))
            .andReturn();
    assertThat(report.getResponse().getContentAsString()).doesNotContain("scan-results/");

    // 타인 소유자는 /report 조회 불가(404)
    mvc.perform(get(base + "/" + task.scanRunId() + "/report").with(user(OTHER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("SCAN_RUN_NOT_FOUND"));

    // 목록 커서 페이지네이션 검증: 두 번째 검사(partial) 생성 후 limit=1로 2페이지 순회
    mvc.perform(post(base).with(user(OWNER))).andExpect(status().isAccepted());
    ScanTaskMessage secondTask = queue.lastMessage();
    completeScan(secondTask, "partial", "completed", "review_required", "inconclusive", 1, 2, true);

    MvcResult page1 =
        mvc.perform(get(base).param("limit", "1").with(user(OWNER)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.data.items", hasSize(1)))
            .andExpect(
                jsonPath("$.data.items[0].scanRunId").value(secondTask.scanRunId().toString()))
            .andExpect(jsonPath("$.data.items[0].analysisCoverage").value("partial"))
            .andExpect(jsonPath("$.data.items[0].summary.securityReviewRequired").value(true))
            .andExpect(jsonPath("$.data.nextCursor").isString())
            .andReturn();
    String nextCursor =
        JsonPath.read(page1.getResponse().getContentAsString(), "$.data.nextCursor");

    mvc.perform(get(base).param("limit", "1").param("cursor", nextCursor).with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.items", hasSize(1)))
        .andExpect(jsonPath("$.data.items[0].scanRunId").value(task.scanRunId().toString()))
        .andExpect(jsonPath("$.data.nextCursor").value(nullValue()));

    // 잘못된 페이지네이션 파라미터
    mvc.perform(get(base).param("limit", "0").with(user(OWNER)))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("INVALID_LIMIT"));
    mvc.perform(get(base).param("cursor", "broken").with(user(OWNER)))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.code").value("INVALID_CURSOR"));
  }

  @Test
  void cancelsInProgressScanOnDeletionAndPurgesStoredScanObjectsAfterGrace() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-delete");
    String base = scansUrl(target);

    // 첫 검사 완료 후 S3에 결과 객체 저장 확인
    mvc.perform(post(base).with(user(OWNER))).andExpect(status().isAccepted());
    ScanTaskMessage completedTask = queue.lastMessage();
    completeScan(completedTask, "analyzed", "completed", "complete", "allow", 0, 0, false);
    assertThat(store.objects().keySet().stream().filter(k -> k.startsWith("scan-results/")).count())
        .isEqualTo(2);

    // 두 번째 검사 시작(running)
    mvc.perform(post(base).with(user(OWNER))).andExpect(status().isAccepted());
    ScanTaskMessage runningTask = queue.lastMessage();
    startScan(runningTask);

    // 워크플로 삭제 시 진행 중 검사가 같은 트랜잭션에서 cancelled로 전환된다.
    mvc.perform(delete("/api/workflows/{workflowId}", target.workflowId()).with(user(OWNER)))
        .andExpect(status().isOk());

    String runningScanStatus =
        jdbc.sql("SELECT execution_status FROM workflow_hub.scan_runs WHERE id = :id")
            .param("id", runningTask.scanRunId())
            .query(String.class)
            .single();
    assertThat(runningScanStatus).isEqualTo("cancelled");

    // 삭제 후 복구 기한 경과 시 purge가 원본과 함께 S3 결과 객체도 정리한다.
    jdbc.sql(
            "UPDATE workflow_hub.workflow_versions SET delete_after = clock_timestamp() - interval '1 minute' WHERE id = :id")
        .param("id", UUID.fromString(target.versionId()))
        .update();
    purge.purgeDue();

    assertThat(store.objects()).isEmpty();
    Long remainingKeys =
        jdbc.sql(
                "SELECT count(*) FROM workflow_hub.scan_runs WHERE service_report_s3_key IS NOT NULL OR assessment_s3_key IS NOT NULL")
            .query(Long.class)
            .single();
    assertThat(remainingKeys).isZero();
  }

  @Test
  void unknownFirstDispatchFailureKeepsTheRunAndRecoveryResendsTheSameAttempt() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-dispatch-unknown");
    String base = scansUrl(target);

    // 시간 초과처럼 결과를 알 수 없는 실패는 메시지가 이미 큐에 있을 수 있으므로 실행을 보존하고 202를 준다.
    queue.failEnqueue = true;
    MvcResult created =
        mvc.perform(post(base).with(user(OWNER)).header("Idempotency-Key", "req-unknown"))
            .andExpect(status().isAccepted())
            .andExpect(jsonPath("$.data.executionStatus").value("queued"))
            .andReturn();
    String scanRunId =
        JsonPath.read(created.getResponse().getContentAsString(), "$.data.scanRunId");
    UUID attempt1 = currentAttempt(scanRunId);
    assertThat(dispatched(attempt1)).isFalse();

    // 목록·최신은 보존된 같은 실행을 보여 준다. 최초 호출이 결과 불명으로 끝났으므로 같은 키 재전송도 같은 실행을 받는다.
    mvc.perform(get(base + "/latest").with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.scanRunId").value(scanRunId));
    queue.failEnqueue = false;
    mvc.perform(post(base).with(user(OWNER)).header("Idempotency-Key", "req-unknown"))
        .andExpect(status().isAccepted())
        .andExpect(jsonPath("$.data.scanRunId").value(scanRunId));
    assertThat(queue.messages()).isEmpty();

    // 재발행 간격이 지나면 회수기가 같은 attemptId로 다시 보낸다.
    backdateDispatchAttempt(attempt1);
    leaseRecovery.recoverExpired();
    assertThat(queue.messages()).hasSize(1);
    assertThat(queue.lastMessage().attemptId()).isEqualTo(attempt1);
    assertThat(queue.lastMessage().attemptNumber()).isEqualTo(1);
    assertThat(dispatched(attempt1)).isTrue();
  }

  @Test
  void replayReturnsTheRunAfterTheWorkerStartsWhileFirstDispatchIsUnconfirmed() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-replay-pending");
    String base = scansUrl(target);
    MvcResult created =
        mvc.perform(post(base).with(user(OWNER)).header("Idempotency-Key", "req-pending"))
            .andExpect(status().isAccepted())
            .andReturn();
    String scanRunId =
        JsonPath.read(created.getResponse().getContentAsString(), "$.data.scanRunId");
    UUID attempt1 = currentAttempt(scanRunId);

    // 최초 요청이 아직 SQS 호출을 마치지 않은 상태를 만든다. 이 실행은 곧 failed로 마감될 수 있다.
    jdbc.sql(
            "UPDATE workflow_hub.analysis_job_attempts SET dispatched_at = NULL, request_dispatch_finished_at = NULL WHERE id = :id")
        .param("id", attempt1)
        .update();
    mvc.perform(post(base).with(user(OWNER)).header("Idempotency-Key", "req-pending"))
        .andExpect(status().isServiceUnavailable())
        .andExpect(jsonPath("$.code").value("SCAN_DISPATCH_UNAVAILABLE"));

    // 최초 발행 호출의 종료 기록이 없더라도 워커가 이미 시작했으면 같은 실행을 돌려준다.
    startScan(queue.lastMessage());
    mvc.perform(post(base).with(user(OWNER)).header("Idempotency-Key", "req-pending"))
        .andExpect(status().isAccepted())
        .andExpect(jsonPath("$.data.scanRunId").value(scanRunId))
        .andExpect(jsonPath("$.data.executionStatus").value("running"));
  }

  @Test
  void replayWaitingOnTheJobLockStartsANewScanWhenARejectionReleasedTheKey() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-replay-release");
    String base = scansUrl(target);
    queue.failEnqueue = true;
    MvcResult created =
        mvc.perform(post(base).with(user(OWNER)).header("Idempotency-Key", "req-release"))
            .andExpect(status().isAccepted())
            .andReturn();
    String oldRunId = JsonPath.read(created.getResponse().getContentAsString(), "$.data.scanRunId");
    queue.failEnqueue = false;
    UUID taskId =
        jdbc.sql("SELECT id FROM workflow_hub.analysis_jobs WHERE scan_run_id = :id")
            .param("id", UUID.fromString(oldRunId))
            .query(UUID.class)
            .single();

    // 재전송이 키를 읽은 뒤 작업 잠금을 기다리는 사이, 최초 요청의 거부 처리가 실행을 failed로 바꾸고 키를 해제한다.
    MvcResult replay =
        whileJobLocked(
            taskId,
            () -> {
              jdbc.sql(
                      "UPDATE workflow_hub.analysis_job_attempts SET status = 'expired', finished_at = clock_timestamp() WHERE job_id = :id")
                  .param("id", taskId)
                  .update();
              jdbc.sql("UPDATE workflow_hub.analysis_jobs SET status = 'failed' WHERE id = :id")
                  .param("id", taskId)
                  .update();
              jdbc.sql(
                      """
                      UPDATE workflow_hub.scan_runs
                      SET execution_status = 'failed', error_code = 'scan_dispatch_failed',
                          error_message = 'rejected', error_retryable = false,
                          finished_at = clock_timestamp()
                      WHERE id = :id
                      """)
                  .param("id", UUID.fromString(oldRunId))
                  .update();
              jdbc.sql(
                      "DELETE FROM workflow_hub.scan_request_idempotency_keys WHERE scan_run_id = :id")
                  .param("id", UUID.fromString(oldRunId))
                  .update();
            },
            () ->
                mvc.perform(post(base).with(user(OWNER)).header("Idempotency-Key", "req-release"))
                    .andReturn());

    // 해제된 키로 이전 실행을 돌려주지 않고 새 검사를 만든다.
    assertThat(replay.getResponse().getStatus()).isEqualTo(202);
    String newRunId = JsonPath.read(replay.getResponse().getContentAsString(), "$.data.scanRunId");
    assertThat(newRunId).isNotEqualTo(oldRunId);
    assertThat(queue.messages()).hasSize(1);
  }

  @Test
  void successfulFirstDispatchAfterConcurrentDeletionAnswersNotFound() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-sent-deleted");
    queue.beforeEnqueue = () -> deleteVersion(target);
    mvc.perform(post(scansUrl(target)).with(user(OWNER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("WORKFLOW_VERSION_NOT_FOUND"));
  }

  @Test
  void deletingAVersionCancelsItsQueuedScan() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-delete-queued");
    MvcResult created =
        mvc.perform(post(scansUrl(target)).with(user(OWNER)))
            .andExpect(status().isAccepted())
            .andReturn();
    String scanRunId =
        JsonPath.read(created.getResponse().getContentAsString(), "$.data.scanRunId");
    UUID attempt = currentAttempt(scanRunId);

    mvc.perform(
            delete("/api/workflows/{w}/versions/{v}", target.workflowId(), target.versionId())
                .with(user(OWNER)))
        .andExpect(status().isOk());

    assertThat(
            jdbc.sql("SELECT execution_status FROM workflow_hub.scan_runs WHERE id = :id")
                .param("id", UUID.fromString(scanRunId))
                .query(String.class)
                .single())
        .isEqualTo("cancelled");
    assertThat(
            jdbc.sql("SELECT status FROM workflow_hub.analysis_job_attempts WHERE id = :id")
                .param("id", attempt)
                .query(String.class)
                .single())
        .isEqualTo("cancelled");
    assertThat(
            jdbc.sql("SELECT status FROM workflow_hub.analysis_jobs WHERE scan_run_id = :id")
                .param("id", UUID.fromString(scanRunId))
                .query(String.class)
                .single())
        .isEqualTo("cancelled");
  }

  @Test
  void recoveryDoesNotExpireAnAttemptWhoseDispatchWasConfirmedWhileItDecided() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-expire-recheck");
    queue.failEnqueue = true;
    MvcResult created =
        mvc.perform(post(scansUrl(target)).with(user(OWNER)))
            .andExpect(status().isAccepted())
            .andReturn();
    queue.failEnqueue = false;
    String scanRunId =
        JsonPath.read(created.getResponse().getContentAsString(), "$.data.scanRunId");
    UUID attempt1 = currentAttempt(scanRunId);
    // 회수기가 한 번 재발행을 시도했고 미수신 제한 시간도 지나 만료 대상인 상태를 만든다.
    jdbc.sql(
            """
            UPDATE workflow_hub.analysis_job_attempts
            SET created_at = clock_timestamp() - interval '20 minutes',
                dispatch_attempted_at = clock_timestamp() - interval '10 minutes'
            WHERE id = :id
            """)
        .param("id", attempt1)
        .update();
    jdbc.sql(
            "UPDATE workflow_hub.analysis_jobs SET updated_at = clock_timestamp() - interval '20 minutes'")
        .update();

    // 회수기가 만료를 결정한 뒤 시도 행 갱신을 기다리는 사이, 늦은 발행 확인이 커밋된다.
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
                                    "SELECT pg_backend_pid() FROM workflow_hub.analysis_job_attempts WHERE id = :id FOR UPDATE")
                                .param("id", attempt1)
                                .query(Integer.class)
                                .single());
                        awaitLatch(release);
                        jdbc.sql(
                                "UPDATE workflow_hub.analysis_job_attempts SET dispatched_at = clock_timestamp() WHERE id = :id")
                            .param("id", attempt1)
                            .update();
                      }));
      int blockingPid = lockHolderPid.get(10, TimeUnit.SECONDS);
      Future<?> recovery = pool.submit(() -> leaseRecovery.recoverExpired());
      awaitLockWaiter(blockingPid);
      release.countDown();
      holder.get(30, TimeUnit.SECONDS);
      recovery.get(30, TimeUnit.SECONDS);
    } finally {
      release.countDown();
      pool.shutdownNow();
    }

    // 새 발행 확인부터 미수신 제한 시간이 다시 흐르므로 시도를 만료하거나 새 시도를 만들지 않는다.
    assertThat(currentAttempt(scanRunId)).isEqualTo(attempt1);
    assertThat(
            jdbc.sql("SELECT status FROM workflow_hub.analysis_job_attempts WHERE id = :id")
                .param("id", attempt1)
                .query(String.class)
                .single())
        .isEqualTo("queued");
    assertThat(queue.messages()).isEmpty();
  }

  /** 다른 트랜잭션이 작업 행을 잠근 동안 요청을 보내고, 요청이 잠금을 기다리기 시작하면 {@code whileLocked}를 실행한 뒤 커밋한다. */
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
    }
  }

  private static void awaitLatch(CountDownLatch latch) {
    try {
      if (!latch.await(30, TimeUnit.SECONDS)) {
        throw new IllegalStateException("lock holder was not released");
      }
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException(e);
    }
  }

  private void awaitLockWaiter(int blockingPid) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
    while (System.nanoTime() < deadline) {
      boolean waiting =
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
              .single();
      if (waiting) {
        return;
      }
      Thread.sleep(20);
    }
    throw new AssertionError("no session waited on the lock held by backend PID " + blockingPid);
  }

  @Test
  void unknownFirstDispatchFailureAfterConcurrentDeletionAnswersNotFound() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-dispatch-deleted");
    queue.failEnqueue = true;
    queue.beforeEnqueue = () -> deleteVersion(target);
    mvc.perform(post(scansUrl(target)).with(user(OWNER)))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("WORKFLOW_VERSION_NOT_FOUND"));
  }

  private void deleteVersion(UploadedVersion target) {
    try {
      mvc.perform(
              delete("/api/workflows/{w}/versions/{v}", target.workflowId(), target.versionId())
                  .with(user(OWNER)))
          .andExpect(status().isOk());
    } catch (Exception e) {
      throw new AssertionError("version deletion request failed", e);
    }
  }

  @Test
  void rejectedFirstDispatchKeepsTheRunWhenRecoveryAlreadyTookOverTheAttempt() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-reject-takeover");
    String base = scansUrl(target);

    // 최초 SQS 호출이 오래 걸리는 사이 회수기가 같은 시도의 발행을 넘겨받는다(회수기의 발행도 거부됨).
    queue.rejectEnqueue = true;
    queue.beforeEnqueue =
        () -> {
          jdbc.sql(
                  "UPDATE workflow_hub.analysis_job_attempts SET dispatch_attempted_at = clock_timestamp() - interval '10 minutes'")
              .update();
          leaseRecovery.recoverExpired();
        };
    MvcResult created =
        mvc.perform(post(base).with(user(OWNER)).header("Idempotency-Key", "req-takeover"))
            .andExpect(status().isAccepted())
            .andExpect(jsonPath("$.data.executionStatus").value("queued"))
            .andReturn();
    String scanRunId =
        JsonPath.read(created.getResponse().getContentAsString(), "$.data.scanRunId");
    UUID attempt1 = currentAttempt(scanRunId);

    // 최초 요청의 거부가 회수기가 넘겨받은 시도를 failed로 마감하지 않는다.
    mvc.perform(get(base + "/" + scanRunId).with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.executionStatus").value("queued"));
    mvc.perform(post(base).with(user(OWNER)).header("Idempotency-Key", "req-takeover"))
        .andExpect(status().isAccepted())
        .andExpect(jsonPath("$.data.scanRunId").value(scanRunId));

    // SQS가 복구되면 회수기가 같은 attemptId로 발행한다.
    queue.rejectEnqueue = false;
    backdateDispatchAttempt(attempt1);
    leaseRecovery.recoverExpired();
    assertThat(queue.messages()).hasSize(1);
    assertThat(queue.lastMessage().attemptId()).isEqualTo(attempt1);
  }

  @Test
  void queuedTimeoutResendsAnUnconfirmedAttemptOnceBeforeConsumingAnAttempt() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-window");
    String base = scansUrl(target);
    queue.failEnqueue = true;
    MvcResult created =
        mvc.perform(post(base).with(user(OWNER))).andExpect(status().isAccepted()).andReturn();
    String scanRunId =
        JsonPath.read(created.getResponse().getContentAsString(), "$.data.scanRunId");
    UUID attempt1 = currentAttempt(scanRunId);

    // 회수 주기 때문에 재발행 구간을 건너뛰어 미수신 제한 시간까지 지난 상태를 만든다.
    queue.failEnqueue = false;
    jdbc.sql(
            "UPDATE workflow_hub.analysis_jobs SET updated_at = clock_timestamp() - interval '10 minutes'")
        .update();
    backdateDispatchAttempt(attempt1);

    // 시도를 만료하지 않고 같은 attemptId를 먼저 다시 보낸다.
    leaseRecovery.recoverExpired();
    assertThat(queue.messages()).hasSize(1);
    assertThat(queue.lastMessage().attemptId()).isEqualTo(attempt1);
    assertThat(queue.lastMessage().attemptNumber()).isEqualTo(1);
    assertThat(currentAttempt(scanRunId)).isEqualTo(attempt1);

    // 재발행 직후에는 만료하지 않는다. 발행 시각부터 미수신 제한 시간이 지나도 워커가 시작하지 않으면 그때 다음 시도로 넘긴다.
    leaseRecovery.recoverExpired();
    assertThat(queue.messages()).hasSize(1);
    jdbc.sql(
            "UPDATE workflow_hub.analysis_job_attempts SET dispatched_at = clock_timestamp() - interval '10 minutes' WHERE id = :id")
        .param("id", attempt1)
        .update();
    leaseRecovery.recoverExpired();
    assertThat(queue.messages()).hasSize(2);
    assertThat(queue.lastMessage().attemptNumber()).isEqualTo(2);
  }

  private UUID currentAttempt(String scanRunId) {
    return jdbc.sql(
            "SELECT current_attempt_id FROM workflow_hub.analysis_jobs WHERE scan_run_id = :id")
        .param("id", UUID.fromString(scanRunId))
        .query(UUID.class)
        .single();
  }

  private void backdateDispatchAttempt(UUID attemptId) {
    jdbc.sql(
            "UPDATE workflow_hub.analysis_job_attempts SET dispatch_attempted_at = clock_timestamp() - interval '10 minutes' WHERE id = :id")
        .param("id", attemptId)
        .update();
  }

  @Test
  void purgeDoesNotLetOneFailingVersionBlockOtherDueVersions() throws Exception {
    UploadedVersion stuck = uploadWorkflow(OWNER, "k-purge-stuck");
    UploadedVersion later = uploadWorkflow(OWNER, "k-purge-later");
    mvc.perform(post(scansUrl(stuck)).with(user(OWNER))).andExpect(status().isAccepted());
    completeScan(queue.lastMessage(), "analyzed", "completed", "complete", "allow", 0, 0, false);
    String stuckReportKey =
        jdbc.sql(
                "SELECT service_report_s3_key FROM workflow_hub.scan_runs WHERE workflow_version_id = :id")
            .param("id", UUID.fromString(stuck.versionId()))
            .query(String.class)
            .single();
    store.failDeleteKeys.add(stuckReportKey);

    for (UploadedVersion v : new UploadedVersion[] {stuck, later}) {
      mvc.perform(delete("/api/workflows/{workflowId}", v.workflowId()).with(user(OWNER)))
          .andExpect(status().isOk());
    }
    expireVersion(stuck, "2 minutes");
    expireVersion(later, "1 minute");

    String laterKey = versionObjectKey(later);
    // 기한이 먼저인 버전의 결과 객체 삭제가 실패해도 같은 실행이 다음 버전을 정리한다.
    store.deleteLog.clear();
    purge.purgeDue();
    assertThat(purged(stuck)).isFalse();
    assertThat(purged(later)).isTrue();
    assertThat(store.deleteLog).containsExactly(stuckReportKey, laterKey);

    // 재시도 간격이 실행 간격보다 짧아 실패한 버전이 바로 다시 대상이 되어도, 처음 정리하는 버전을 먼저 처리한다.
    UploadedVersion fresh = uploadWorkflow(OWNER, "k-purge-fresh");
    String freshKey = versionObjectKey(fresh);
    deleteVersion(fresh);
    expireVersion(fresh, "1 minute");
    jdbc.sql(
            "UPDATE workflow_hub.workflow_versions SET delete_started_at = clock_timestamp() - interval '1 hour' WHERE id = :id")
        .param("id", UUID.fromString(stuck.versionId()))
        .update();
    store.deleteCalls.set(0);
    store.deleteLog.clear();
    purge.purgeDue();
    assertThat(purged(fresh)).isTrue();
    assertThat(purged(stuck)).isFalse();
    // 처음 정리하는 fresh의 원본을 먼저 지우고, 재시도한 stuck은 거부된 결과 객체에서 멈춘다. 이번 실행에서 stuck을 다시 집지 않는다.
    assertThat(store.deleteLog).containsExactly(freshKey, stuckReportKey);
    assertThat(store.deleteCalls.get()).isEqualTo(2);

    UploadedVersion retry = uploadWorkflow(OWNER, "k-purge-retry");
    String retryKey = versionObjectKey(retry);
    deleteVersion(retry);
    expireVersion(retry, "1 minute");
    jdbc.sql(
            """
            UPDATE workflow_hub.workflow_versions
            SET delete_started_at = CASE WHEN id = :stuckId
                THEN clock_timestamp() - interval '1 hour'
                ELSE clock_timestamp() - interval '2 hours' END
            WHERE id IN (:stuckId, :retryId)
            """)
        .param("stuckId", UUID.fromString(stuck.versionId()))
        .param("retryId", UUID.fromString(retry.versionId()))
        .update();

    // 둘 다 재시도 대상이면 삭제 기한보다 이전 선점 시각이 오래된 버전이 먼저 정리된다.
    store.deleteLog.clear();
    purge.purgeDue();
    assertThat(purged(retry)).isTrue();
    assertThat(purged(stuck)).isFalse();
    assertThat(store.deleteLog).containsExactly(retryKey, stuckReportKey);

    // 원인이 사라지면 재시도에서 마저 정리한다.
    store.failDeleteKeys.clear();
    jdbc.sql(
            "UPDATE workflow_hub.workflow_versions SET delete_started_at = clock_timestamp() - interval '1 hour' WHERE id = :id")
        .param("id", UUID.fromString(stuck.versionId()))
        .update();
    purge.purgeDue();
    assertThat(purged(stuck)).isTrue();
    assertThat(store.objects()).isEmpty();
  }

  @Test
  void purgeStopsTheRunAfterConsecutiveFailuresDuringAnS3Outage() throws Exception {
    UploadedVersion[] due = {
      uploadWorkflow(OWNER, "k-outage-1"),
      uploadWorkflow(OWNER, "k-outage-2"),
      uploadWorkflow(OWNER, "k-outage-3"),
      uploadWorkflow(OWNER, "k-outage-4")
    };
    for (UploadedVersion v : due) {
      deleteVersion(v);
      expireVersion(v, "1 minute");
    }
    // S3에 닿지 못하면(시간 초과 등) 첫 호출에서 멈춰 스케줄러를 S3 호출 제한 한 번 이상 붙잡지 않는다.
    store.deleteUnavailable = true;
    store.deleteCalls.set(0);
    purge.purgeDue();
    assertThat(store.deleteCalls.get()).isEqualTo(1);

    // 객체 거부가 이어지면 연속 실패 한도(2)에서 멈춘다. 앞 실행에서 선점한 버전을 빼도 적격 버전이 세 개 남지만 세 번째는 선점하지 않는다.
    store.deleteUnavailable = false;
    store.failDeletes = true;
    store.deleteCalls.set(0);
    purge.purgeDue();
    assertThat(store.deleteCalls.get()).isEqualTo(2);
    assertThat(claimed(due[3])).isFalse();
    for (UploadedVersion v : due) {
      assertThat(purged(v)).isFalse();
    }
  }

  @Test
  void purgeStopsTheRunAtTheTotalFailureLimitWhenFailuresAlternate() throws Exception {
    UploadedVersion[] due = new UploadedVersion[6];
    for (int i = 0; i < due.length; i++) {
      due[i] = uploadWorkflow(OWNER, "k-alternate-" + i);
      String key =
          jdbc.sql("SELECT s3_object_key FROM workflow_hub.workflow_versions WHERE id = :id")
              .param("id", UUID.fromString(due[i].versionId()))
              .query(String.class)
              .single();
      // 기한 순서로 1·3·5번째 버전의 원본 삭제만 거부된다.
      if (i % 2 == 0) {
        store.failDeleteKeys.add(key);
      }
      deleteVersion(due[i]);
      expireVersion(due[i], (60 - i) + " minutes");
    }
    store.deleteCalls.set(0);

    // 실패·성공·실패·성공·실패에서 총 실패 한도(3)에 걸려 멈추고, 마지막 버전은 다음 실행으로 남는다.
    purge.purgeDue();
    assertThat(store.deleteCalls.get()).isEqualTo(5);
    assertThat(purged(due[1])).isTrue();
    assertThat(purged(due[3])).isTrue();
    assertThat(purged(due[0])).isFalse();
    assertThat(purged(due[2])).isFalse();
    assertThat(purged(due[4])).isFalse();
    assertThat(purged(due[5])).isFalse();
  }

  @Test
  void deferredVersionsResumeWithoutDelayButRetriesFollowTheRealLastClaim() throws Exception {
    UploadedVersion older = uploadWorkflow(OWNER, "k-order-older");
    UploadedVersion deferred = uploadWorkflow(OWNER, "k-order-deferred");
    String olderKey = versionObjectKey(older);
    String deferredKey = versionObjectKey(deferred);
    for (UploadedVersion v : new UploadedVersion[] {older, deferred}) {
      deleteVersion(v);
      expireVersion(v, "1 hour");
    }
    // older는 20분 전에 선점됐다가 실패한 재시도 대상, deferred는 1분 전에 선점돼 한도로 미룬 버전이다.
    jdbc.sql(
            """
            UPDATE workflow_hub.workflow_versions
            SET delete_started_at = CASE WHEN id = :olderId
                    THEN clock_timestamp() - interval '20 minutes'
                    ELSE clock_timestamp() - interval '1 minute' END,
                purge_deferred = (id = :deferredId)
            WHERE id IN (:olderId, :deferredId)
            """)
        .param("olderId", UUID.fromString(older.versionId()))
        .param("deferredId", UUID.fromString(deferred.versionId()))
        .update();

    // 미룬 버전은 재시도 간격 전이어도 이어받지만, 선점 시각이 더 오래된 재시도 버전보다 앞서지 않는다.
    store.deleteLog.clear();
    purge.purgeDue();
    assertThat(store.deleteLog).containsExactly(olderKey, deferredKey);
    assertThat(purged(older)).isTrue();
    assertThat(purged(deferred)).isTrue();
  }

  @Test
  void purgeLimitsDeleteCallsPerRunAndResumesFromRecordedProgress() throws Exception {
    UploadedVersion target = uploadWorkflow(OWNER, "k-purge-budget");
    UUID versionId = UUID.fromString(target.versionId());
    // 결과 객체 두 개씩을 가진 완료 검사 150건(객체 300개)을 만든다.
    jdbc.sql(
            """
            INSERT INTO workflow_hub.scan_runs (
                workflow_id, workflow_version_id, input_sha256, size_bytes,
                execution_status, analysis_coverage, service_report_s3_key, assessment_s3_key)
            SELECT :workflowId, :versionId, repeat('a', 64), 10, 'completed', 'checked',
                   'scan-results/budget/' || g || '/service-report.json',
                   'scan-results/budget/' || g || '/assessment.json'
            FROM generate_series(1, 150) AS g
            """)
        .param("workflowId", UUID.fromString(target.workflowId()))
        .param("versionId", versionId)
        .update();
    for (int i = 1; i <= 150; i++) {
      store.objects().put("scan-results/budget/" + i + "/service-report.json", new byte[] {1});
      store.objects().put("scan-results/budget/" + i + "/assessment.json", new byte[] {1});
    }
    mvc.perform(delete("/api/workflows/{workflowId}", target.workflowId()).with(user(OWNER)))
        .andExpect(status().isOk());
    expireVersion(target, "1 minute");
    store.deleteCalls.set(0);

    // 한 실행의 삭제 호출은 200회를 넘지 않고, 지운 검사 행의 키를 비워 진행 상태를 남긴다.
    purge.purgeDue();
    assertThat(store.deleteCalls.get()).isEqualTo(200);
    assertThat(purged(target)).isFalse();
    assertThat(remainingScanKeys(versionId)).isEqualTo(50L);
    // 미룬 버전은 마지막 선점 시각을 앞당기지 않고 표시만 남겨, 재시도 정렬이 실제 선점 시각을 따른다.
    assertThat(
            jdbc.sql(
                    """
                    SELECT purge_deferred
                       AND delete_started_at > clock_timestamp() - interval '1 minute'
                    FROM workflow_hub.workflow_versions WHERE id = :id
                    """)
                .param("id", versionId)
                .query(Boolean.class)
                .single())
        .isTrue();

    // 다음 실행은 남은 객체와 원본을 지운 뒤에만 정리 완료로 표시한다.
    purge.purgeDue();
    assertThat(store.deleteCalls.get()).isEqualTo(301);
    assertThat(purged(target)).isTrue();
    assertThat(remainingScanKeys(versionId)).isZero();
    assertThat(store.objects()).isEmpty();
  }

  private boolean dispatched(UUID attemptId) {
    return jdbc.sql(
            "SELECT dispatched_at IS NOT NULL FROM workflow_hub.analysis_job_attempts WHERE id = :id")
        .param("id", attemptId)
        .query(Boolean.class)
        .single();
  }

  private void expireVersion(UploadedVersion v, String ago) {
    jdbc.sql(
            "UPDATE workflow_hub.workflow_versions SET delete_after = clock_timestamp() - CAST(:ago AS interval) WHERE id = :id")
        .param("ago", ago)
        .param("id", UUID.fromString(v.versionId()))
        .update();
  }

  private boolean claimed(UploadedVersion v) {
    return jdbc.sql(
            "SELECT delete_started_at IS NOT NULL FROM workflow_hub.workflow_versions WHERE id = :id")
        .param("id", UUID.fromString(v.versionId()))
        .query(Boolean.class)
        .single();
  }

  private String versionObjectKey(UploadedVersion v) {
    return jdbc.sql("SELECT s3_object_key FROM workflow_hub.workflow_versions WHERE id = :id")
        .param("id", UUID.fromString(v.versionId()))
        .query(String.class)
        .single();
  }

  private boolean purged(UploadedVersion v) {
    return jdbc.sql(
            "SELECT purged_at IS NOT NULL FROM workflow_hub.workflow_versions WHERE id = :id")
        .param("id", UUID.fromString(v.versionId()))
        .query(Boolean.class)
        .single();
  }

  private Long remainingScanKeys(UUID versionId) {
    return jdbc.sql(
            "SELECT count(*) FROM workflow_hub.scan_runs WHERE workflow_version_id = :id AND service_report_s3_key IS NOT NULL")
        .param("id", versionId)
        .query(Long.class)
        .single();
  }

  private void startScan(ScanTaskMessage task) throws Exception {
    mvc.perform(
            get(
                    "/internal/worker/v1/tasks/{taskId}/attempts/{attemptId}/file",
                    task.taskId(),
                    task.attemptId())
                .header("Authorization", "Bearer " + WORKER_TOKEN))
        .andExpect(status().isOk());
  }

  private void completeScan(
      ScanTaskMessage task,
      String assessmentStatus,
      String reportExecStatus,
      String analysisStatus,
      String decision,
      int findings,
      int analysisGaps,
      boolean reviewRequired)
      throws Exception {
    completeScan(
        task,
        assessmentStatus,
        reportExecStatus,
        analysisStatus,
        decision,
        findings,
        findings,
        analysisGaps,
        reviewRequired,
        """
        [{
          "base":{"status":"analyzed","rules":[{"ruleId":"CONTENT_PII_CANDIDATE","category":"pii",
            "coverage":[{"status":"checked"}],"findings":[]}]},
          "extensionRules":[{"ruleId":"PRESIDIO_PII_CANDIDATES","category":"pii",
            "coverage":[{"status":"checked"}],"findings":[]}]
        }]
        """);
  }

  private void completeScan(
      ScanTaskMessage task,
      String assessmentStatus,
      String reportExecStatus,
      String analysisStatus,
      String decision,
      int findings,
      int highRiskFindings,
      int analysisGaps,
      boolean reviewRequired,
      String assessmentFiles)
      throws Exception {
    startScan(task);

    String body =
        """
        {
          "contractVersion": "1.0.0",
          "taskId": "%s",
          "attemptId": "%s",
          "scanRunId": "%s",
          "workflowVersionId": "%s",
          "inputSha256": "%s",
          "versions": {
            "contractVersion": "1.0.0",
            "inspectionVersion": "1.1.0",
            "assessmentVersion": "1.0.0",
            "engineVersion": "0.10.0",
            "rulesVersion": "0.10.0",
            "adapterVersion": "n8n@2.48.7/workflow-json@1"
          },
          "outcome": "completed",
          "inspection": {
            "inspectionVersion": "1.1.0",
            "inputSha256": "%s",
            "assessment": {
              "assessmentVersion": "1.0.0",
              "engineVersion": "0.10.0",
              "inputSha256": "%s",
              "execution": "not_run",
              "status": "%s",
              "decision": "%s",
              "files": %s
            },
            "serviceReport": {
              "serviceReportVersion": "1.1.0",
              "inputSha256": "%s",
              "executionStatus": "%s",
              "analysisStatus": "%s",
              "headline": "지원 범위의 검사 결과와 사용 조건을 확인하세요",
              "counts": {
                "findings": %d,
                "observations": 0,
                "analysisGaps": %d,
                "environmentChecks": 1,
                "scopeNotes": 0
              },
              "serviceScope": {
                "highRiskFindingCount": %d,
                "sinkReachableGapCount": %d,
                "isolatedGapCount": 0,
                "usageNoticeCount": 1,
                "excludedScopeNoticeCount": 0,
                "securityReviewRequired": %s
              },
              "findings": [],
              "analysisGaps": [],
              "environmentChecks": [],
              "scopeNotes": [],
              "truncated": false
            },
            "llm": {
              "status": "unavailable",
              "code": "disabled",
              "inputSha256": "%s"
            }
          }
        }
        """
            .formatted(
                task.taskId(),
                task.attemptId(),
                task.scanRunId(),
                task.workflowVersionId(),
                task.inputSha256(),
                task.inputSha256(),
                task.inputSha256(),
                assessmentStatus,
                decision,
                assessmentFiles,
                task.inputSha256(),
                reportExecStatus,
                analysisStatus,
                findings,
                analysisGaps,
                highRiskFindings,
                analysisGaps,
                reviewRequired,
                task.inputSha256());

    byte[] raw = body.getBytes(StandardCharsets.UTF_8);
    mvc.perform(
            put(
                    "/internal/worker/v1/tasks/{taskId}/attempts/{attemptId}/result",
                    task.taskId(),
                    task.attemptId())
                .header("Authorization", "Bearer " + WORKER_TOKEN)
                .header("Idempotency-Key", sha256(raw))
                .contentType(MediaType.APPLICATION_JSON)
                .content(raw))
        .andExpect(status().isCreated());
  }

  private UploadedVersion uploadWorkflow(String owner, String key) throws Exception {
    MockMultipartFile file =
        new MockMultipartFile(
            "file", "workflow.json", MediaType.APPLICATION_JSON_VALUE, WORKFLOW_BYTES);
    MvcResult result =
        mvc.perform(
                multipart("/api/workflows")
                    .file(file)
                    .header("Idempotency-Key", key)
                    .with(user(owner)))
            .andExpect(status().isCreated())
            .andReturn();
    String json = result.getResponse().getContentAsString();
    UploadedVersion uploaded =
        new UploadedVersion(
            JsonPath.read(json, "$.data.workflowId"), JsonPath.read(json, "$.data.versionId"));
    // 업로드가 자동으로 시작한 검사는 치우고, 수동 요청 시나리오를 빈 이력에서 시작한다.
    AutoScanTestSupport.discardAutoScan(jdbc, queue, UUID.fromString(uploaded.versionId()));
    return uploaded;
  }

  private static String scansUrl(UploadedVersion v) {
    return "/api/workflows/" + v.workflowId() + "/versions/" + v.versionId() + "/scans";
  }

  private static RequestPostProcessor user(String subject) {
    return jwt().jwt(token -> token.subject(subject));
  }

  private static String sha256(byte[] bytes) throws Exception {
    return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
  }

  private record UploadedVersion(String workflowId, String versionId) {}
}
