package dev.workflowhub.workflow.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import dev.workflowhub.PostgresTestConfiguration;
import dev.workflowhub.workflow.service.GuideException;
import dev.workflowhub.workflow.service.GuideSecretScanner;
import dev.workflowhub.workflow.service.OpenAiGuideClient;
import dev.workflowhub.workflow.service.WorkflowGuideService;
import dev.workflowhub.workflow.storage.InMemoryWorkflowObjectStore;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@SpringBootTest
@AutoConfigureMockMvc
@Import({PostgresTestConfiguration.class, WorkflowUploadTests.StoreConfiguration.class})
@Transactional
@ExtendWith(OutputCaptureExtension.class)
class WorkflowGuideTests {
  @Autowired MockMvc mvc;
  @Autowired JdbcClient jdbc;
  @Autowired javax.sql.DataSource dataSource;
  @MockitoSpyBean InMemoryWorkflowObjectStore store;
  @Autowired WorkflowGuideService guides;
  @MockitoBean OpenAiGuideClient client;
  @MockitoBean GuideSecretScanner scanner;
  private static final String HASH =
      "39278d6adb2edb75f81386e16e46a03431f16e6bbc929ebdae171ea3fbf90932";
  private static final String ROUTE = "/api/workflows/{workflow}/versions/{version}/guide/generate";

  @Test
  void rejectsForeignOwnerAndIncompleteScan() throws Exception {
    UUID workflow = UUID.randomUUID();
    UUID version = seed(workflow);
    mvc.perform(
            post(ROUTE, workflow, version)
                .with(jwt().jwt(j -> j.subject("other")))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"consent\":true}"))
        .andExpect(status().isNotFound());
    mvc.perform(
            post(ROUTE, workflow, version)
                .with(jwt().jwt(j -> j.subject("owner")))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"consent\":true}"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("COMPLETED_SCAN_REQUIRED"));
  }

  @Test
  void providerFailureDoesNotConsumeGeneration() throws Exception {
    UUID workflow = UUID.randomUUID();
    UUID version = seed(workflow);
    jdbc.sql(
            """
        INSERT INTO workflow_hub.scan_runs
          (workflow_id, workflow_version_id, input_sha256, size_bytes, execution_status, analysis_coverage,
           service_report_s3_key, assessment_s3_key)
        VALUES (:workflow, :version, :hash, 2, 'completed', 'checked', :report, :assessment)
        """)
        .param("workflow", workflow)
        .param("version", version)
        .param("hash", HASH)
        .param("report", "report-" + version)
        .param("assessment", "assessment-" + version)
        .update();
    store.put("report-" + version, "{}".getBytes(StandardCharsets.UTF_8));
    when(client.generate(anyString()))
        .thenThrow(new OpenAiGuideClient.GuideGenerationUnavailableException())
        .thenReturn("synthetic guide");
    mvc.perform(
            post(ROUTE, workflow, version)
                .with(jwt().jwt(j -> j.subject("owner")))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"consent\":true}"))
        .andExpect(status().isServiceUnavailable());
    mvc.perform(
            post(ROUTE, workflow, version)
                .with(jwt().jwt(j -> j.subject("owner")))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"consent\":true}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.content").value("synthetic guide"));
    mvc.perform(
            post(ROUTE, workflow, version)
                .with(jwt().jwt(j -> j.subject("owner")))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"consent\":true}"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("GUIDE_ALREADY_GENERATED"));
  }

  @Test
  void generationRejectsMismatchedScanHashBeforeCallingProvider() throws Exception {
    UUID workflow = UUID.randomUUID();
    UUID version = seed(workflow);
    jdbc.sql(
            """
        INSERT INTO workflow_hub.scan_runs
          (workflow_id, workflow_version_id, input_sha256, size_bytes, execution_status, analysis_coverage)
        VALUES (:workflow, :version, :hash, 2, 'completed', 'checked')
        """)
        .param("workflow", workflow)
        .param("version", version)
        .param("hash", "b".repeat(64))
        .update();
    mvc.perform(
            post(ROUTE, workflow, version)
                .with(jwt().jwt(j -> j.subject("owner")))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"consent\":true}"))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("GUIDE_INPUT_HASH_MISMATCH"));
    verify(client, never()).generate(anyString());
  }

  @Test
  void storageFailureForWorkflowOrReportReturnsUnavailableWithoutConsumingGeneration()
      throws Exception {
    UUID workflow = UUID.randomUUID();
    UUID version = seed(workflow);
    String report = "report-" + version;
    jdbc.sql(
            """
        INSERT INTO workflow_hub.scan_runs
          (workflow_id, workflow_version_id, input_sha256, size_bytes, execution_status, analysis_coverage,
           service_report_s3_key, assessment_s3_key)
        VALUES (:workflow, :version, :hash, 2, 'completed', 'checked', :report, :assessment)
        """)
        .param("workflow", workflow)
        .param("version", version)
        .param("hash", HASH)
        .param("report", report)
        .param("assessment", "assessment-" + version)
        .update();
    store.put(report, "{}".getBytes(StandardCharsets.UTF_8));
    doThrow(new IllegalStateException("sensitive storage details"))
        .when(store)
        .get("workflow-" + version);
    mvc.perform(
            post(ROUTE, workflow, version)
                .with(jwt().jwt(j -> j.subject("owner")))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"consent\":true}"))
        .andExpect(status().isServiceUnavailable())
        .andExpect(jsonPath("$.code").value("STORAGE_UNAVAILABLE"));
    reset(store);
    doThrow(new IllegalStateException("sensitive storage details")).when(store).get(report);
    mvc.perform(
            post(ROUTE, workflow, version)
                .with(jwt().jwt(j -> j.subject("owner")))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"consent\":true}"))
        .andExpect(status().isServiceUnavailable())
        .andExpect(jsonPath("$.code").value("STORAGE_UNAVAILABLE"));
    verify(client, never()).generate(anyString());
    assertThat(
            jdbc.sql(
                    "SELECT count(*) FROM workflow_hub.workflow_version_guides WHERE version_id = :id")
                .param("id", version)
                .query(Integer.class)
                .single())
        .isZero();
  }

  @Test
  void malformedPrivateJsonReturnsSafeErrorWithoutLoggingInput(CapturedOutput output)
      throws Exception {
    for (boolean badWorkflow : new boolean[] {true, false}) {
      UUID workflow = UUID.randomUUID();
      UUID version = seed(workflow);
      String badJson = "{\"privateSyntheticMarker\":";
      byte[] bad = badJson.getBytes(StandardCharsets.UTF_8);
      String hash =
          badWorkflow
              ? HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bad))
              : HASH;
      String report = "report-" + version;
      if (badWorkflow) {
        store.objects().put("workflow-" + version, bad);
        jdbc.sql("UPDATE workflow_hub.workflow_versions SET content_sha256 = :hash WHERE id = :id")
            .param("hash", hash)
            .param("id", version)
            .update();
      }
      store.put(report, (badWorkflow ? "{}" : badJson).getBytes(StandardCharsets.UTF_8));
      jdbc.sql(
              """
          INSERT INTO workflow_hub.scan_runs
            (workflow_id, workflow_version_id, input_sha256, size_bytes, execution_status, analysis_coverage,
             service_report_s3_key, assessment_s3_key)
          VALUES (:workflow, :version, :hash, 2, 'completed', 'checked', :report, :assessment)
          """)
          .param("workflow", workflow)
          .param("version", version)
          .param("hash", hash)
          .param("report", report)
          .param("assessment", "assessment-" + version)
          .update();
      mvc.perform(
              post(ROUTE, workflow, version)
                  .with(jwt().jwt(j -> j.subject("owner")))
                  .contentType(MediaType.APPLICATION_JSON)
                  .content("{\"consent\":true}"))
          .andExpect(status().isServiceUnavailable())
          .andExpect(jsonPath("$.code").value("STORAGE_UNAVAILABLE"));
    }
    verify(client, never()).generate(anyString());
    assertThat(output.getAll()).doesNotContain("privateSyntheticMarker");
  }

  @Test
  void copyPreservesProvenanceAndDoesNotConsumeTargetGeneration() throws Exception {
    UUID workflow = UUID.randomUUID();
    UUID source = seed(workflow);
    UUID target = UUID.randomUUID();
    jdbc.sql(
            "UPDATE workflow_hub.workflow_versions SET created_at = now() - interval '1 day' WHERE id = :id")
        .param("id", source)
        .update();
    jdbc.sql(
            """
        INSERT INTO workflow_hub.workflow_versions(id, workflow_id, version, s3_object_key, content_sha256, size_bytes)
        VALUES (:id, :workflow, 'v2', :key, :hash, 2)
        """)
        .param("id", target)
        .param("workflow", workflow)
        .param("key", "workflow-" + target)
        .param("hash", HASH)
        .update();
    jdbc.sql(
            """
        INSERT INTO workflow_hub.workflow_version_guides(version_id, content, model, generated_at, author_edited, generation_used)
        VALUES (:id, 'synthetic', 'gpt-6-luna', now(), true, true)
        """)
        .param("id", source)
        .update();
    String route = "/api/workflows/{workflow}/versions/{version}/guide/copy";
    mvc.perform(
            post(route, workflow, target)
                .with(jwt().jwt(j -> j.subject("owner")))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"sourceVersionId\":\"" + source + "\"}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.authorEdited").value(true))
        .andExpect(jsonPath("$.data.generationUsed").value(false));
    mvc.perform(
            post(route, workflow, target)
                .with(jwt().jwt(j -> j.subject("owner")))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"sourceVersionId\":\"" + source + "\"}"))
        .andExpect(status().isConflict());
  }

  @Test
  void disabledDownloadRejectsGenerationAndEditRejectsDetectedSecrets() throws Exception {
    UUID workflow = UUID.randomUUID();
    UUID version = seed(workflow);
    jdbc.sql("UPDATE workflow_hub.workflow_versions SET download_enabled = false WHERE id = :id")
        .param("id", version)
        .update();
    mvc.perform(
            post(ROUTE, workflow, version)
                .with(jwt().jwt(j -> j.subject("owner")))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"consent\":true}"))
        .andExpect(status().isForbidden())
        .andExpect(jsonPath("$.code").value("VERSION_DOWNLOAD_DISABLED"));
    jdbc.sql(
            """
        INSERT INTO workflow_hub.workflow_version_guides(version_id, content, model, generated_at)
        VALUES (:id, 'safe', 'gpt-6-luna', now())
        """)
        .param("id", version)
        .update();
    when(scanner.containsSecrets("synthetic secret")).thenReturn(true);
    mvc.perform(
            patch("/api/workflows/{workflow}/versions/{version}/guide", workflow, version)
                .with(jwt().jwt(j -> j.subject("owner")))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"content\":\"synthetic secret\"}"))
        .andExpect(status().isUnprocessableEntity())
        .andExpect(jsonPath("$.code").value("GUIDE_SECRET_DETECTED"));
  }

  @Test
  @Transactional(propagation = Propagation.NOT_SUPPORTED)
  void concurrentGenerationCallsProviderOnce() throws Exception {
    UUID workflow = UUID.randomUUID();
    UUID version = seed(workflow);
    jdbc.sql(
            """
        INSERT INTO workflow_hub.scan_runs
          (workflow_id, workflow_version_id, input_sha256, size_bytes, execution_status, analysis_coverage)
        VALUES (:workflow, :version, :hash, 2, 'completed', 'checked')
        """)
        .param("workflow", workflow)
        .param("version", version)
        .param("hash", HASH)
        .update();
    CountDownLatch entered = new CountDownLatch(1);
    CountDownLatch release = new CountDownLatch(1);
    when(client.generate(anyString()))
        .thenAnswer(
            invocation -> {
              entered.countDown();
              if (!release.await(5, TimeUnit.SECONDS))
                throw new IllegalStateException("test timeout");
              return "synthetic";
            });
    try (var executor = Executors.newFixedThreadPool(2)) {
      var first =
          executor.submit(
              () -> guides.generate("owner", workflow.toString(), version.toString(), true));
      assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue();
      assertThatThrownBy(
              () ->
                  guides.copy(
                      "owner",
                      workflow.toString(),
                      version.toString(),
                      UUID.randomUUID().toString()))
          .isInstanceOf(GuideException.class)
          .extracting(error -> ((GuideException) error).code())
          .isEqualTo("GUIDE_BUSY");
      var second =
          executor.submit(
              () -> {
                try {
                  guides.generate("owner", workflow.toString(), version.toString(), true);
                  return "unexpected success";
                } catch (GuideException e) {
                  return e.code();
                }
              });
      assertThat(second.get(10, TimeUnit.SECONDS)).isEqualTo("GUIDE_BUSY");
      release.countDown();
      assertThat(first.get(10, TimeUnit.SECONDS).content()).isEqualTo("synthetic");
      verify(client, times(1)).generate(anyString());
    } finally {
      release.countDown();
      jdbc.sql("DELETE FROM workflow_hub.workflow_version_guides WHERE version_id = :id")
          .param("id", version)
          .update();
      jdbc.sql("DELETE FROM workflow_hub.scan_runs WHERE workflow_version_id = :id")
          .param("id", version)
          .update();
      jdbc.sql("DELETE FROM workflow_hub.workflow_versions WHERE id = :id")
          .param("id", version)
          .update();
      jdbc.sql("DELETE FROM workflow_hub.workflows WHERE id = :id").param("id", workflow).update();
    }
  }

  private static final String GUIDE = "/api/workflows/{workflow}/versions/{version}/guide";

  @Test
  void ownerCanReadPrivateGuideAndNullWhenMissing() throws Exception {
    UUID workflow = UUID.randomUUID();
    UUID version = seed(workflow);
    mvc.perform(get(GUIDE, workflow, version).with(jwt().jwt(j -> j.subject("owner"))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data").value(org.hamcrest.Matchers.nullValue()));
    jdbc.sql(
            """
        INSERT INTO workflow_hub.workflow_version_guides(version_id, content, model, generated_at, author_edited, generation_used)
        VALUES (:id, 'private guide', 'gpt-6-luna', now(), true, true)
        """)
        .param("id", version)
        .update();
    mvc.perform(get(GUIDE, workflow, version).with(jwt().jwt(j -> j.subject("owner"))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.content").value("private guide"))
        .andExpect(jsonPath("$.data.authorEdited").value(true))
        .andExpect(jsonPath("$.data.generationUsed").value(true));
  }

  @Test
  void guideEndpointsRejectForeignOwnerAndAnonymousCallers() throws Exception {
    UUID workflow = UUID.randomUUID();
    UUID version = seed(workflow);
    jdbc.sql(
            """
        INSERT INTO workflow_hub.workflow_version_guides(version_id, content, model, generated_at)
        VALUES (:id, 'private guide', 'gpt-6-luna', now())
        """)
        .param("id", version)
        .update();
    var other = jwt().jwt(j -> j.subject("other"));
    mvc.perform(get(GUIDE, workflow, version).with(other)).andExpect(status().isNotFound());
    mvc.perform(
            patch(GUIDE, workflow, version)
                .with(other)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"content\":\"hijack\"}"))
        .andExpect(status().isNotFound());
    mvc.perform(
            post(GUIDE + "/copy", workflow, version)
                .with(other)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"sourceVersionId\":\"" + version + "\"}"))
        .andExpect(status().isNotFound());
    verify(scanner, never()).containsSecrets(anyString());
    mvc.perform(get(GUIDE, workflow, version)).andExpect(status().isUnauthorized());
    mvc.perform(
            patch(GUIDE, workflow, version)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"content\":\"x\"}"))
        .andExpect(status().isUnauthorized());
    mvc.perform(
            post(GUIDE + "/copy", workflow, version)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"sourceVersionId\":\"" + version + "\"}"))
        .andExpect(status().isUnauthorized());
    mvc.perform(
            post(ROUTE, workflow, version)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"consent\":true}"))
        .andExpect(status().isUnauthorized());
    assertThat(
            jdbc.sql(
                    "SELECT content FROM workflow_hub.workflow_version_guides WHERE version_id = :id")
                .param("id", version)
                .query(String.class)
                .single())
        .isEqualTo("private guide");
  }

  @Test
  void generationOverwritesExistingGuideWhenNotYetGenerated() throws Exception {
    UUID workflow = UUID.randomUUID();
    UUID version = seed(workflow);
    jdbc.sql(
            """
        INSERT INTO workflow_hub.scan_runs
          (workflow_id, workflow_version_id, input_sha256, size_bytes, execution_status, analysis_coverage)
        VALUES (:workflow, :version, :hash, 2, 'completed', 'checked')
        """)
        .param("workflow", workflow)
        .param("version", version)
        .param("hash", HASH)
        .update();
    jdbc.sql(
            """
        INSERT INTO workflow_hub.workflow_version_guides(version_id, content, model, generated_at, author_edited, generation_used)
        VALUES (:id, 'copied and edited', 'gpt-6-luna', now(), true, false)
        """)
        .param("id", version)
        .update();
    when(client.generate(anyString())).thenReturn("regenerated");
    mvc.perform(
            post(ROUTE, workflow, version)
                .with(jwt().jwt(j -> j.subject("owner")))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"consent\":true}"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.content").value("regenerated"))
        .andExpect(jsonPath("$.data.authorEdited").value(false))
        .andExpect(jsonPath("$.data.generationUsed").value(true));
  }

  @Test
  void editDuringAnotherGuideOperationFailsFastWithoutWriting() throws Exception {
    UUID workflow = UUID.randomUUID();
    UUID version = seed(workflow);
    jdbc.sql(
            """
        INSERT INTO workflow_hub.workflow_version_guides(version_id, content, model, generated_at)
        VALUES (:id, 'original', 'gpt-6-luna', now())
        """)
        .param("id", version)
        .update();
    // 다른 연결이 진행 중인 생성처럼 같은 안내 잠금을 쥐고 있는 상황을 만든다.
    try (var connection = dataSource.getConnection();
        var lock =
            connection.prepareStatement(
                "SELECT pg_advisory_lock(hashtextextended(CAST(? AS text), 7269))")) {
      lock.setString(1, version.toString());
      lock.execute();
      try {
        mvc.perform(
                patch(GUIDE, workflow, version)
                    .with(jwt().jwt(j -> j.subject("owner")))
                    .contentType(MediaType.APPLICATION_JSON)
                    .content("{\"content\":\"stale edit\"}"))
            .andExpect(status().isConflict())
            .andExpect(jsonPath("$.code").value("GUIDE_BUSY"));
      } finally {
        try (var unlock =
            connection.prepareStatement(
                "SELECT pg_advisory_unlock(hashtextextended(CAST(? AS text), 7269))")) {
          unlock.setString(1, version.toString());
          unlock.execute();
        }
      }
    }
    verify(scanner, never()).containsSecrets(anyString());
    assertThat(
            jdbc.sql(
                    "SELECT content FROM workflow_hub.workflow_version_guides WHERE version_id = :id")
                .param("id", version)
                .query(String.class)
                .single())
        .isEqualTo("original");
  }

  @Test
  @Transactional(propagation = Propagation.NOT_SUPPORTED)
  void editRejectsGuideChangedDuringSecretScan() throws Exception {
    UUID workflow = UUID.randomUUID();
    UUID version = seed(workflow);
    try {
      jdbc.sql(
              """
          INSERT INTO workflow_hub.workflow_version_guides(version_id, content, model, generated_at)
          VALUES (:id, 'copied', 'gpt-6-luna', now())
          """)
          .param("id", version)
          .update();
      // 검사가 도는 동안 다른 연결의 생성 요청이 새 본문을 커밋한 상황을 만든다.
      when(scanner.containsSecrets("stale edit"))
          .thenAnswer(
              invocation -> {
                try (var executor = Executors.newSingleThreadExecutor()) {
                  executor
                      .submit(
                          () ->
                              jdbc.sql(
                                      """
                                  UPDATE workflow_hub.workflow_version_guides
                                  SET content = 'generated', updated_at = now(),
                                      author_edited = false, generation_used = true
                                  WHERE version_id = :id
                                  """)
                                  .param("id", version)
                                  .update())
                      .get(5, TimeUnit.SECONDS);
                }
                return false;
              });
      mvc.perform(
              patch(GUIDE, workflow, version)
                  .with(jwt().jwt(j -> j.subject("owner")))
                  .contentType(MediaType.APPLICATION_JSON)
                  .content("{\"content\":\"stale edit\"}"))
          .andExpect(status().isConflict())
          .andExpect(jsonPath("$.code").value("GUIDE_CHANGED"));
      assertThat(
              jdbc.sql(
                      """
                  SELECT content || ':' || author_edited || ':' || generation_used
                  FROM workflow_hub.workflow_version_guides WHERE version_id = :id
                  """)
                  .param("id", version)
                  .query(String.class)
                  .single())
          .isEqualTo("generated:false:true");
    } finally {
      jdbc.sql("DELETE FROM workflow_hub.workflow_version_guides WHERE version_id = :id")
          .param("id", version)
          .update();
      jdbc.sql("DELETE FROM workflow_hub.workflow_versions WHERE id = :id")
          .param("id", version)
          .update();
      jdbc.sql("DELETE FROM workflow_hub.workflows WHERE id = :id").param("id", workflow).update();
    }
  }

  private UUID seed(UUID workflow) {
    UUID version = UUID.randomUUID();
    jdbc.sql(
            "INSERT INTO workflow_hub.workflows(id, owner_id, title) VALUES (:id, 'owner', 'test')")
        .param("id", workflow)
        .update();
    String key = "workflow-" + version;
    jdbc.sql(
            """
        INSERT INTO workflow_hub.workflow_versions(id, workflow_id, version, s3_object_key, content_sha256, size_bytes)
        VALUES (:version, :workflow, 'v1', :key, :hash, 2)
        """)
        .param("version", version)
        .param("workflow", workflow)
        .param("key", key)
        .param("hash", HASH)
        .update();
    store.put(key, "{\"nodes\":[],\"connections\":{}}".getBytes(StandardCharsets.UTF_8));
    return version;
  }
}
