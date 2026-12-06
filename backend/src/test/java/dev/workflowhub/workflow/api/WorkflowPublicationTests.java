package dev.workflowhub.workflow.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import dev.workflowhub.PostgresTestConfiguration;
import dev.workflowhub.workflow.storage.InMemoryWorkflowObjectStore;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

@SpringBootTest(
    properties = {
      "app.analysis.current-engine-version=1.0.0",
      "app.analysis.current-rules-version=1.0.0"
    })
@AutoConfigureMockMvc
@Import({PostgresTestConfiguration.class, WorkflowUploadTests.StoreConfiguration.class})
class WorkflowPublicationTests {
  private static final String OWNER = "publisher-a";
  private static final String VISITOR = "downloader-b";
  private static final String PUBLIC = "/api/public/workflows";
  private static final String PUBLIC_VERSION = PUBLIC + "/{workflowId}/versions/{versionId}";
  private static final String OWNED_VERSION = "/api/workflows/{workflowId}/versions/{versionId}";
  private static final String PUBLISH_BODY =
      """
      {
        "sourceUrl": "https://example.com/synthetic",
        "redistributionType": "MIT",
        "sensitiveDataReview": {
          "noSecrets": true,
          "noDirectAuthHeaders": true,
          "noPinData": true,
          "noPersonalData": true,
          "noInternalAddresses": true
        }
      }
      """;
  private static final byte[] ORIGINAL =
      """
      {
        "name": "합성 공개 워크플로",
        "nodes": [{"name": "Start", "type": "n8n-nodes-base.manualTrigger"}],
        "connections": {}
      }
      """
          .replace("\n", "\r\n")
          .getBytes(StandardCharsets.UTF_8);

  @Autowired MockMvc mvc;
  @Autowired JdbcClient jdbc;
  @MockitoSpyBean InMemoryWorkflowObjectStore store;

  @BeforeEach
  void reset() {
    jdbc.sql("DELETE FROM workflow_hub.workflow_version_publications").update();
    jdbc.sql("DELETE FROM workflow_hub.scan_request_idempotency_keys").update();
    jdbc.sql("DELETE FROM workflow_hub.analysis_job_attempts").update();
    jdbc.sql("DELETE FROM workflow_hub.analysis_jobs").update();
    jdbc.sql("DELETE FROM workflow_hub.scan_runs").update();
    jdbc.sql("DELETE FROM workflow_hub.idempotency_keys").update();
    jdbc.sql("DELETE FROM workflow_hub.workflow_versions").update();
    jdbc.sql("DELETE FROM workflow_hub.workflows").update();
    store.reset();
  }

  @Test
  void exposesOnlyThePublishedVersionAndPreservesAnIndependentReupload() throws Exception {
    Version version = upload(OWNER, ORIGINAL);
    Version privateV2 = addVersion(version, "v2");
    seedScan(version, "completed", "checked", version.sha(), "1.0.0", 0);

    mvc.perform(publish(version, PUBLISH_BODY).with(user(VISITOR)))
        .andExpect(status().isNotFound());
    mvc.perform(
            post(OWNED_VERSION + "/withdraw", version.workflowId(), version.id())
                .with(user(VISITOR)))
        .andExpect(status().isNotFound());
    mvc.perform(
            publish(version, PUBLISH_BODY)
                .with(
                    jwt()
                        .jwt(
                            token ->
                                token
                                    .subject(OWNER)
                                    .claim(
                                        "user_metadata",
                                        java.util.Map.of("full_name", "Private Google Name")))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.publicationStatus").value("published"));

    mvc.perform(get(PUBLIC))
        .andExpect(status().isOk())
        .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
        .andExpect(jsonPath("$.data.items.length()").value(1))
        .andExpect(
            jsonPath("$.data.items[0].latestPublishedVersion.versionId").value(version.id()));
    mvc.perform(get(PUBLIC + "/{workflowId}", version.workflowId()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.publishedVersions.length()").value(1))
        .andExpect(jsonPath("$.data.version.versionId").value(version.id()))
        .andExpect(jsonPath("$.data.version.scanSummary.freshnessAtPublication").value("current"))
        .andExpect(jsonPath("$.data.version.scanSummary.policy.decision").value("allow"))
        .andExpect(jsonPath("$.data.version.sha256").value(version.sha()))
        .andExpect(
            jsonPath("$.data.version.authorDisplayName")
                .value(org.hamcrest.Matchers.startsWith("사용자-")))
        .andExpect(jsonPath("$.data.version.serviceReport").doesNotExist())
        .andExpect(jsonPath("$.data.ownerId").doesNotExist());
    mvc.perform(get(PUBLIC_VERSION, privateV2.workflowId(), privateV2.id()))
        .andExpect(status().isNotFound());
    mvc.perform(
            get(PUBLIC_VERSION + "/download", privateV2.workflowId(), privateV2.id())
                .with(user(VISITOR)))
        .andExpect(status().isNotFound());
    mvc.perform(get(PUBLIC_VERSION + "/download", version.workflowId(), version.id()))
        .andExpect(status().isUnauthorized());

    mvc.perform(
            patch(OWNED_VERSION + "/download-availability", version.workflowId(), version.id())
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"downloadEnabled\":false}")
                .with(user(OWNER)))
        .andExpect(status().isOk());
    mvc.perform(
            get(OWNED_VERSION + "/download", version.workflowId(), version.id()).with(user(OWNER)))
        .andExpect(status().isForbidden())
        .andExpect(jsonPath("$.code").value("VERSION_DOWNLOAD_DISABLED"));
    byte[] downloaded =
        mvc.perform(
                get(PUBLIC_VERSION + "/download", version.workflowId(), version.id())
                    .with(user(VISITOR)))
            .andExpect(status().isOk())
            .andExpect(content().bytes(ORIGINAL))
            .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
            .andReturn()
            .getResponse()
            .getContentAsByteArray();
    assertThat(sha256(downloaded)).isEqualTo(version.sha());
    Version reupload = upload(VISITOR, downloaded);
    assertThat(reupload.workflowId()).isNotEqualTo(version.workflowId());
    assertThat(reupload.sha()).isEqualTo(version.sha());
    assertPrivateV1(reupload);
    seedScan(reupload, "completed", "checked", reupload.sha(), "1.0.0", 0);
    mvc.perform(publish(reupload, PUBLISH_BODY).with(user(VISITOR))).andExpect(status().isOk());

    mvc.perform(
            post(OWNED_VERSION + "/withdraw", version.workflowId(), version.id()).with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.publicationStatus").value("withdrawn"));
    mvc.perform(get(PUBLIC_VERSION, version.workflowId(), version.id()))
        .andExpect(status().isNotFound());
    mvc.perform(
            get(PUBLIC_VERSION + "/download", version.workflowId(), version.id())
                .with(user(VISITOR)))
        .andExpect(status().isNotFound());
    mvc.perform(get(PUBLIC_VERSION, reupload.workflowId(), reupload.id()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.version.sha256").value(reupload.sha()));
    mvc.perform(
            get(OWNED_VERSION + "/download", reupload.workflowId(), reupload.id())
                .with(user(VISITOR)))
        .andExpect(status().isOk())
        .andExpect(content().bytes(downloaded));
  }

  @Test
  void checksLatestScanAndChecklistBeforePublishingWithAWarning() throws Exception {
    Version version = upload(OWNER, ORIGINAL);
    seedScan(version, "completed", "checked", version.sha(), "1.0.0", 0);
    seedScan(version, "failed", "unknown", version.sha(), "1.0.0", 0);
    assertPublishConflict(version, "PUBLISH_SCAN_NOT_COMPLETED");
    seedScan(version, "completed", "checked", version.sha(), "old", 0);
    assertPublishConflict(version, "PUBLISH_SCAN_OUTDATED");
    seedScan(version, "completed", "checked", "0".repeat(64), "1.0.0", 0);
    assertPublishConflict(version, "PUBLISH_VERSION_HASH_MISMATCH");
    seedScan(version, "completed", "checked", version.sha(), "1.0.0", 1);
    assertPublishConflict(version, "PUBLISH_POLICY_BLOCKED");
    seedScan(version, "completed", "unsupported", version.sha(), "1.0.0", 0);
    assertPublishConflict(version, "PUBLISH_POLICY_BLOCKED");

    seedScan(version, "completed", "partial", version.sha(), "1.0.0", 0);
    mvc.perform(
            publish(
                    version,
                    PUBLISH_BODY.replace("\"noPersonalData\": true", "\"noPersonalData\": false"))
                .with(user(OWNER)))
        .andExpect(status().isUnprocessableContent())
        .andExpect(jsonPath("$.code").value("SENSITIVE_REVIEW_REQUIRED"));
    assertPrivateV1(version, OWNER);
    mvc.perform(publish(version, PUBLISH_BODY).with(user(OWNER))).andExpect(status().isOk());
    mvc.perform(get(PUBLIC_VERSION, version.workflowId(), version.id()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.version.scanSummary.policy.decision").value("review"))
        .andExpect(jsonPath("$.data.version.scanSummary.policy.warning").value(true))
        .andExpect(jsonPath("$.data.version.scanSummary.analysisCoverage").value("partial"));

    // A later failed scan neither blocks a retried publish nor changes the existing publication.
    seedScan(version, "failed", "unknown", version.sha(), "1.0.0", 0);
    mvc.perform(publish(version, PUBLISH_BODY).with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.publicationStatus").value("published"));
    mvc.perform(get(PUBLIC_VERSION, version.workflowId(), version.id()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.version.scanSummary.analysisCoverage").value("partial"));
  }

  @Test
  void rejectsIncompletePolicyEvaluationWithoutPublishing() throws Exception {
    Version version = upload(OWNER, ORIGINAL);
    seedScan(version, "completed", "checked", version.sha(), "1.0.0", 0);
    for (String evaluation : new String[] {"pending", "failed"}) {
      jdbc.sql(
              """
              UPDATE workflow_hub.scan_runs SET policy_evaluation_status = :evaluation
              WHERE workflow_version_id = :id AND execution_status = 'completed'
              """)
          .param("evaluation", evaluation)
          .param("id", UUID.fromString(version.id()))
          .update();
      assertPublishConflict(version, "PUBLISH_POLICY_NOT_COMPLETED");
    }
    jdbc.sql(
            """
            UPDATE workflow_hub.scan_runs
            SET policy_evaluation_status = 'not_applicable', summary_headline = NULL
            WHERE workflow_version_id = :id AND execution_status = 'completed'
            """)
        .param("id", UUID.fromString(version.id()))
        .update();
    assertPublishConflict(version, "PUBLISH_POLICY_NOT_COMPLETED");
    assertPrivateV1(version, OWNER);
    mvc.perform(get(PUBLIC_VERSION, version.workflowId(), version.id()))
        .andExpect(status().isNotFound());
  }

  @Test
  void rejectsInvalidRedistributionConditionsWithoutPublishing() throws Exception {
    Version version = upload(OWNER, ORIGINAL);
    seedScan(version, "completed", "checked", version.sha(), "1.0.0", 0);
    String custom = PUBLISH_BODY.replace("\"MIT\"", "\"CUSTOM\"");
    String blankNote =
        custom.replace(
            "\"redistributionType\": \"CUSTOM\",",
            "\"redistributionType\": \"CUSTOM\", \"redistributionNote\": \"  \",");
    for (String request :
        new String[] {custom, blankNote, PUBLISH_BODY.replace("\"MIT\"", "\"UNKNOWN\"")}) {
      mvc.perform(publish(version, request).with(user(OWNER)))
          .andExpect(status().isUnprocessableContent())
          .andExpect(jsonPath("$.code").value("INVALID_REDISTRIBUTION_POLICY"));
    }
    assertPrivateV1(version, OWNER);
  }

  @Test
  void rejectsNonWebAndCredentialBearingSourcesWithoutPublishing() throws Exception {
    Version version = upload(OWNER, ORIGINAL);
    seedScan(version, "completed", "checked", version.sha(), "1.0.0", 0);
    for (String source :
        new String[] {"ftp://example.invalid/", "https://fixture:example@example.invalid/"}) {
      mvc.perform(
              publish(version, PUBLISH_BODY.replace("https://example.com/synthetic", source))
                  .with(user(OWNER)))
          .andExpect(status().isBadRequest())
          .andExpect(jsonPath("$.code").value("BAD_REQUEST"));
    }
    assertPrivateV1(version, OWNER);
  }

  @Test
  void rejectsNullCharactersInPublicMetadataWithoutPublishing() throws Exception {
    Version version = upload(OWNER, ORIGINAL);
    seedScan(version, "completed", "checked", version.sha(), "1.0.0", 0);
    for (String field : new String[] {"authorDisplayName", "redistributionNote"}) {
      String body =
          PUBLISH_BODY.substring(0, PUBLISH_BODY.lastIndexOf('}'))
              + ", \"%s\": \"invalid%s\"}".formatted(field, "\\u0000");
      mvc.perform(publish(version, body).with(user(OWNER)))
          .andExpect(status().isBadRequest())
          .andExpect(jsonPath("$.code").value("BAD_REQUEST"));
    }
    assertPrivateV1(version, OWNER);
  }

  @Test
  void rejectsOversizedPublicMetadataAndAcceptsTheCodePointLimits() throws Exception {
    Version version = upload(OWNER, ORIGINAL);
    seedScan(version, "completed", "checked", version.sha(), "1.0.0", 0);
    String urlPrefix = "https://example.test/";
    String payload = PUBLISH_BODY.replace("\"MIT\"", "\"CUSTOM\"").stripTrailing();
    String fields = payload.substring(0, payload.length() - 1);
    String displayName = "🌱".repeat(80);
    String sourceUrl = urlPrefix + "a".repeat(2048 - urlPrefix.length());
    String note = "가".repeat(1000);

    assertPublicMetadataLimit(version, fields, "authorDisplayName", displayName + "a", 80);
    assertPublicMetadataLimit(version, fields, "sourceUrl", sourceUrl + "a", 2048);
    assertPublicMetadataLimit(version, fields, "redistributionNote", note + "a", 1000);
    assertPrivateV1(version, OWNER);

    String request =
        fields
            + """
            , "authorDisplayName": "%s", "sourceUrl": "%s", "redistributionNote": "%s"}
            """
                .formatted(displayName, sourceUrl, note);
    mvc.perform(publish(version, request).with(user(OWNER))).andExpect(status().isOk());
  }

  private void assertPublicMetadataLimit(
      Version version, String fields, String field, String value, int limit) throws Exception {
    String note = "redistributionNote".equals(field) ? "" : ", \"redistributionNote\": \"합성 조건\"";
    String request = fields + ", \"%s\": \"%s\"%s}".formatted(field, value, note);
    mvc.perform(publish(version, request).with(user(OWNER)))
        .andExpect(status().isUnprocessableContent())
        .andExpect(jsonPath("$.code").value("PUBLICATION_METADATA_TOO_LONG"))
        .andExpect(jsonPath("$.details.field").value(field))
        .andExpect(jsonPath("$.details.maxLength").value(limit));
  }

  @Test
  void deletingRepresentativeSelectsTheRemainingVersionAndRestoreIsPrivate() throws Exception {
    Version first = upload(OWNER, ORIGINAL);
    Version second = addVersion(first, "v2");
    seedScan(second, "completed", "checked", second.sha(), "1.0.0", 0);
    seedScan(first, "completed", "checked", first.sha(), "1.0.0", 0);
    mvc.perform(publish(second, PUBLISH_BODY).with(user(OWNER))).andExpect(status().isOk());
    mvc.perform(publish(first, PUBLISH_BODY).with(user(OWNER))).andExpect(status().isOk());
    mvc.perform(get(PUBLIC + "/{workflowId}", first.workflowId()))
        .andExpect(jsonPath("$.data.version.versionId").value(second.id()));

    mvc.perform(delete(OWNED_VERSION, second.workflowId(), second.id()).with(user(OWNER)))
        .andExpect(status().isOk());
    mvc.perform(
            get(PUBLIC_VERSION + "/download", second.workflowId(), second.id()).with(user(VISITOR)))
        .andExpect(status().isNotFound());
    mvc.perform(get(PUBLIC + "/{workflowId}", first.workflowId()))
        .andExpect(jsonPath("$.data.version.versionId").value(first.id()));
    mvc.perform(
            post(OWNED_VERSION + "/restore", second.workflowId(), second.id()).with(user(OWNER)))
        .andExpect(status().isOk());
    mvc.perform(get("/api/workflows/{workflowId}", second.workflowId()).with(user(OWNER)))
        .andExpect(jsonPath("$.data.latestVersion.versionId").value(second.id()))
        .andExpect(jsonPath("$.data.latestVersion.publicationStatus").value("private"));
    mvc.perform(get(PUBLIC_VERSION, second.workflowId(), second.id()))
        .andExpect(status().isNotFound());
  }

  @Test
  void repeatedPublishAndWithdrawKeepTheCurrentState() throws Exception {
    Version version = upload(OWNER, ORIGINAL);
    mvc.perform(withdraw(version).with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.publicationStatus").value("withdrawn"));
    mvc.perform(get(PUBLIC_VERSION, version.workflowId(), version.id()))
        .andExpect(status().isNotFound());
    mvc.perform(get("/api/workflows/{workflowId}", version.workflowId()).with(user(OWNER)))
        .andExpect(jsonPath("$.data.latestVersion.publicationStatus").value("withdrawn"));

    seedScan(version, "completed", "checked", version.sha(), "1.0.0", 0);
    mvc.perform(publish(version, PUBLISH_BODY).with(user(OWNER))).andExpect(status().isOk());
    // A newer outdated scan must not turn a retried publish of a public version into a conflict.
    seedScan(version, "completed", "checked", version.sha(), "0.9.0", 0);
    mvc.perform(publish(version, PUBLISH_BODY).with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.publicationStatus").value("published"));
    assertThat(
            jdbc.sql("SELECT count(*) FROM workflow_hub.workflow_version_publications")
                .query(Long.class)
                .single())
        .isOne();

    mvc.perform(withdraw(version).with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.publicationStatus").value("withdrawn"));
    mvc.perform(withdraw(version).with(user(OWNER)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.publicationStatus").value("withdrawn"));
    mvc.perform(get(PUBLIC_VERSION, version.workflowId(), version.id()))
        .andExpect(status().isNotFound());
  }

  @Test
  @ExtendWith(OutputCaptureExtension.class)
  void logsPublicDownloadFailureFramesWithoutRawStorageMessage(CapturedOutput output)
      throws Exception {
    Version version = upload(OWNER, ORIGINAL);
    seedScan(version, "completed", "checked", version.sha(), "1.0.0", 0);
    mvc.perform(publish(version, PUBLISH_BODY).with(user(OWNER))).andExpect(status().isOk());
    String objectKey =
        jdbc.sql("SELECT s3_object_key FROM workflow_hub.workflow_versions WHERE id = :id")
            .param("id", UUID.fromString(version.id()))
            .query(String.class)
            .single();
    String privateMessage = "synthetic storage exception detail";
    doThrow(new IllegalStateException(privateMessage)).when(store).get(objectKey);

    mvc.perform(
            get(PUBLIC_VERSION + "/download", version.workflowId(), version.id())
                .with(user(VISITOR)))
        .andExpect(status().isServiceUnavailable())
        .andExpect(jsonPath("$.code").value("STORAGE_UNAVAILABLE"));

    assertThat(output.getAll())
        .contains(
            "event=workflow.public.download.storage_failed", "errorType=IllegalStateException")
        .contains("at dev.workflowhub.workflow.service.PublicWorkflowQueryService.download(")
        .doesNotContain(privateMessage);
  }

  @Test
  void withdrawalAllowsTheAuthorizedDownloadToFinishAndRejectsTheRetry() throws Exception {
    Version version = upload(OWNER, ORIGINAL);
    seedScan(version, "completed", "checked", version.sha(), "1.0.0", 0);
    mvc.perform(publish(version, PUBLISH_BODY).with(user(OWNER))).andExpect(status().isOk());
    String objectKey =
        jdbc.sql("SELECT s3_object_key FROM workflow_hub.workflow_versions WHERE id = :id")
            .param("id", UUID.fromString(version.id()))
            .query(String.class)
            .single();
    var readStarted = new CountDownLatch(1);
    var finishRead = new CountDownLatch(1);
    doAnswer(
            invocation -> {
              readStarted.countDown();
              if (!finishRead.await(10, TimeUnit.SECONDS)) {
                throw new IllegalStateException("test download did not resume");
              }
              return invocation.callRealMethod();
            })
        .when(store)
        .get(objectKey);

    try (var requests = Executors.newSingleThreadExecutor()) {
      var started =
          requests.submit(
              () ->
                  mvc.perform(
                          get(PUBLIC_VERSION + "/download", version.workflowId(), version.id())
                              .with(user(VISITOR)))
                      .andExpect(status().isOk())
                      .andExpect(content().bytes(ORIGINAL)));
      try {
        assertThat(readStarted.await(10, TimeUnit.SECONDS)).isTrue();
        mvc.perform(
                post(OWNED_VERSION + "/withdraw", version.workflowId(), version.id())
                    .with(user(OWNER)))
            .andExpect(status().isOk());
        mvc.perform(
                get(PUBLIC_VERSION + "/download", version.workflowId(), version.id())
                    .with(user(VISITOR)))
            .andExpect(status().isNotFound());
      } finally {
        finishRead.countDown();
      }
      started.get(10, TimeUnit.SECONDS);
    }
  }

  @Test
  void publicationTransactionCanRetryAfterTheStateWriteFails() throws Exception {
    Version version = upload(OWNER, ORIGINAL);
    seedScan(version, "completed", "checked", version.sha(), "1.0.0", 0);
    jdbc.sql(
            """
        ALTER TABLE workflow_hub.workflow_versions
        ADD CONSTRAINT test_reject_publication CHECK (publication_status <> 'published')
        """)
        .update();
    try {
      mvc.perform(publish(version, PUBLISH_BODY).with(user(OWNER)))
          .andExpect(status().isInternalServerError());
      assertThat(
              jdbc.sql("SELECT count(*) FROM workflow_hub.workflow_version_publications")
                  .query(Long.class)
                  .single())
          .isZero();
      assertPrivateV1(version, OWNER);
    } finally {
      jdbc.sql(
              """
          ALTER TABLE workflow_hub.workflow_versions
          DROP CONSTRAINT test_reject_publication
          """)
          .update();
    }
    mvc.perform(publish(version, PUBLISH_BODY).with(user(OWNER))).andExpect(status().isOk());
  }

  private void assertPublishConflict(Version version, String code) throws Exception {
    mvc.perform(publish(version, PUBLISH_BODY).with(user(OWNER)))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value(code));
  }

  private void assertPrivateV1(Version version) throws Exception {
    assertPrivateV1(version, VISITOR);
  }

  private void assertPrivateV1(Version version, String owner) throws Exception {
    mvc.perform(get("/api/workflows/{workflowId}", version.workflowId()).with(user(owner)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.latestVersion.versionLabel").value("v1"))
        .andExpect(jsonPath("$.data.latestVersion.publicationStatus").value("private"));
  }

  private MockHttpServletRequestBuilder publish(Version version, String body) {
    return post(OWNED_VERSION + "/publish", version.workflowId(), version.id())
        .contentType(MediaType.APPLICATION_JSON)
        .content(body);
  }

  private MockHttpServletRequestBuilder withdraw(Version version) {
    return post(OWNED_VERSION + "/withdraw", version.workflowId(), version.id());
  }

  private Version upload(String owner, byte[] bytes) throws Exception {
    var response =
        mvc.perform(
                multipart("/api/workflows")
                    .file(
                        new MockMultipartFile("file", "synthetic.json", "application/json", bytes))
                    .header("Idempotency-Key", UUID.randomUUID().toString())
                    .with(user(owner)))
            .andExpect(status().isCreated())
            .andReturn()
            .getResponse();
    var data = JsonPath.parse(response.getContentAsString());
    return new Version(
        data.read("$.data.workflowId"), data.read("$.data.versionId"), sha256(bytes));
  }

  private Version addVersion(Version base, String label) {
    String key = "test-fixtures/" + UUID.randomUUID() + ".json";
    store.put(key, ORIGINAL);
    UUID id =
        jdbc.sql(
                """
            INSERT INTO workflow_hub.workflow_versions
                (workflow_id, version, s3_object_key, content_sha256, size_bytes)
            VALUES (:workflow, :label, :key, :sha, :bytes)
            RETURNING id
            """)
            .param("workflow", UUID.fromString(base.workflowId()))
            .param("label", label)
            .param("key", key)
            .param("sha", base.sha())
            .param("bytes", ORIGINAL.length)
            .query(UUID.class)
            .single();
    return new Version(base.workflowId(), id.toString(), base.sha());
  }

  private void seedScan(
      Version version, String status, String coverage, String hash, String rules, int highRisk) {
    jdbc.sql(
            """
        INSERT INTO workflow_hub.scan_runs (
            workflow_id, workflow_version_id, input_sha256, size_bytes,
            execution_status, analysis_coverage, engine_version, rules_version, adapter_version,
            summary_headline, summary_analysis_status, summary_finding_count,
            summary_high_risk_finding_count, summary_analysis_gap_count, finished_at,
            summary_observation_count, summary_sink_reachable_gap_count,
            summary_environment_check_count, summary_security_review_required
        ) VALUES (
            :workflow, :version, :hash, :bytes,
            :status, :coverage, '1.0.0', :rules, '1.0.0',
            'Private worker text', 'complete', :highRisk,
            :highRisk, :gaps, clock_timestamp(),
            0, 0, 0, :reviewRequired
        )
        """)
        .param("workflow", UUID.fromString(version.workflowId()))
        .param("version", UUID.fromString(version.id()))
        .param("hash", hash)
        .param("bytes", ORIGINAL.length)
        .param("status", status)
        .param("coverage", coverage)
        .param("rules", rules)
        .param("highRisk", highRisk)
        .param("gaps", coverage.equals("partial") ? 1 : 0)
        .param("reviewRequired", highRisk > 0 || coverage.equals("partial"))
        .update();
  }

  private static String sha256(byte[] bytes) throws Exception {
    return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
  }

  private static RequestPostProcessor user(String subject) {
    return jwt().jwt(token -> token.subject(subject));
  }

  private record Version(String workflowId, String id, String sha) {}
}
