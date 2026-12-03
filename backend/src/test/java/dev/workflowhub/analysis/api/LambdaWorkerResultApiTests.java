package dev.workflowhub.analysis.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import dev.workflowhub.PostgresTestConfiguration;
import dev.workflowhub.analysis.AutoScanTestSupport;
import dev.workflowhub.analysis.queue.InMemoryScanTaskQueue;
import dev.workflowhub.analysis.queue.ScanTaskMessage;
import dev.workflowhub.workflow.storage.InMemoryWorkflowObjectStore;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.UUID;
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
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** 실제 로컬 RIC와 네이티브 도구가 생성한 합성 결과를 운영 백엔드 계약으로 수락하는지 검증한다. */
@SpringBootTest
@AutoConfigureMockMvc
@Import({PostgresTestConfiguration.class, ScanApiTests.TestDoublesConfiguration.class})
class LambdaWorkerResultApiTests {
  private static final String OWNER = "lambda-fixture-owner";
  private static final String TOKEN = "test-worker-token-primary";
  @Autowired MockMvc mvc;
  @Autowired JdbcClient jdbc;
  @Autowired InMemoryWorkflowObjectStore store;
  @Autowired InMemoryScanTaskQueue queue;
  @Autowired JsonMapper mapper;

  @BeforeEach
  void reset() {
    for (String table :
        new String[] {
          "assessment_comparison_attempts",
          "assessment_comparison_runs",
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
  void acceptsRealLambdaInspectionAndPreservesOwnershipIdentityAndExactRetries() throws Exception {
    byte[] workflow = fixture("lambda-workflow.json");
    JsonNode inspection = mapper.readTree(fixture("lambda-inspection.json"));
    JsonNode versions = mapper.readTree(fixture("lambda-versions.json"));
    assertThat(sha256(workflow)).isEqualTo(inspection.get("inputSha256").asText());
    String uploaded =
        mvc.perform(
                multipart("/api/workflows")
                    .file(
                        new MockMultipartFile(
                            "file", "synthetic-lambda.json", "application/json", workflow))
                    .param("title", "Synthetic Lambda native result")
                    .header("Idempotency-Key", "lambda-native-result-fixture")
                    .with(jwt().jwt(token -> token.subject(OWNER))))
            .andExpect(status().isCreated())
            .andReturn()
            .getResponse()
            .getContentAsString();
    String workflowId = JsonPath.read(uploaded, "$.data.workflowId");
    String versionId = JsonPath.read(uploaded, "$.data.versionId");
    AutoScanTestSupport.awaitDispatched(jdbc, UUID.fromString(versionId));
    ScanTaskMessage task = queue.lastMessage();
    assertThat(task.workflowVersionId().toString()).isEqualTo(versionId);
    String workerBase =
        "/internal/worker/v1/tasks/" + task.taskId() + "/attempts/" + task.attemptId();
    mvc.perform(get(workerBase + "/file").header("Authorization", "Bearer " + TOKEN))
        .andExpect(status().isOk())
        .andExpect(header().string("X-Input-Sha256", sha256(workflow)))
        .andExpect(content().bytes(workflow));

    ObjectNode envelope = mapper.createObjectNode();
    envelope.put("contractVersion", "1.0.0");
    envelope.put("taskId", task.taskId().toString());
    envelope.put("attemptId", task.attemptId().toString());
    envelope.put("scanRunId", task.scanRunId().toString());
    envelope.put("workflowVersionId", versionId);
    envelope.put("inputSha256", task.inputSha256());
    envelope.set("versions", versions);
    envelope.put("outcome", "completed");
    envelope.set("inspection", inspection);

    // 올바른 본문 다이제스트라도 작업에 기록된 원본 해시와 다르면 저장하지 않는다.
    ObjectNode wrongHash = envelope.deepCopy();
    wrongHash.put("inputSha256", "0".repeat(64));
    byte[] rejected = mapper.writeValueAsBytes(wrongHash);
    mvc.perform(
            put(workerBase + "/result")
                .header("Authorization", "Bearer " + TOKEN)
                .header("Idempotency-Key", sha256(rejected))
                .contentType(MediaType.APPLICATION_JSON)
                .content(rejected))
        .andExpect(status().isConflict())
        .andExpect(jsonPath("$.code").value("RESULT_IDENTITY_MISMATCH"));

    byte[] body = mapper.writeValueAsBytes(envelope);
    mvc.perform(
            put(workerBase + "/result")
                .header("Authorization", "Bearer " + TOKEN)
                .header("Idempotency-Key", sha256(body))
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
        .andExpect(status().isCreated())
        .andExpect(jsonPath("$.data.executionStatus").value("completed"));
    mvc.perform(
            put(workerBase + "/result")
                .header("Authorization", "Bearer " + TOKEN)
                .header("Idempotency-Key", sha256(body))
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
        .andExpect(status().isOk());

    String reportUrl =
        "/api/workflows/"
            + workflowId
            + "/versions/"
            + versionId
            + "/scans/"
            + task.scanRunId()
            + "/report";
    String report =
        mvc.perform(get(reportUrl).with(jwt().jwt(token -> token.subject(OWNER))))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.data.inputSha256").value(task.inputSha256()))
            .andReturn()
            .getResponse()
            .getContentAsString();
    assertThat(mapper.readTree(report).get("data").get("serviceReport"))
        .isEqualTo(inspection.get("serviceReport"));
    mvc.perform(get(reportUrl).with(jwt().jwt(token -> token.subject("lambda-other-owner"))))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("SCAN_RUN_NOT_FOUND"));
    assertThat(
            jdbc.sql("SELECT count(*) FROM workflow_hub.pending_objects")
                .query(Long.class)
                .single())
        .isZero();
  }

  private static byte[] fixture(String name) throws Exception {
    try (InputStream stream =
        LambdaWorkerResultApiTests.class.getResourceAsStream("/analysis/" + name)) {
      if (stream == null) throw new IllegalStateException("Missing synthetic Lambda fixture");
      return stream.readAllBytes();
    }
  }

  private static String sha256(byte[] bytes) throws Exception {
    return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
  }
}
