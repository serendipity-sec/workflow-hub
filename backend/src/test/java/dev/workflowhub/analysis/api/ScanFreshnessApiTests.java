package dev.workflowhub.analysis.api;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import dev.workflowhub.PostgresTestConfiguration;
import dev.workflowhub.analysis.AutoScanTestSupport;
import dev.workflowhub.analysis.queue.InMemoryScanTaskQueue;
import dev.workflowhub.workflow.storage.InMemoryWorkflowObjectStore;
import java.nio.charset.StandardCharsets;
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
import org.springframework.test.web.servlet.MvcResult;

/** 현재 엔진·규칙 버전을 설정했을 때 completed 검사의 freshness(current/outdated/unknown)를 확인한다(#62). */
@SpringBootTest(
    properties = {
      "app.analysis.current-engine-version=engine-2",
      "app.analysis.current-rules-version=rules-2"
    })
@AutoConfigureMockMvc
@Import({PostgresTestConfiguration.class, ScanApiTests.TestDoublesConfiguration.class})
class ScanFreshnessApiTests {
  private static final String OWNER = "freshness-owner";

  @Autowired MockMvc mvc;
  @Autowired JdbcClient jdbc;
  @Autowired InMemoryWorkflowObjectStore store;
  @Autowired InMemoryScanTaskQueue queue;

  @BeforeEach
  void reset() {
    jdbc.sql("DELETE FROM workflow_hub.scan_request_idempotency_keys").update();
    jdbc.sql("DELETE FROM workflow_hub.analysis_job_attempts").update();
    jdbc.sql("DELETE FROM workflow_hub.analysis_jobs").update();
    jdbc.sql("DELETE FROM workflow_hub.scan_runs").update();
    jdbc.sql("DELETE FROM workflow_hub.idempotency_keys").update();
    jdbc.sql("DELETE FROM workflow_hub.pending_objects").update();
    jdbc.sql("DELETE FROM workflow_hub.workflow_versions").update();
    jdbc.sql("DELETE FROM workflow_hub.workflows").update();
    store.reset();
    queue.reset();
  }

  @Test
  void reportsCurrentOutdatedAndUnknownForCompletedRuns() throws Exception {
    String[] ids = upload();
    UUID versionId = UUID.fromString(ids[1]);
    // 자동 시작된 queued 검사는 freshness가 unknown이다.
    AutoScanTestSupport.awaitDispatched(jdbc, versionId);
    assertFreshness(ids, "unknown");

    complete(versionId, "engine-2", "rules-2");
    assertFreshness(ids, "current");

    complete(versionId, "engine-1", "rules-2");
    assertFreshness(ids, "outdated");

    complete(versionId, "engine-2", "rules-1");
    assertFreshness(ids, "outdated");

    complete(versionId, null, null);
    assertFreshness(ids, "unknown");
  }

  private void complete(UUID versionId, String engine, String rules) {
    jdbc.sql(
            """
            UPDATE workflow_hub.scan_runs
            SET execution_status = 'completed', analysis_coverage = 'checked',
                engine_version = :engine, rules_version = :rules,
                finished_at = coalesce(finished_at, clock_timestamp())
            WHERE workflow_version_id = :id
            """)
        .param("id", versionId)
        .param("engine", engine)
        .param("rules", rules)
        .update();
  }

  private void assertFreshness(String[] ids, String expected) throws Exception {
    String base = "/api/workflows/" + ids[0] + "/versions/" + ids[1] + "/scans";
    mvc.perform(get(base + "/latest").with(jwt().jwt(token -> token.subject(OWNER))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.freshness").value(expected));
    mvc.perform(get(base).with(jwt().jwt(token -> token.subject(OWNER))))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.items[0].freshness").value(expected));
  }

  private String[] upload() throws Exception {
    byte[] bytes =
        "{\"name\":\"fresh\",\"nodes\":[{\"id\":\"n0\",\"name\":\"Start\",\"type\":\"n8n-nodes-base.manualTrigger\",\"parameters\":{}}],\"connections\":{}}"
            .getBytes(StandardCharsets.UTF_8);
    MvcResult result =
        mvc.perform(
                multipart("/api/workflows")
                    .file(
                        new MockMultipartFile(
                            "file", "workflow.json", MediaType.APPLICATION_JSON_VALUE, bytes))
                    .header("Idempotency-Key", "fresh-upload")
                    .with(jwt().jwt(token -> token.subject(OWNER))))
            .andExpect(status().isCreated())
            .andReturn();
    String json = result.getResponse().getContentAsString();
    return new String[] {
      JsonPath.read(json, "$.data.workflowId"), JsonPath.read(json, "$.data.versionId")
    };
  }
}
