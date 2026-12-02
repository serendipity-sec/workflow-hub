package dev.workflowhub.workflow.api;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.head;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import dev.workflowhub.PostgresTestConfiguration;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

@SpringBootTest
@AutoConfigureMockMvc
@Import(PostgresTestConfiguration.class)
@Transactional
class PublicWorkflowQueryTests {
  private static final String PUBLIC = "/api/public/workflows";
  private static final String FIRST = "00000000-0000-4000-8000-000000000001";
  private static final String SECOND = "80000000-0000-4000-8000-000000000002";
  private static final String THIRD = "f0000000-0000-4000-8000-000000000003";

  @Autowired MockMvc mvc;
  @Autowired JdbcClient jdbc;

  @Test
  void keysetPagesRespectEachSortAndKeepTiesInWorkflowIdOrder() throws Exception {
    seed(FIRST, "A: 이름", "2026-11-21T00:00:00Z", "2026-11-25T00:00:00Z");
    seed(SECOND, "A: 이름", "2026-11-21T00:00:00Z", "2026-11-25T00:00:00Z");
    seed(THIRD, "B: 이름", "2026-11-22T00:00:00Z", "2026-11-24T00:00:00Z");

    assertPages("name", List.of(FIRST, SECOND, THIRD));
    assertPages("createdAt", List.of(THIRD, SECOND, FIRST));
    assertPages("updatedAt", List.of(SECOND, FIRST, THIRD));
  }

  @Test
  void onlyTheThreePublicReadGetsPermitAnonymousRequests() throws Exception {
    String workflow = PUBLIC + "/" + FIRST;
    String version = workflow + "/versions/" + SECOND;

    mvc.perform(get(PUBLIC)).andExpect(status().isOk());
    mvc.perform(get(workflow))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("PUBLIC_WORKFLOW_VERSION_NOT_FOUND"));
    mvc.perform(get(version))
        .andExpect(status().isNotFound())
        .andExpect(jsonPath("$.code").value("PUBLIC_WORKFLOW_VERSION_NOT_FOUND"));

    mvc.perform(get(version + "/download")).andExpect(status().isUnauthorized());
    mvc.perform(get(version + "/other")).andExpect(status().isUnauthorized());
    mvc.perform(get(workflow + "/versions")).andExpect(status().isUnauthorized());
    mvc.perform(post(PUBLIC)).andExpect(status().isUnauthorized());
    mvc.perform(head(version)).andExpect(status().isUnauthorized());
  }

  private void assertPages(String sort, List<String> expectedIds) throws Exception {
    String cursor = null;
    for (int i = 0; i < expectedIds.size(); i++) {
      var request = get(PUBLIC).param("sort", sort).param("limit", "1");
      if (cursor != null) {
        request.param("cursor", cursor);
      }
      var result =
          mvc.perform(request)
              .andExpect(status().isOk())
              .andExpect(jsonPath("$.data.items.length()").value(1))
              .andExpect(jsonPath("$.data.items[0].workflowId").value(expectedIds.get(i)));
      if (i == expectedIds.size() - 1) {
        result.andExpect(jsonPath("$.data.nextCursor").value(org.hamcrest.Matchers.nullValue()));
      } else {
        cursor =
            JsonPath.read(
                result.andReturn().getResponse().getContentAsString(), "$.data.nextCursor");
      }
    }
  }

  private void seed(String id, String title, String workflowCreatedAt, String versionCreatedAt) {
    jdbc.sql(
            """
            WITH w AS (
              INSERT INTO workflow_hub.workflows (id, owner_id, title, created_at)
              VALUES (:workflow, 'synthetic-owner', :title, :workflowCreatedAt)
              RETURNING id
            ), v AS (
              INSERT INTO workflow_hub.workflow_versions
                (workflow_id, version, s3_object_key, content_sha256, size_bytes, created_at, publication_status)
              SELECT id, 'v1', :key, :hash, 2, :versionCreatedAt, 'published' FROM w
              RETURNING id, workflow_id
            ), scan AS (
              INSERT INTO workflow_hub.scan_runs
                (workflow_id, workflow_version_id, input_sha256, size_bytes, execution_status, analysis_coverage)
              SELECT workflow_id, id, :hash, 2, 'completed', 'checked' FROM v
              RETURNING id, workflow_version_id
            )
            INSERT INTO workflow_hub.workflow_version_publications
              (workflow_version_id, published_at, author_display_name, redistribution_type, policy_version,
               policy_decision, scan_run_id, content_sha256, scan_summary, review_owner_id,
               review_scope, review_result, reviewed_at)
            SELECT workflow_version_id, now(), '작성자', 'MIT', '1.0.0', 'allow', id, :hash,
                   '{}'::jsonb, 'synthetic-owner', '{}'::jsonb, 'confirmed', now() FROM scan
            """)
        .param("workflow", UUID.fromString(id))
        .param("title", title)
        .param("key", "test/public/" + id + "/v1.json")
        .param("hash", "a".repeat(64))
        .param("workflowCreatedAt", OffsetDateTime.parse(workflowCreatedAt))
        .param("versionCreatedAt", OffsetDateTime.parse(versionCreatedAt))
        .update();
  }
}
