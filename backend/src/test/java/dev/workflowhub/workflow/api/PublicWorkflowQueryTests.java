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
  void updatedAtPagesUseTheLatestActiveRegistrationForEachLiveWorkflow() throws Exception {
    seed(FIRST, "A", "2026-11-21T00:00:00Z", "2026-11-24T00:00:00Z");
    seed(SECOND, "B", "2026-11-21T00:00:00Z", "2026-11-26T00:00:00Z");
    seed(THIRD, "C", "2026-11-21T00:00:00Z", "2026-11-30T00:00:00Z");
    addVersion(FIRST, "v2", "2026-11-25T00:00:00Z");
    addVersion(FIRST, "v3", "2026-11-27T00:00:00Z");
    addVersion(FIRST, "v4", "2026-11-28T00:00:00Z");
    addVersion(FIRST, "v5", "2026-11-29T00:00:00Z");

    // 공개 시각이 더 늦은 v1도 버전 등록 시각 기준으로 v2보다 앞서지 않는다.
    // v3과 v4는 각 공개 조건을 독립적으로 검증하기 위해 두 상태를 다르게 둔다.
    jdbc.sql(
            """
            UPDATE workflow_hub.workflow_version_publications p
            SET published_at = CASE WHEN v.version = 'v1' THEN now() + interval '1 day'
                                    ELSE published_at END,
                withdrawn_at = CASE WHEN v.version IN ('v3', 'v5') THEN now() END
            FROM workflow_hub.workflow_versions v
            WHERE p.workflow_version_id = v.id AND v.workflow_id = :workflow
            """)
        .param("workflow", UUID.fromString(FIRST))
        .update();
    jdbc.sql(
            """
            UPDATE workflow_hub.workflow_versions
            SET publication_status = CASE WHEN version = 'v4' THEN 'private' ELSE 'withdrawn' END,
                deleted_at = CASE WHEN version = 'v5' THEN now() END,
                delete_after = CASE WHEN version = 'v5' THEN now() + interval '7 days' END
            WHERE workflow_id = :workflow AND version IN ('v4', 'v5')
            """)
        .param("workflow", UUID.fromString(FIRST))
        .update();
    jdbc.sql("UPDATE workflow_hub.workflows SET deleted_at = now() WHERE id = :workflow")
        .param("workflow", UUID.fromString(THIRD))
        .update();

    String firstPage =
        mvc.perform(get(PUBLIC).param("sort", "updatedAt").param("limit", "1"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.data.items[0].workflowId").value(SECOND))
            .andReturn()
            .getResponse()
            .getContentAsString();
    String cursor = JsonPath.read(firstPage, "$.data.nextCursor");
    mvc.perform(get(PUBLIC).param("sort", "updatedAt").param("limit", "1").param("cursor", cursor))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.items.length()").value(1))
        .andExpect(jsonPath("$.data.items[0].workflowId").value(FIRST))
        .andExpect(jsonPath("$.data.items[0].latestPublishedVersion.versionLabel").value("v2"))
        .andExpect(jsonPath("$.data.nextCursor").value(org.hamcrest.Matchers.nullValue()));
  }

  @Test
  void guideAppearsOnlyOnItsPublishedVersion() throws Exception {
    seed(FIRST, "A", "2026-11-21T00:00:00Z", "2026-11-24T00:00:00Z");
    addVersion(FIRST, "v2", "2026-11-25T00:00:00Z");
    UUID firstVersion =
        jdbc.sql(
                "SELECT id FROM workflow_hub.workflow_versions WHERE workflow_id = :workflow AND version = 'v1'")
            .param("workflow", UUID.fromString(FIRST))
            .query(UUID.class)
            .single();
    UUID secondVersion =
        jdbc.sql(
                "SELECT id FROM workflow_hub.workflow_versions WHERE workflow_id = :workflow AND version = 'v2'")
            .param("workflow", UUID.fromString(FIRST))
            .query(UUID.class)
            .single();
    jdbc.sql(
            """
            INSERT INTO workflow_hub.workflow_version_guides
              (version_id, content, model, generated_at, updated_at, author_edited)
            VALUES (:version, 'Synthetic guide', 'synthetic-model', now(), now(), true)
            """)
        .param("version", firstVersion)
        .update();

    mvc.perform(get(PUBLIC + "/" + FIRST + "/versions/" + firstVersion))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.version.guide.content").value("Synthetic guide"))
        .andExpect(jsonPath("$.data.version.guide.aiGenerated").value(true))
        .andExpect(jsonPath("$.data.version.guide.authorEdited").value(true));
    mvc.perform(get(PUBLIC + "/" + FIRST + "/versions/" + secondVersion))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.version.guide").value(org.hamcrest.Matchers.nullValue()));

    jdbc.sql(
            """
            INSERT INTO workflow_hub.workflow_version_guides
              (version_id, content, model, generated_at, author_edited)
            VALUES (:version, 'Latest guide', 'synthetic-model', now(), false)
            """)
        .param("version", secondVersion)
        .update();
    mvc.perform(get(PUBLIC + "/" + FIRST))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.version.versionId").value(secondVersion.toString()))
        .andExpect(jsonPath("$.data.version.guide.content").value("Latest guide"));
    mvc.perform(get(PUBLIC + "/" + FIRST + "/versions/" + firstVersion))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.data.version.guide.content").value("Synthetic guide"));

    jdbc.sql(
            "UPDATE workflow_hub.workflow_versions SET publication_status = 'private' WHERE id = :version")
        .param("version", firstVersion)
        .update();
    mvc.perform(get(PUBLIC + "/" + FIRST + "/versions/" + firstVersion))
        .andExpect(status().isNotFound());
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
            INSERT INTO workflow_hub.workflows (id, owner_id, title, created_at)
            VALUES (:workflow, 'synthetic-owner', :title, :workflowCreatedAt)
            """)
        .param("workflow", UUID.fromString(id))
        .param("title", title)
        .param("workflowCreatedAt", OffsetDateTime.parse(workflowCreatedAt))
        .update();
    addVersion(id, "v1", versionCreatedAt);
  }

  private void addVersion(String id, String version, String versionCreatedAt) {
    jdbc.sql(
            """
            WITH v AS (
              INSERT INTO workflow_hub.workflow_versions
                (workflow_id, version, s3_object_key, content_sha256, size_bytes, created_at, publication_status)
              VALUES (:workflow, :version, :key, :hash, 2, :versionCreatedAt, 'published')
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
                   '{"findingCount":0,"highRiskFindingCount":0,"analysisGapCount":0}'::jsonb,
                   'synthetic-owner', '{}'::jsonb, 'confirmed', now() FROM scan
            """)
        .param("workflow", UUID.fromString(id))
        .param("version", version)
        .param("key", "test/public/" + id + "/" + version + ".json")
        .param("hash", "a".repeat(64))
        .param("versionCreatedAt", OffsetDateTime.parse(versionCreatedAt))
        .update();
  }
}
