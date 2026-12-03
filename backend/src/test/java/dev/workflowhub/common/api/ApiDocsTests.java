package dev.workflowhub.common.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import dev.workflowhub.PostgresTestConfiguration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.test.web.servlet.MockMvc;

/** 컨트롤러 어노테이션이 이 API의 유일한 명세이므로, 문서에 핵심 내용이 빠지지 않았는지 확인한다. */
class ApiDocsTests {
  private static final String POST = "$.paths['/api/workflows'].post";
  private static final String LIST = "$.paths['/api/me/workflows'].get";
  private static final String DETAIL = "$.paths['/api/workflows/{workflowId}'].get";
  private static final String VERSIONS = "$.paths['/api/workflows/{workflowId}/versions'].get";
  private static final String REGISTER = "$.paths['/api/workflows/{workflowId}/versions'].post";
  private static final String COMPARE =
      "$.paths['/api/workflows/{workflowId}/versions/{versionId}/comparisons'].post";
  private static final String DOWNLOAD =
      "$.paths['/api/workflows/{workflowId}/versions/{versionId}/download'].get";
  private static final String PUBLISH =
      "$.paths['/api/workflows/{workflowId}/versions/{versionId}/publish'].post";
  private static final String WITHDRAW =
      "$.paths['/api/workflows/{workflowId}/versions/{versionId}/withdraw'].post";
  private static final String AVAILABILITY =
      "$.paths['/api/workflows/{workflowId}/versions/{versionId}/download-availability'].patch";
  private static final String DELETE_VERSION =
      "$.paths['/api/workflows/{workflowId}/versions/{versionId}'].delete";
  private static final String DELETE_WORKFLOW = "$.paths['/api/workflows/{workflowId}'].delete";
  private static final String RESTORE_VERSION =
      "$.paths['/api/workflows/{workflowId}/versions/{versionId}/restore'].post";
  private static final String RESTORE_WORKFLOW =
      "$.paths['/api/workflows/{workflowId}/restore'].post";
  private static final String SCAN_REQUEST =
      "$.paths['/api/workflows/{workflowId}/versions/{versionId}/scans'].post";
  private static final String SCAN_LIST =
      "$.paths['/api/workflows/{workflowId}/versions/{versionId}/scans'].get";
  private static final String SCAN_LATEST =
      "$.paths['/api/workflows/{workflowId}/versions/{versionId}/scans/latest'].get";
  private static final String SCAN_DETAIL =
      "$.paths['/api/workflows/{workflowId}/versions/{versionId}/scans/{scanRunId}'].get";
  private static final String SCAN_CANCEL =
      "$.paths['/api/workflows/{workflowId}/versions/{versionId}/scans/{scanRunId}/cancel'].post";
  private static final String SCAN_REPORT =
      "$.paths['/api/workflows/{workflowId}/versions/{versionId}/scans/{scanRunId}/report'].get";
  private static final String WORKER_FILE =
      "$.paths['/internal/worker/v1/tasks/{taskId}/attempts/{attemptId}/file'].get";
  private static final String WORKER_HEARTBEAT =
      "$.paths['/internal/worker/v1/tasks/{taskId}/attempts/{attemptId}/heartbeat'].post";
  private static final String WORKER_RESULT =
      "$.paths['/internal/worker/v1/tasks/{taskId}/attempts/{attemptId}/result'].put";
  private static final String SCHEMAS = "$.components.schemas.";

  @Nested
  @SpringBootTest(properties = "app.docs.enabled=true")
  @AutoConfigureMockMvc
  @Import(PostgresTestConfiguration.class)
  class Enabled {
    @Autowired MockMvc mvc;

    @Test
    void documentsTheUploadEndpointWithoutAToken() throws Exception {
      mvc.perform(get("/v3/api-docs"))
          .andExpect(status().isOk())
          .andExpect(jsonPath("$.components.securitySchemes.bearerAuth.scheme").value("bearer"))
          .andExpect(jsonPath(POST + ".operationId").exists())
          .andExpect(jsonPath(POST + ".requestBody.content['multipart/form-data']").exists())
          .andExpect(
              jsonPath(POST + ".parameters[?(@.name=='Idempotency-Key')].required").value(true))
          .andExpect(
              jsonPath(POST + ".parameters[?(@.name=='Idempotency-Key')].example")
                  .value("7c9e6679-7425-40de-944b-e07fc1f90ae7"));
    }

    @Test
    void documentsEverySuccessAndErrorStatus() throws Exception {
      for (String code : new String[] {"201", "400", "401", "409", "413", "422", "500", "503"}) {
        mvc.perform(get("/v3/api-docs"))
            .andExpect(jsonPath(POST + ".responses['" + code + "']").exists());
      }
    }

    @Test
    void documentsPublicationInputAndErrorBodies() throws Exception {
      var docs = mvc.perform(get("/v3/api-docs")).andExpect(status().isOk());
      for (String code : new String[] {"400", "401", "404", "409", "422"}) {
        docs.andExpect(
            jsonPath(
                    PUBLISH
                        + ".responses['"
                        + code
                        + "'].content['application/json'].schema['$ref']")
                .value(schemaRef("ApiError")));
      }
      for (String code : new String[] {"401", "404"}) {
        docs.andExpect(
            jsonPath(
                    WITHDRAW
                        + ".responses['"
                        + code
                        + "'].content['application/json'].schema['$ref']")
                .value(schemaRef("ApiError")));
      }
      docs.andExpect(jsonPath(PUBLISH + ".requestBody.required").value(true))
          .andExpect(
              jsonPath(SCHEMAS + "PublishRequest.properties.sensitiveDataReview['$ref']")
                  .value(schemaRef("SensitiveDataReview")))
          .andExpect(jsonPath(SCHEMAS + "SensitiveDataReview.required.length()").value(5))
          .andExpect(
              jsonPath(SCHEMAS + "SensitiveDataReview.properties.noPersonalData.type")
                  .value("boolean"));
    }

    @Test
    void documentsQueryStatusesAndParameters() throws Exception {
      var docs = mvc.perform(get("/v3/api-docs")).andExpect(status().isOk());
      docs.andExpect(jsonPath("$.security[0].bearerAuth").isArray());

      for (String operation : new String[] {LIST, DETAIL, VERSIONS}) {
        for (String code : new String[] {"200", "401", "500"}) {
          docs.andExpect(jsonPath(operation + ".responses['" + code + "']").exists());
        }
      }

      for (String operation : new String[] {LIST, VERSIONS}) {
        String limit = operation + ".parameters[?(@.name=='limit')]";
        String cursor = operation + ".parameters[?(@.name=='cursor')]";
        docs.andExpect(jsonPath(operation + ".responses['400']").exists())
            .andExpect(jsonPath(limit + ".in").value("query"))
            .andExpect(jsonPath(limit + ".required").value(false))
            .andExpect(jsonPath(limit + ".schema.type").value("integer"))
            .andExpect(jsonPath(limit + ".schema.default").value(20))
            .andExpect(jsonPath(limit + ".schema.minimum").value(1))
            .andExpect(jsonPath(limit + ".schema.maximum").value(100))
            .andExpect(jsonPath(cursor + ".in").value("query"))
            .andExpect(jsonPath(cursor + ".required").value(false));
      }

      for (String operation : new String[] {DETAIL, VERSIONS}) {
        String workflowId = operation + ".parameters[?(@.name=='workflowId')]";
        docs.andExpect(jsonPath(operation + ".responses['404']").exists())
            .andExpect(jsonPath(workflowId + ".in").value("path"))
            .andExpect(jsonPath(workflowId + ".required").value(true))
            .andExpect(jsonPath(workflowId + ".schema.format").value("uuid"));
      }
    }

    @Test
    void documentsQueryResponseEnvelopes() throws Exception {
      mvc.perform(get("/v3/api-docs"))
          .andExpect(status().isOk())
          .andExpect(jsonPath(successSchema(LIST)).value(schemaRef("WorkflowListResponse")))
          .andExpect(jsonPath(successSchema(DETAIL)).value(schemaRef("WorkflowDetailResponse")))
          .andExpect(jsonPath(successSchema(VERSIONS)).value(schemaRef("VersionListResponse")))
          .andExpect(
              jsonPath(SCHEMAS + "WorkflowListResponse.properties.data['$ref']")
                  .value(schemaRef("WorkflowListData")))
          .andExpect(
              jsonPath(SCHEMAS + "WorkflowDetailResponse.properties.data['$ref']")
                  .value(schemaRef("WorkflowDetailData")))
          .andExpect(
              jsonPath(SCHEMAS + "VersionListResponse.properties.data['$ref']")
                  .value(schemaRef("VersionListData")))
          .andExpect(
              jsonPath(SCHEMAS + "WorkflowListData.properties.items.items['$ref']")
                  .value(schemaRef("WorkflowSummary")))
          .andExpect(jsonPath(SCHEMAS + "WorkflowListData.properties.nextCursor").exists())
          .andExpect(
              jsonPath(SCHEMAS + "WorkflowSummary.properties.workflowId.format").value("uuid"))
          .andExpect(jsonPath(SCHEMAS + "WorkflowSummary.properties.title").exists())
          .andExpect(jsonPath(SCHEMAS + "WorkflowSummary.properties.latestVersion").exists())
          .andExpect(jsonPath(SCHEMAS + "WorkflowDetailData.properties.workflowId").exists())
          .andExpect(jsonPath(SCHEMAS + "WorkflowDetailData.properties.title").exists())
          .andExpect(jsonPath(SCHEMAS + "WorkflowDetailData.properties.latestVersion").exists())
          .andExpect(
              jsonPath(SCHEMAS + "WorkflowDetailData.properties.createdAt.format")
                  .value("date-time"))
          .andExpect(
              jsonPath(SCHEMAS + "VersionListData.properties.items.items['$ref']")
                  .value(schemaRef("VersionMetadata")))
          .andExpect(jsonPath(SCHEMAS + "VersionListData.properties.nextCursor").exists())
          .andExpect(
              jsonPath(SCHEMAS + "VersionMetadata.properties.versionId.format").value("uuid"))
          .andExpect(jsonPath(SCHEMAS + "VersionMetadata.properties.versionLabel").exists())
          .andExpect(
              jsonPath(SCHEMAS + "VersionMetadata.properties.createdAt.format").value("date-time"));
    }

    @Test
    void documentsComparisonRegistrationAndDownloadControl() throws Exception {
      var docs = mvc.perform(get("/v3/api-docs")).andExpect(status().isOk());
      docs.andExpect(jsonPath(COMPARE + ".requestBody.content['multipart/form-data']").exists())
          .andExpect(
              jsonPath(COMPARE + ".requestBody.content['multipart/form-data'].schema.$ref")
                  .value(schemaRef("ComparisonRequest")))
          .andExpect(jsonPath(SCHEMAS + "ComparisonRequest.required[0]").value("file"))
          .andExpect(jsonPath(SCHEMAS + "ComparisonRequest.properties.file.format").value("binary"))
          .andExpect(jsonPath(successSchema(COMPARE)).value(schemaRef("ComparisonResponse")))
          .andExpect(
              jsonPath(REGISTER + ".parameters[?(@.name=='Idempotency-Key')].required").value(true))
          .andExpect(
              jsonPath(
                      REGISTER
                          + ".responses['409'].content['application/json'].schema.anyOf.length()")
                  .value(2))
          .andExpect(jsonPath(AVAILABILITY + ".requestBody.content['application/json']").exists())
          .andExpect(jsonPath(DOWNLOAD + ".responses['403'].description").exists())
          .andExpect(
              jsonPath(SCHEMAS + "DownloadAvailabilityRequest.properties.downloadEnabled.type")
                  .value("boolean"))
          .andExpect(
              jsonPath(SCHEMAS + "VersionMetadata.properties.downloadEnabled.type")
                  .value("boolean"));
    }

    @Test
    void documentsDeletionRestoreAndTheIncludeDeletedOption() throws Exception {
      var docs = mvc.perform(get("/v3/api-docs")).andExpect(status().isOk());
      for (String operation : new String[] {DELETE_VERSION, DELETE_WORKFLOW}) {
        for (String code : new String[] {"200", "401", "404", "500"}) {
          docs.andExpect(jsonPath(operation + ".responses['" + code + "']").exists());
        }
        docs.andExpect(jsonPath(successSchema(operation)).value(schemaRef("DeletionResponse")));
      }
      for (String operation : new String[] {RESTORE_VERSION, RESTORE_WORKFLOW}) {
        for (String code : new String[] {"200", "401", "404", "409", "500", "503"}) {
          docs.andExpect(jsonPath(operation + ".responses['" + code + "']").exists());
        }
        docs.andExpect(jsonPath(successSchema(operation)).value(schemaRef("RestoreResponse")));
      }
      docs.andExpect(
              jsonPath(SCHEMAS + "DeletionResponse.properties.data['$ref']")
                  .value(schemaRef("DeletionData")))
          .andExpect(
              jsonPath(SCHEMAS + "DeletionData.properties.restoreUntil.format").value("date-time"))
          .andExpect(
              jsonPath(SCHEMAS + "DeletionData.properties.workflowDeleted.type").value("boolean"))
          .andExpect(jsonPath(SCHEMAS + "RestoreData.properties.restoredVersionIds").exists())
          .andExpect(jsonPath(SCHEMAS + "RestoreData.properties.unavailableVersionIds").exists())
          .andExpect(jsonPath(SCHEMAS + "VersionMetadata.properties.deletedAt").exists())
          .andExpect(jsonPath(SCHEMAS + "VersionMetadata.properties.restoreUntil").exists())
          .andExpect(jsonPath(SCHEMAS + "WorkflowSummary.properties.deletedAt").exists())
          .andExpect(jsonPath(SCHEMAS + "WorkflowSummary.properties.restoreUntil").exists());
      for (String operation : new String[] {LIST, VERSIONS}) {
        String include = operation + ".parameters[?(@.name=='includeDeleted')]";
        docs.andExpect(jsonPath(include + ".in").value("query"))
            .andExpect(jsonPath(include + ".required").value(false))
            .andExpect(jsonPath(include + ".schema.default").value(false));
      }
    }

    @Test
    void documentsTheOptionThatRefusesDeletingTheLastVersion() throws Exception {
      String allow = DELETE_VERSION + ".parameters[?(@.name=='allowWorkflowDelete')]";
      mvc.perform(get("/v3/api-docs"))
          .andExpect(status().isOk())
          .andExpect(jsonPath(allow + ".in").value("query"))
          .andExpect(jsonPath(allow + ".required").value(false))
          .andExpect(jsonPath(allow + ".schema.type").value("boolean"))
          .andExpect(jsonPath(allow + ".schema.default").value(true))
          .andExpect(jsonPath(DELETE_VERSION + ".responses['400']").exists())
          .andExpect(
              jsonPath(DELETE_VERSION + ".responses['409'].description")
                  .value(containsString("LAST_VERSION_REMAINING")));
    }

    @Test
    void documentsSecurityScanAndWorkerInternalEndpoints() throws Exception {
      var docs = mvc.perform(get("/v3/api-docs")).andExpect(status().isOk());
      docs.andExpect(
              jsonPath("$.components.securitySchemes.workerBearerAuth.scheme").value("bearer"))
          .andExpect(jsonPath(SCAN_REQUEST + ".responses['202']").exists())
          .andExpect(jsonPath(SCAN_REQUEST + ".responses['409']").exists())
          .andExpect(jsonPath(SCAN_REQUEST + ".responses['422']").exists())
          .andExpect(jsonPath(SCAN_REQUEST + ".responses['503']").exists())
          .andExpect(jsonPath(SCAN_LIST + ".responses['200']").exists())
          .andExpect(jsonPath(SCAN_LATEST + ".responses['200']").exists())
          .andExpect(jsonPath(SCAN_DETAIL + ".responses['200']").exists())
          .andExpect(jsonPath(SCAN_CANCEL + ".responses['200']").exists())
          .andExpect(jsonPath(SCAN_CANCEL + ".responses['401']").exists())
          .andExpect(jsonPath(SCAN_CANCEL + ".responses['404']").exists())
          .andExpect(jsonPath(SCAN_CANCEL + ".responses['409']").exists())
          .andExpect(jsonPath(SCAN_CANCEL + ".responses['500']").exists())
          .andExpect(jsonPath(successSchema(SCAN_CANCEL)).value(schemaRef("ScanRunResponse")))
          .andExpect(
              jsonPath(SCAN_CANCEL + ".responses['409'].description")
                  .value(containsString("SCAN_NOT_CANCELLABLE")))
          .andExpect(jsonPath(SCAN_CANCEL + ".parameters[?(@.name=='Idempotency-Key')]").isEmpty())
          .andExpect(jsonPath(SCAN_REPORT + ".responses['200']").exists())
          .andExpect(jsonPath(SCAN_REPORT + ".responses['409']").exists())
          .andExpect(jsonPath(WORKER_FILE + ".responses['200']").exists())
          .andExpect(jsonPath(WORKER_FILE + ".responses['410']").exists())
          .andExpect(jsonPath(WORKER_FILE + ".responses['500']").exists())
          .andExpect(jsonPath(WORKER_HEARTBEAT + ".responses['200']").exists())
          .andExpect(jsonPath(WORKER_HEARTBEAT + ".responses['410']").exists())
          .andExpect(jsonPath(WORKER_HEARTBEAT + ".responses['500']").exists())
          .andExpect(jsonPath(WORKER_RESULT + ".requestBody.content['application/json']").exists())
          .andExpect(jsonPath(WORKER_RESULT + ".responses['201']").exists())
          .andExpect(jsonPath(WORKER_RESULT + ".responses['200']").exists())
          .andExpect(jsonPath(WORKER_RESULT + ".responses['410']").exists())
          .andExpect(jsonPath(WORKER_RESULT + ".responses['500']").exists())
          .andExpect(jsonPath(WORKER_RESULT + ".responses['413']").exists())
          .andExpect(jsonPath(WORKER_RESULT + ".responses['415']").exists())
          .andExpect(
              jsonPath(WORKER_RESULT + ".responses['415'].description")
                  .value(containsString("UNSUPPORTED_MEDIA_TYPE")))
          .andExpect(
              jsonPath(WORKER_FILE + ".description").value(containsString("SCAN_LEASE_DURATION")))
          .andExpect(
              jsonPath(SCAN_REQUEST + ".responses['422'].description")
                  .value(containsString("SCAN_MAX_FILE_BYTES")));

      // 워커 작업은 워커 토큰만 허용해야 하므로 security 전체가 정확히 [{"workerBearerAuth": []}]여야 한다.
      String json = docs.andReturn().getResponse().getContentAsString();
      for (String operation : new String[] {WORKER_FILE, WORKER_HEARTBEAT, WORKER_RESULT}) {
        List<Object> security = JsonPath.read(json, operation + ".security");
        assertThat(security).isEqualTo(List.of(Map.of("workerBearerAuth", List.of())));
      }
      // HEAD는 상태를 바꾸지 않도록 별도 매핑으로 거절하며 문서에는 노출하지 않는다.
      assertThat(JsonPath.<Map<String, Object>>read(json, WORKER_FILE.replace(".get", "")))
          .doesNotContainKey("head");
    }

    @Test
    void documentsTheWorkerResultBodyAndNullableScanFields() throws Exception {
      String body = WORKER_RESULT + ".requestBody.content['application/json'].schema";
      mvc.perform(get("/v3/api-docs"))
          .andExpect(status().isOk())
          .andExpect(
              jsonPath(body + ".oneOf[*]['$ref']")
                  .value(
                      containsInAnyOrder(
                          schemaRef("WorkerCompletedResult"), schemaRef("WorkerFailedResult"))))
          .andExpect(
              jsonPath(SCHEMAS + "WorkerCompletedResult.required").value(hasItem("inspection")))
          .andExpect(
              jsonPath(SCHEMAS + "WorkerCompletedResult.required")
                  .value(hasItem("contractVersion")))
          .andExpect(jsonPath(SCHEMAS + "WorkerFailedResult.required").value(hasItem("error")))
          .andExpect(jsonPath(SCHEMAS + "WorkerResultError.required").value(hasItem("retryable")))
          .andExpect(
              jsonPath(SCHEMAS + "WorkerInspection.required").value(hasItem("serviceReport")))
          .andExpect(
              jsonPath(SCHEMAS + "ScanRunData.properties.versions.type").value(hasItem("null")))
          .andExpect(
              jsonPath(SCHEMAS + "ScanRunData.properties.summary.type").value(hasItem("null")))
          .andExpect(jsonPath(SCHEMAS + "ScanRunData.properties.error.type").value(hasItem("null")))
          .andExpect(
              jsonPath(SCHEMAS + "ScanRunData.properties.startedAt.type").value(hasItem("null")))
          .andExpect(
              jsonPath(SCHEMAS + "ScanRunData.properties.finishedAt.type").value(hasItem("null")))
          .andExpect(
              jsonPath(SCHEMAS + "ScanRunData.properties.skipReason.type").value(hasItem("null")))
          .andExpect(
              // null을 허용하는 필드라 enum으로 값을 제한하지 않는다(OpenAPI 3.1에서 null이 enum 검사에 걸린다).
              jsonPath(SCHEMAS + "ScanRunData.properties.skipReason.enum").doesNotExist())
          .andExpect(
              jsonPath(SCHEMAS + "ScanRunData.properties.executionStatus.enum")
                  .value(hasItem("skipped")))
          .andExpect(
              jsonPath(SCHEMAS + "ScanRunData.properties.freshness.enum")
                  .value(containsInAnyOrder("current", "outdated", "unknown")))
          .andExpect(jsonPath(SCHEMAS + "ScanRunData.required").value(hasItem("skipReason")))
          .andExpect(jsonPath(SCHEMAS + "ScanRunData.required").value(hasItem("freshness")));
    }

    @Test
    void servesSwaggerUiWithoutAToken() throws Exception {
      mvc.perform(get("/swagger-ui/index.html")).andExpect(status().isOk());
    }
  }

  private static String successSchema(String operation) {
    return operation + ".responses['200'].content['application/json'].schema['$ref']";
  }

  private static String schemaRef(String name) {
    return "#/components/schemas/" + name;
  }

  @Nested
  @SpringBootTest
  @AutoConfigureMockMvc
  @Import(PostgresTestConfiguration.class)
  class DisabledByDefault {
    @Autowired MockMvc mvc;

    @Test
    void doesNotExposeDocsAnonymously() throws Exception {
      mvc.perform(get("/v3/api-docs")).andExpect(status().isUnauthorized());
      mvc.perform(get("/swagger-ui/index.html")).andExpect(status().isUnauthorized());
    }
  }
}
