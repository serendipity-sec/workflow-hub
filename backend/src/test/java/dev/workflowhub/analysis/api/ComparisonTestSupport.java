package dev.workflowhub.analysis.api;

import dev.workflowhub.workflow.storage.InMemoryWorkflowObjectStore;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.HexFormat;
import java.util.UUID;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.simple.JdbcClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** assessment 비교 API 테스트가 공유하는 시드·픽스처·정리 도우미(#63). */
final class ComparisonTestSupport {
  static final String WORKER_TOKEN = "test-worker-token-primary";
  private static final String FIXTURE_DIR = "analysis/comparison/";

  private final JdbcClient jdbc;
  private final InMemoryWorkflowObjectStore store;
  private final JsonMapper mapper;
  private int scanSequence;

  ComparisonTestSupport(JdbcClient jdbc, InMemoryWorkflowObjectStore store, JsonMapper mapper) {
    this.jdbc = jdbc;
    this.store = store;
    this.mapper = mapper;
  }

  /** 비교 테스트가 남긴 행을 모두 지운다. 다른 테스트 클래스의 초기화가 외래 키에 막히지 않게 AfterEach에서도 호출한다. */
  void cleanUp() {
    jdbc.sql("DELETE FROM workflow_hub.assessment_comparison_attempts").update();
    jdbc.sql("DELETE FROM workflow_hub.assessment_comparison_runs").update();
    jdbc.sql("DELETE FROM workflow_hub.scan_request_idempotency_keys").update();
    jdbc.sql("DELETE FROM workflow_hub.analysis_job_attempts").update();
    jdbc.sql("DELETE FROM workflow_hub.analysis_jobs").update();
    jdbc.sql("DELETE FROM workflow_hub.scan_runs").update();
    jdbc.sql("DELETE FROM workflow_hub.workflow_comparisons").update();
    jdbc.sql("DELETE FROM workflow_hub.idempotency_keys").update();
    jdbc.sql("DELETE FROM workflow_hub.pending_objects").update();
    jdbc.sql("DELETE FROM workflow_hub.workflow_versions").update();
    jdbc.sql("DELETE FROM workflow_hub.workflows").update();
  }

  record SeededScan(UUID scanRunId, String inputSha256, String assessmentKey) {}

  record Seeded(
      UUID workflowId,
      UUID baseVersionId,
      UUID targetVersionId,
      SeededScan baseScan,
      SeededScan targetScan) {}

  /** 서로 다른 입력 해시·assessment를 가진 completed 검사를 각각 가진 두 버전. */
  Seeded seedPair(String owner) {
    return seedPair(owner, fixtureLikeScan(), fixtureLikeScan());
  }

  /** 픽스처 비교가 가리키는 입력 해시·버전·assessment 원문으로 검사 쌍을 만든다. */
  Seeded seedPair(String owner, Fixture fixture) {
    return seedPair(owner, fixture.baseScan(), fixture.targetScan());
  }

  private Seeded seedPair(String owner, ScanSpec base, ScanSpec target) {
    UUID workflowId = workflow(owner);
    UUID baseVersionId = version(workflowId, "v1");
    UUID targetVersionId = version(workflowId, "v2");
    SeededScan baseScan = scan(workflowId, baseVersionId, "completed", base);
    SeededScan targetScan = scan(workflowId, targetVersionId, "completed", target);
    return new Seeded(workflowId, baseVersionId, targetVersionId, baseScan, targetScan);
  }

  UUID workflow(String owner) {
    return jdbc.sql(
            "INSERT INTO workflow_hub.workflows (owner_id, title) VALUES (:owner, 'comparison test') RETURNING id")
        .param("owner", owner)
        .query(UUID.class)
        .single();
  }

  UUID version(UUID workflowId, String label) {
    return jdbc.sql(
            """
            INSERT INTO workflow_hub.workflow_versions
                (workflow_id, version, s3_object_key, content_sha256, size_bytes)
            VALUES (:workflowId, :label, :key, :sha, 100)
            RETURNING id
            """)
        .param("workflowId", workflowId)
        .param("label", label)
        .param("key", "workflows/" + UUID.randomUUID() + "/original.json")
        .param("sha", sha256Hex(UUID.randomUUID().toString().getBytes(StandardCharsets.UTF_8)))
        .query(UUID.class)
        .single();
  }

  /** 마지막 시드 이후 호출 순서대로 created_at이 늘어나는 검사 실행을 직접 넣는다. */
  SeededScan scan(UUID workflowId, UUID versionId, String status, ScanSpec spec) {
    UUID scanRunId = UUID.randomUUID();
    boolean completed = "completed".equals(status);
    String assessmentKey = null;
    if (completed) {
      assessmentKey = "scan-results/" + workflowId + "/" + versionId + "/" + scanRunId + "/a.json";
      store.put(assessmentKey, spec.assessment());
    }
    jdbc.sql(
            """
            INSERT INTO workflow_hub.scan_runs (
                id, workflow_id, workflow_version_id, input_sha256, size_bytes,
                execution_status, analysis_coverage,
                contract_version, inspection_version, assessment_version, engine_version, rules_version, adapter_version,
                service_report_s3_key, assessment_s3_key, created_at)
            VALUES (
                :id, :workflowId, :versionId, :sha, 100,
                :status, :coverage,
                :contract, :inspection, :assessmentVersion, :engine, :rules, :adapter,
                :reportKey, :assessmentKey, :createdAt)
            """)
        .param("id", scanRunId)
        .param("workflowId", workflowId)
        .param("versionId", versionId)
        .param("sha", spec.inputSha256())
        .param("status", status)
        .param("coverage", completed ? "checked" : "unknown")
        .param("contract", completed ? "1.0.0" : null)
        .param("inspection", completed ? "1.1.0" : null)
        .param("assessmentVersion", completed ? spec.assessmentVersion() : null)
        .param("engine", completed ? spec.engineVersion() : null)
        .param("rules", completed ? spec.rulesVersion() : null)
        .param("adapter", completed ? "1.0.0" : null)
        .param("reportKey", completed ? assessmentKey + ".report" : null)
        .param("assessmentKey", assessmentKey)
        .param(
            "createdAt",
            OffsetDateTime.of(2026, 11, 1, 0, 0, 0, 0, ZoneOffset.UTC).plusMinutes(++scanSequence))
        .update();
    return new SeededScan(scanRunId, spec.inputSha256(), assessmentKey);
  }

  ScanSpec fixtureLikeScan() {
    String sha = sha256Hex(UUID.randomUUID().toString().getBytes(StandardCharsets.UTF_8));
    byte[] assessment = ("{\"synthetic\":\"" + sha + "\"}").getBytes(StandardCharsets.UTF_8);
    return new ScanSpec(sha, "0.10.0", "0.10.0", "1.0.0", assessment);
  }

  record ScanSpec(
      String inputSha256,
      String engineVersion,
      String rulesVersion,
      String assessmentVersion,
      byte[] assessment) {
    ScanSpec withEngineVersion(String engine) {
      return new ScanSpec(inputSha256, engine, rulesVersion, assessmentVersion, assessment);
    }

    ScanSpec withRulesVersion(String rules) {
      return new ScanSpec(inputSha256, engineVersion, rules, assessmentVersion, assessment);
    }
  }

  /** 워커가 실제 함수로 만든 합성 비교 픽스처(src/test/resources/analysis/comparison). */
  record Fixture(JsonNode comparison, ScanSpec baseScan, ScanSpec targetScan) {}

  Fixture fixture(String name) {
    JsonNode root = readJson(name + ".json");
    return new Fixture(
        root.get("comparison"),
        scanSpec(root.get("base"), readBytes(name + ".base-assessment.json")),
        scanSpec(root.get("target"), readBytes(name + ".target-assessment.json")));
  }

  private static ScanSpec scanSpec(JsonNode node, byte[] assessment) {
    return new ScanSpec(
        node.get("inputSha256").asString(),
        node.get("engineVersion").asString(),
        node.get("rulesVersion").asString(),
        node.get("assessmentVersion").asString(),
        assessment);
  }

  private JsonNode readJson(String file) {
    return mapper.readTree(readBytes(file));
  }

  private static byte[] readBytes(String file) {
    try (InputStream in = new ClassPathResource(FIXTURE_DIR + file).getInputStream()) {
      return in.readAllBytes();
    } catch (IOException e) {
      throw new IllegalStateException("missing test fixture " + file, e);
    }
  }

  static String sha256Hex(byte[] bytes) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }
}
