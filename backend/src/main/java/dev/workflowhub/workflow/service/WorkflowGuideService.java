package dev.workflowhub.workflow.service;

import dev.workflowhub.workflow.storage.WorkflowObjectStore;
import java.time.OffsetDateTime;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

@Service
public class WorkflowGuideService {
  private static final Logger log = LoggerFactory.getLogger(WorkflowGuideService.class);
  private final JdbcClient jdbc;
  private final WorkflowObjectStore store;
  private final GuideSanitizer sanitizer;
  private final OpenAiGuideClient client;
  private final JsonMapper mapper;

  public WorkflowGuideService(
      JdbcClient jdbc,
      WorkflowObjectStore store,
      GuideSanitizer sanitizer,
      OpenAiGuideClient client,
      JsonMapper mapper) {
    this.jdbc = jdbc;
    this.store = store;
    this.sanitizer = sanitizer;
    this.client = client;
    this.mapper = mapper;
  }

  @Transactional
  public Guide generate(String owner, String workflowId, String versionId, boolean consent) {
    Version version = readVersion(owner, workflowId, versionId);
    if (!tryLockGuide(version.id())) {
      throw busy();
    }
    version = readVersion(owner, workflowId, versionId);
    if (!consent)
      throw error(HttpStatus.UNPROCESSABLE_ENTITY, "GUIDE_CONSENT_REQUIRED", "Consent is required");
    if (!version.downloadEnabled()) throw WorkflowQueryException.downloadDisabled();
    var scan =
        jdbc.sql(
                """
        SELECT id, execution_status, input_sha256, service_report_s3_key, summary_finding_count, summary_high_risk_finding_count,
               summary_analysis_gap_count FROM workflow_hub.scan_runs
        WHERE workflow_version_id = :versionId ORDER BY created_at DESC, id DESC LIMIT 1
        """)
            .param("versionId", version.id())
            .query(
                (rs, n) ->
                    new Scan(
                        rs.getObject("id", UUID.class),
                        rs.getString("execution_status"),
                        rs.getString("input_sha256"),
                        rs.getString("service_report_s3_key"),
                        rs.getObject("summary_finding_count", Integer.class),
                        rs.getObject("summary_high_risk_finding_count", Integer.class),
                        rs.getObject("summary_analysis_gap_count", Integer.class)))
            .optional()
            .orElseThrow(
                () ->
                    error(
                        HttpStatus.CONFLICT,
                        "COMPLETED_SCAN_REQUIRED",
                        "A completed scan is required"));
    if (!scan.status().equals("completed"))
      throw error(HttpStatus.CONFLICT, "COMPLETED_SCAN_REQUIRED", "A completed scan is required");
    boolean used =
        jdbc.sql(
                "SELECT generation_used FROM workflow_hub.workflow_version_guides WHERE version_id = :id")
            .param("id", version.id())
            .query(Boolean.class)
            .optional()
            .orElse(false);
    if (used)
      throw error(
          HttpStatus.CONFLICT, "GUIDE_ALREADY_GENERATED", "Guide has already been generated");
    String generated;
    try {
      byte[] file = readObject(version.objectKey());
      String actualHash = WorkflowFileIdentity.of(file).sha256();
      if (version.sha256() == null
          || !actualHash.equals(version.sha256())
          || !actualHash.equals(scan.sha256()))
        throw error(
            HttpStatus.CONFLICT,
            "GUIDE_INPUT_HASH_MISMATCH",
            "Workflow file does not match the scan");
      var workflow = mapper.readTree(file);
      if (workflow == null || !workflow.isObject())
        throw WorkflowQueryException.storageUnavailable();
      var warnings = mapper.createObjectNode();
      if (scan.findings() != null) warnings.put("findingCount", scan.findings());
      if (scan.highRisk() != null) warnings.put("highRiskFindingCount", scan.highRisk());
      if (scan.gaps() != null) warnings.put("analysisGapCount", scan.gaps());
      if (scan.reportKey() != null) {
        var report = mapper.readTree(readObject(scan.reportKey()));
        if (report == null || !report.isObject()) throw WorkflowQueryException.storageUnavailable();
        warnings.set("findings", report.path("findings"));
      }
      generated = client.generate(sanitizer.sanitize(workflow, warnings));
    } catch (JacksonException e) {
      log.error("event=workflow.guide.invalid_stored_json");
      throw WorkflowQueryException.storageUnavailable();
    } catch (OpenAiGuideClient.GuideGenerationUnavailableException e) {
      throw error(
          HttpStatus.SERVICE_UNAVAILABLE,
          "GUIDE_GENERATION_UNAVAILABLE",
          "Guide generation is unavailable");
    }
    Version current = lockVersion(owner, workflowId, versionId);
    if (!current.downloadEnabled()) throw WorkflowQueryException.downloadDisabled();
    var latest =
        jdbc.sql(
                """
        SELECT id FROM workflow_hub.scan_runs WHERE workflow_version_id = :id
        ORDER BY created_at DESC, id DESC LIMIT 1
        """)
            .param("id", current.id())
            .query(UUID.class)
            .optional();
    if (latest.isEmpty()
        || !scan.id().equals(latest.get())
        || !current.objectKey().equals(version.objectKey())
        || !java.util.Objects.equals(current.sha256(), version.sha256()))
      throw error(
          HttpStatus.CONFLICT, "GUIDE_INPUT_CHANGED", "Guide input changed during generation");
    jdbc.sql(
            """
        INSERT INTO workflow_hub.workflow_version_guides(version_id, content, model, generated_at, updated_at, author_edited, generation_used)
        VALUES (:id, :content, :model, now(), now(), false, true)
        ON CONFLICT (version_id) DO UPDATE SET content = EXCLUDED.content, model = EXCLUDED.model,
            generated_at = EXCLUDED.generated_at, updated_at = EXCLUDED.updated_at,
            author_edited = false, generation_used = true
        """)
        .param("id", version.id())
        .param("content", generated)
        .param("model", OpenAiGuideClient.MODEL)
        .update();
    return get(version.id());
  }

  /** 소유자 전용 조회. 안내가 없으면 null이다. */
  @Transactional(readOnly = true)
  public Guide read(String owner, String workflowId, String versionId) {
    Version version = readVersion(owner, workflowId, versionId);
    return find(version.id());
  }

  /** 소유권과 진행 중 작업을 짧은 트랜잭션에서 확인한다. 실제 잠금은 각 작업 트랜잭션이 다시 잡는다. */
  @Transactional
  public void ensureNotBusy(String owner, String workflowId, String versionId) {
    Version version = readVersion(owner, workflowId, versionId);
    if (!tryLockGuide(version.id())) throw busy();
  }

  /**
   * 비밀값 검사 전에 수정 기준이 되는 안내의 updated_at을 돌려준다. 검사는 트랜잭션 밖에서 오래 걸릴 수 있으므로 저장 시 이 값으로 그사이 바뀐 안내를 덮어쓰지
   * 않는다.
   */
  @Transactional
  public OffsetDateTime reserveUpdate(String owner, String workflowId, String versionId) {
    Version version = readVersion(owner, workflowId, versionId);
    if (!tryLockGuide(version.id())) throw busy();
    return jdbc.sql(
            "SELECT updated_at FROM workflow_hub.workflow_version_guides WHERE version_id = :id")
        .param("id", version.id())
        .query(OffsetDateTime.class)
        .optional()
        .orElseThrow(() -> error(HttpStatus.NOT_FOUND, "GUIDE_NOT_FOUND", "Guide not found"));
  }

  @Transactional
  public Guide update(
      String owner,
      String workflowId,
      String versionId,
      String content,
      OffsetDateTime expectedUpdatedAt) {
    Version initial = readVersion(owner, workflowId, versionId);
    // 생성 중에 기다렸다가 새 AI 본문을 이전 본문 기준의 수정으로 덮어쓰지 않도록 대기하지 않고 거절한다.
    if (!tryLockGuide(initial.id())) throw busy();
    Version version = lockVersion(owner, workflowId, versionId);
    if (content == null || content.isBlank())
      throw error(HttpStatus.UNPROCESSABLE_ENTITY, "INVALID_GUIDE", "Guide content is required");
    OffsetDateTime current =
        jdbc.sql(
                "SELECT updated_at FROM workflow_hub.workflow_version_guides WHERE version_id = :id")
            .param("id", version.id())
            .query(OffsetDateTime.class)
            .optional()
            .orElseThrow(() -> error(HttpStatus.NOT_FOUND, "GUIDE_NOT_FOUND", "Guide not found"));
    if (!current.isEqual(expectedUpdatedAt))
      throw error(
          HttpStatus.CONFLICT, "GUIDE_CHANGED", "Guide changed while the edit was being checked");
    jdbc.sql(
            """
        UPDATE workflow_hub.workflow_version_guides SET content = :content, updated_at = now(), author_edited = true
        WHERE version_id = :id
        """)
        .param("content", content)
        .param("id", version.id())
        .update();
    return get(version.id());
  }

  @Transactional
  public Guide copy(String owner, String workflowId, String versionId, String sourceVersionId) {
    Version initial = readVersion(owner, workflowId, versionId);
    if (!tryLockGuide(initial.id())) {
      throw busy();
    }
    Version target = lockVersion(owner, workflowId, versionId);
    UUID source = parse(sourceVersionId);
    int changed =
        jdbc.sql(
                """
        INSERT INTO workflow_hub.workflow_version_guides(version_id, content, model, generated_at, updated_at, author_edited, generation_used)
        SELECT :target, g.content, g.model, g.generated_at, now(), g.author_edited, false
        FROM workflow_hub.workflow_version_guides g
        JOIN workflow_hub.workflow_versions s ON s.id = g.version_id
        JOIN workflow_hub.workflow_versions t ON t.id = :target
        WHERE s.id = :source AND s.workflow_id = t.workflow_id AND s.deleted_at IS NULL
          AND s.created_at < t.created_at
        ON CONFLICT (version_id) DO NOTHING
        """)
            .param("target", target.id())
            .param("source", source)
            .update();
    if (changed == 0)
      throw error(HttpStatus.CONFLICT, "GUIDE_COPY_UNAVAILABLE", "Guide copy is unavailable");
    return get(target.id());
  }

  private Version lockVersion(String owner, String workflowId, String versionId) {
    UUID workflow = parse(workflowId);
    UUID version = parse(versionId);
    boolean owned =
        jdbc.sql(
                """
        SELECT id FROM workflow_hub.workflows
        WHERE id = :id AND owner_id = :owner AND deleted_at IS NULL FOR UPDATE
        """)
            .param("id", workflow)
            .param("owner", owner)
            .query(UUID.class)
            .optional()
            .isPresent();
    if (!owned) throw WorkflowQueryException.versionNotFound();
    return jdbc.sql(
            """
        SELECT id, s3_object_key, download_enabled, content_sha256 FROM workflow_hub.workflow_versions
        WHERE id = :version AND workflow_id = :workflow AND deleted_at IS NULL FOR UPDATE
        """)
        .param("version", version)
        .param("workflow", workflow)
        .query(
            (rs, n) ->
                new Version(
                    rs.getObject("id", UUID.class),
                    rs.getString("s3_object_key"),
                    rs.getBoolean("download_enabled"),
                    rs.getString("content_sha256")))
        .optional()
        .orElseThrow(WorkflowQueryException::versionNotFound);
  }

  private Version readVersion(String owner, String workflowId, String versionId) {
    return jdbc.sql(
            """
        SELECT v.id, v.s3_object_key, v.download_enabled, v.content_sha256
        FROM workflow_hub.workflow_versions v
        JOIN workflow_hub.workflows w ON w.id = v.workflow_id
        WHERE w.id = :workflow AND w.owner_id = :owner AND w.deleted_at IS NULL
          AND v.id = :version AND v.deleted_at IS NULL
        """)
        .param("workflow", parse(workflowId))
        .param("version", parse(versionId))
        .param("owner", owner)
        .query(
            (rs, n) ->
                new Version(
                    rs.getObject("id", UUID.class),
                    rs.getString("s3_object_key"),
                    rs.getBoolean("download_enabled"),
                    rs.getString("content_sha256")))
        .optional()
        .orElseThrow(WorkflowQueryException::versionNotFound);
  }

  private boolean tryLockGuide(UUID version) {
    return jdbc.sql("SELECT pg_try_advisory_xact_lock(hashtextextended(CAST(:id AS text), 7269))")
        .param("id", version)
        .query(Boolean.class)
        .single();
  }

  public void checkOwner(String owner, String workflowId, String versionId) {
    readVersion(owner, workflowId, versionId);
  }

  private byte[] readObject(String key) {
    try {
      return store.get(key);
    } catch (RuntimeException e) {
      log.error("event=workflow.guide.storage_failed errorType={}", e.getClass().getSimpleName());
      throw WorkflowQueryException.storageUnavailable();
    }
  }

  private Guide get(UUID version) {
    return java.util.Objects.requireNonNull(find(version));
  }

  private Guide find(UUID version) {
    return jdbc.sql(
            """
        SELECT content, model, generated_at, updated_at, author_edited, generation_used
        FROM workflow_hub.workflow_version_guides WHERE version_id = :id
        """)
        .param("id", version)
        .query(
            (rs, n) ->
                new Guide(
                    rs.getString("content"),
                    rs.getString("model"),
                    rs.getObject("generated_at", OffsetDateTime.class),
                    rs.getObject("updated_at", OffsetDateTime.class),
                    rs.getBoolean("author_edited"),
                    rs.getBoolean("generation_used")))
        .optional()
        .orElse(null);
  }

  private static UUID parse(String value) {
    try {
      return UUID.fromString(value);
    } catch (RuntimeException e) {
      throw WorkflowQueryException.versionNotFound();
    }
  }

  private static GuideException busy() {
    return error(HttpStatus.CONFLICT, "GUIDE_BUSY", "Guide operation is in progress");
  }

  private static GuideException error(HttpStatus status, String code, String message) {
    return new GuideException(status, code, message);
  }

  private record Version(UUID id, String objectKey, boolean downloadEnabled, String sha256) {}

  private record Scan(
      UUID id,
      String status,
      String sha256,
      String reportKey,
      Integer findings,
      Integer highRisk,
      Integer gaps) {}

  @io.swagger.v3.oas.annotations.media.Schema(name = "OwnerWorkflowGuide")
  public record Guide(
      String content,
      String model,
      OffsetDateTime generatedAt,
      OffsetDateTime updatedAt,
      boolean authorEdited,
      boolean generationUsed) {}
}
