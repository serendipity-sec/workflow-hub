package dev.workflowhub.workflow.service;

import dev.workflowhub.analysis.service.PublicationScanReader;
import dev.workflowhub.analysis.service.PublicationScanReader.Evidence;
import io.swagger.v3.oas.annotations.media.Schema;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@Service
public class WorkflowPublicationService {
  private static final Logger log = LoggerFactory.getLogger(WorkflowPublicationService.class);
  private static final String POLICY_VERSION = "1.0.0";
  private static final int AUTHOR_NAME_MAX_LENGTH = 80;
  private static final int SOURCE_URL_MAX_LENGTH = 2048;
  private static final int REDISTRIBUTION_NOTE_MAX_LENGTH = 1000;
  private static final Set<String> REDISTRIBUTION_TYPES =
      Set.of("MIT", "CC_BY_4_0", "PERSONAL_USE_ONLY", "CUSTOM");
  private static final Set<String> REVIEW_ITEMS =
      Set.of(
          "noSecrets", "noDirectAuthHeaders", "noPinData", "noPersonalData", "noInternalAddresses");

  private final JdbcClient jdbc;
  private final PublicationScanReader scans;
  private final JsonMapper mapper;

  public WorkflowPublicationService(
      JdbcClient jdbc, PublicationScanReader scans, JsonMapper mapper) {
    this.jdbc = jdbc;
    this.scans = scans;
    this.mapper = mapper;
  }

  @Transactional
  public PublicationResult publish(
      String owner, String workflowId, String versionId, PublishRequest request) {
    UUID workflow =
        WorkflowQueryService.parseId(workflowId, WorkflowQueryException::versionNotFound);
    UUID version = WorkflowQueryService.parseId(versionId, WorkflowQueryException::versionNotFound);
    var target = lockOwnedVersion(owner, workflow, version);
    var reviewScope = mapper.createObjectNode();
    for (String item : REVIEW_ITEMS) {
      JsonNode confirmation =
          request == null || request.sensitiveDataReview() == null
              ? null
              : request.sensitiveDataReview().get(item);
      if (confirmation == null || !confirmation.isBoolean() || !confirmation.asBoolean()) {
        throw new WorkflowPublicationException(
            HttpStatus.UNPROCESSABLE_CONTENT,
            "SENSITIVE_REVIEW_REQUIRED",
            "Confirm every sensitive data review item for the selected version");
      }
      reviewScope.put(item, true);
    }
    validateLength(request.authorDisplayName(), "authorDisplayName", AUTHOR_NAME_MAX_LENGTH);
    validateLength(request.sourceUrl(), "sourceUrl", SOURCE_URL_MAX_LENGTH);
    validateLength(
        request.redistributionNote(), "redistributionNote", REDISTRIBUTION_NOTE_MAX_LENGTH);
    String redistributionType = clean(request.redistributionType());
    String note = cleanPublicText(request.redistributionNote());
    String displayName = cleanPublicText(request.authorDisplayName());
    if (redistributionType == null
        || !REDISTRIBUTION_TYPES.contains(redistributionType)
        || ("CUSTOM".equals(redistributionType) && note == null)) {
      throw new WorkflowPublicationException(
          HttpStatus.UNPROCESSABLE_CONTENT,
          "INVALID_REDISTRIBUTION_POLICY",
          "Choose a supported redistribution condition and describe any custom condition");
    }
    String sourceUrl = clean(request.sourceUrl());
    if (sourceUrl != null) {
      requireWebUrl(sourceUrl);
    }
    if ("published".equals(target.status())) {
      // A retry keeps the existing publication. Changing its metadata requires withdraw and
      // publish.
      log.info(
          "event=workflow.publication.already_published workflowId={} versionId={}",
          workflow,
          version);
      return new PublicationResult(workflow, version, "published");
    }
    Evidence scan = scans.latest(version).orElseThrow(WorkflowPublicationService::scanNotCompleted);
    String decision = evaluateAndLogPolicy(workflow, version, target.sha256(), scan);

    if (displayName == null) {
      displayName = "사용자-" + UUID.randomUUID().toString().substring(0, 6);
    }

    var summary = mapper.createObjectNode();
    summary.put("analysisCoverage", scan.analysisCoverage());
    summary.put("freshnessAtPublication", scan.freshness());
    summary.put("finishedAt", scan.finishedAt().toInstant().toString());
    summary
        .putObject("versions")
        .put("engineVersion", scan.engineVersion())
        .put("rulesVersion", scan.rulesVersion())
        .put("adapterVersion", scan.adapterVersion());
    boolean warning = "review".equals(decision);
    summary
        .putObject("policy")
        .put("policyVersion", POLICY_VERSION)
        .put("decision", decision)
        .put("warning", warning);
    summary.put("headline", warning ? "위험 후보와 분석 범위를 확인하세요" : "지원 범위의 정적 검사 결과를 확인하세요");
    summary.put("findingCount", scan.findingCount().intValue());
    summary.put("highRiskFindingCount", scan.highRiskFindingCount().intValue());
    summary.put("analysisGapCount", scan.analysisGapCount().intValue());

    jdbc.sql(
            """
            INSERT INTO workflow_hub.workflow_version_publications (
                workflow_version_id, published_at, author_display_name, source_url,
                redistribution_type, redistribution_note, policy_version, policy_decision,
                scan_run_id, content_sha256, scan_summary, review_owner_id, review_scope,
                review_result, reviewed_at)
            VALUES (
                :versionId, statement_timestamp(), :displayName, :sourceUrl,
                :redistributionType, :note, :policyVersion, :decision,
                :scanRunId, :sha256, CAST(:summary AS jsonb), :owner, CAST(:reviewScope AS jsonb),
                'confirmed', statement_timestamp())
            """)
        .param("versionId", version)
        .param("displayName", displayName)
        .param("sourceUrl", sourceUrl)
        .param("redistributionType", redistributionType)
        .param("note", note)
        .param("policyVersion", POLICY_VERSION)
        .param("decision", decision)
        .param("scanRunId", scan.scanRunId())
        .param("sha256", target.sha256())
        .param("summary", summary.toString())
        .param("owner", owner)
        .param("reviewScope", reviewScope.toString())
        .update();
    setStatus(version, "published");
    return new PublicationResult(workflow, version, "published");
  }

  @Transactional
  public PublicationResult withdraw(String owner, String workflowId, String versionId) {
    UUID workflow =
        WorkflowQueryService.parseId(workflowId, WorkflowQueryException::versionNotFound);
    UUID version = WorkflowQueryService.parseId(versionId, WorkflowQueryException::versionNotFound);
    var target = lockOwnedVersion(owner, workflow, version);
    if (!"published".equals(target.status())) {
      // A version that was never published stays private; a repeated withdrawal is a no-op.
      return new PublicationResult(workflow, version, target.status());
    }
    jdbc.sql(
            """
            UPDATE workflow_hub.workflow_version_publications
            SET withdrawn_at = statement_timestamp()
            WHERE workflow_version_id = :versionId AND withdrawn_at IS NULL
            """)
        .param("versionId", version)
        .update();
    setStatus(version, "withdrawn");
    return new PublicationResult(workflow, version, "withdrawn");
  }

  private Version lockOwnedVersion(String owner, UUID workflow, UUID version) {
    // Manual scan creation, version registration, deletion and restoration use this lock.
    jdbc.sql(
            """
            SELECT id FROM workflow_hub.workflows
            WHERE id = :workflowId AND owner_id = :owner AND deleted_at IS NULL
            FOR UPDATE
            """)
        .param("workflowId", workflow)
        .param("owner", owner)
        .query(UUID.class)
        .optional()
        .orElseThrow(WorkflowQueryException::versionNotFound);
    return jdbc.sql(
            """
            SELECT publication_status, content_sha256
            FROM workflow_hub.workflow_versions
            WHERE id = :versionId AND workflow_id = :workflowId AND deleted_at IS NULL
            """)
        .param("versionId", version)
        .param("workflowId", workflow)
        .query(
            (rs, index) ->
                new Version(rs.getString("publication_status"), rs.getString("content_sha256")))
        .optional()
        .orElseThrow(WorkflowQueryException::versionNotFound);
  }

  private void setStatus(UUID version, String status) {
    jdbc.sql(
            "UPDATE workflow_hub.workflow_versions SET publication_status = :status WHERE id = :id")
        .param("status", status)
        .param("id", version)
        .update();
  }

  private static String evaluateAndLogPolicy(
      UUID workflow, UUID version, String sha256, Evidence scan) {
    try {
      String decision = evaluatePolicy(workflow, version, sha256, scan);
      log.info(
          "event=workflow.publication.policy_evaluated workflowId={} versionId={} scanRunId={} policyVersion={} decision={} coverage={}",
          workflow,
          version,
          scan.scanRunId(),
          POLICY_VERSION,
          decision,
          scan.analysisCoverage());
      return decision;
    } catch (WorkflowPublicationException error) {
      log.info(
          "event=workflow.publication.policy_rejected workflowId={} versionId={} scanRunId={} policyVersion={} code={} executionStatus={} freshness={} coverage={} highRiskFindingCount={}",
          workflow,
          version,
          scan.scanRunId(),
          POLICY_VERSION,
          error.code(),
          scan.executionStatus(),
          scan.freshness(),
          scan.analysisCoverage(),
          scan.highRiskFindingCount());
      throw error;
    }
  }

  private static String evaluatePolicy(UUID workflow, UUID version, String sha256, Evidence scan) {
    if (!"completed".equals(scan.executionStatus())) {
      throw scanNotCompleted();
    }
    if (!"current".equals(scan.freshness())) {
      throw conflict("PUBLISH_SCAN_OUTDATED", "Run a new scan with the current engine and rules");
    }
    if (!workflow.equals(scan.workflowId())
        || !version.equals(scan.versionId())
        || sha256 == null
        || !sha256.equals(scan.inputSha256())) {
      throw conflict(
          "PUBLISH_VERSION_HASH_MISMATCH", "The latest scan does not match the original version");
    }
    if ("unsupported".equals(scan.analysisCoverage())
        || (scan.highRiskFindingCount() != null && scan.highRiskFindingCount() > 0)
        || "block".equals(scan.policyDecision())) {
      throw conflict("PUBLISH_POLICY_BLOCKED", "Publication policy blocks this version");
    }
    // The service evaluates its publication policy here for scans without a prior evaluation.
    boolean policyReady =
        switch (scan.policyEvaluationStatus()) {
          case "not_applicable" -> scan.policyDecision() == null;
          case "completed" ->
              "allow".equals(scan.policyDecision()) || "review".equals(scan.policyDecision());
          default -> false;
        };
    if (!policyReady
        || !scan.summaryPresent()
        || !validCount(scan.findingCount())
        || !validCount(scan.highRiskFindingCount())
        || !validCount(scan.analysisGapCount())
        || scan.finishedAt() == null
        || clean(scan.adapterVersion()) == null
        || !("checked".equals(scan.analysisCoverage())
            || "partial".equals(scan.analysisCoverage()))) {
      throw conflict(
          "PUBLISH_POLICY_NOT_COMPLETED", "Publication policy requires complete scan evidence");
    }
    return "partial".equals(scan.analysisCoverage()) || scan.findingCount() > 0
        ? "review"
        : "allow";
  }

  private static boolean validCount(Integer count) {
    return count != null && count >= 0;
  }

  private static WorkflowPublicationException scanNotCompleted() {
    return conflict("PUBLISH_SCAN_NOT_COMPLETED", "The latest scan must be completed");
  }

  private static WorkflowPublicationException conflict(String code, String message) {
    return new WorkflowPublicationException(HttpStatus.CONFLICT, code, message);
  }

  private static void validateLength(String value, String field, int maxLength) {
    if (value != null && value.codePointCount(0, value.length()) > maxLength) {
      throw new WorkflowPublicationException(
          HttpStatus.UNPROCESSABLE_CONTENT,
          "PUBLICATION_METADATA_TOO_LONG",
          "%s must be at most %d characters".formatted(field, maxLength),
          Map.of("field", field, "maxLength", maxLength));
    }
  }

  private static void requireWebUrl(String value) {
    try {
      URI uri = new URI(value);
      if (uri.getHost() != null
          && uri.getUserInfo() == null
          && ("https".equalsIgnoreCase(uri.getScheme())
              || "http".equalsIgnoreCase(uri.getScheme()))) {
        return;
      }
    } catch (URISyntaxException ignored) {
      // Invalid input is returned without exposing the supplied URL.
    }
    throw new WorkflowPublicationException(
        HttpStatus.BAD_REQUEST,
        "BAD_REQUEST",
        "sourceUrl must be an HTTP or HTTPS URL without embedded credentials");
  }

  private static String clean(String value) {
    return value == null || value.isBlank() ? null : value.strip();
  }

  private static String cleanPublicText(String value) {
    if (value != null && value.indexOf('\0') >= 0) {
      throw new WorkflowPublicationException(
          HttpStatus.BAD_REQUEST, "BAD_REQUEST", "Publication text must not contain NUL");
    }
    return clean(value);
  }

  private record Version(String status, String sha256) {}

  @Schema(requiredProperties = {"redistributionType", "sensitiveDataReview"})
  public record PublishRequest(
      @Schema(maxLength = AUTHOR_NAME_MAX_LENGTH) String authorDisplayName,
      @Schema(maxLength = SOURCE_URL_MAX_LENGTH) String sourceUrl,
      @Schema(allowableValues = {"MIT", "CC_BY_4_0", "PERSONAL_USE_ONLY", "CUSTOM"})
          String redistributionType,
      @Schema(maxLength = REDISTRIBUTION_NOTE_MAX_LENGTH) String redistributionNote,
      @Schema(implementation = SensitiveDataReview.class) JsonNode sensitiveDataReview) {}

  @Schema(
      requiredProperties = {
        "noSecrets",
        "noDirectAuthHeaders",
        "noPinData",
        "noPersonalData",
        "noInternalAddresses"
      })
  public record SensitiveDataReview(
      boolean noSecrets,
      boolean noDirectAuthHeaders,
      boolean noPinData,
      boolean noPersonalData,
      boolean noInternalAddresses) {}

  public record PublicationResult(UUID workflowId, UUID versionId, String publicationStatus) {}
}
