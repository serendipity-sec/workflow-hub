package dev.workflowhub.workflow.service;

import com.fasterxml.jackson.annotation.JsonInclude;
import dev.workflowhub.common.logging.ExceptionStackTrace;
import dev.workflowhub.workflow.service.WorkflowQueryService.DownloadedVersion;
import dev.workflowhub.workflow.storage.WorkflowObjectStore;
import java.nio.charset.StandardCharsets;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import tools.jackson.databind.json.JsonMapper;

@Service
public class PublicWorkflowQueryService {
  private static final Logger log = LoggerFactory.getLogger(PublicWorkflowQueryService.class);
  private static final String NOTICE = "정적 검사 결과는 지원 범위 내 확인 근거이며 실제 실행 환경의 안전성을 보증하지 않습니다.";
  private static final String FROM_PUBLISHED_VERSIONS =
      """
      FROM workflow_hub.workflow_versions v
      JOIN workflow_hub.workflow_version_publications p
        ON p.workflow_version_id = v.id AND p.withdrawn_at IS NULL
      WHERE v.workflow_id = w.id AND v.deleted_at IS NULL
        AND v.publication_status = 'published'
      """;
  private static final String LIST =
      """
      SELECT w.id AS workflow_id, w.title, w.created_at AS workflow_created_at,
             latest.version_id, latest.version_label, latest.version_created_at, latest.published_at
      FROM (
          SELECT DISTINCT ON (v.workflow_id)
                 v.workflow_id, v.id AS version_id, v.version AS version_label,
                 v.created_at AS version_created_at, p.published_at
          FROM workflow_hub.workflow_version_publications p
          JOIN workflow_hub.workflow_versions v ON v.id = p.workflow_version_id
          WHERE p.withdrawn_at IS NULL AND v.deleted_at IS NULL AND v.publication_status = 'published'
          ORDER BY v.workflow_id, v.created_at DESC, v.id DESC
      ) latest
      JOIN workflow_hub.workflows w ON w.id = latest.workflow_id
      WHERE w.deleted_at IS NULL
      """;
  private static final String DETAIL =
      """
      SELECT w.title, w.created_at AS workflow_created_at, published.*,
             g.content AS guide_content, g.generated_at AS guide_generated_at,
             g.author_edited AS guide_author_edited
      FROM workflow_hub.workflows w
      JOIN LATERAL (
          SELECT v.id AS version_id, v.version AS version_label, v.created_at AS version_created_at,
                 p.published_at, p.content_sha256, v.size_bytes, p.author_display_name,
                 p.source_url, p.redistribution_type, p.redistribution_note, p.scan_summary,
                 row_number() OVER (ORDER BY v.created_at DESC, v.id DESC) AS version_rank
          %s
      ) published ON TRUE
      LEFT JOIN workflow_hub.workflow_version_guides g
        ON g.version_id = published.version_id
       AND (published.version_id = CAST(:selectedVersionId AS uuid)
         OR (CAST(:selectedVersionId AS uuid) IS NULL AND published.version_rank = 1))
      WHERE w.id = :workflowId AND w.deleted_at IS NULL
      ORDER BY published.version_created_at DESC, published.version_id DESC
      """
          .formatted(FROM_PUBLISHED_VERSIONS);
  private static final String DOWNLOAD =
      """
      SELECT w.title, published.*
      FROM workflow_hub.workflows w
      JOIN LATERAL (
          SELECT v.version AS version_label, v.s3_object_key, v.content_sha256, p.content_sha256 AS publication_sha256
          %s
            AND v.id = :versionId
      ) published ON TRUE
      WHERE w.id = :workflowId AND w.deleted_at IS NULL
      """
          .formatted(FROM_PUBLISHED_VERSIONS);

  private final JdbcClient jdbc;
  private final WorkflowObjectStore store;
  private final JsonMapper mapper;

  public PublicWorkflowQueryService(JdbcClient jdbc, WorkflowObjectStore store, JsonMapper mapper) {
    this.jdbc = jdbc;
    this.store = store;
    this.mapper = mapper;
  }

  public Page list(String sortParam, Integer limit, String cursorParam) {
    long startedAt = System.nanoTime();
    Sort sort = Sort.parse(sortParam);
    Cursor cursor = Cursor.decode(sort, cursorParam);
    int pageLimit = WorkflowQueryService.validateLimit(limit);

    String condition =
        cursor == null
            ? ""
            : " AND (%s, w.id) %s (:cursorValue, :cursorId)"
                .formatted(sort.column, sort == Sort.NAME ? ">" : "<");
    String direction = sort == Sort.NAME ? "ASC" : "DESC";
    var query =
        jdbc.sql(
                LIST
                    + condition
                    + " ORDER BY %s %s, w.id %s LIMIT :fetchLimit"
                        .formatted(sort.column, direction, direction))
            .param("fetchLimit", pageLimit + 1);
    if (cursor != null) {
      query.param("cursorValue", cursor.value).param("cursorId", cursor.id);
    }
    List<Item> rows =
        query
            .query(
                (rs, row) ->
                    new Item(
                        rs.getObject("workflow_id", UUID.class),
                        rs.getString("title"),
                        instant(rs, "workflow_created_at"),
                        versionSummary(rs)))
            .list();
    String nextCursor =
        rows.size() > pageLimit ? Cursor.encode(sort, rows.get(pageLimit - 1)) : null;
    log.debug(
        "event=workflow.public.list.read sort={} limit={} count={} hasNext={} durationMs={}",
        sort.parameter,
        pageLimit,
        Math.min(rows.size(), pageLimit),
        nextCursor != null,
        elapsedMillis(startedAt));
    return new Page(rows.stream().limit(pageLimit).toList(), nextCursor);
  }

  public Detail detail(String workflowId, String versionId) {
    long startedAt = System.nanoTime();
    UUID workflow = parseId(workflowId);
    UUID selected = versionId == null ? null : parseId(versionId);
    List<DetailRow> rows =
        jdbc.sql(DETAIL)
            .param("workflowId", workflow)
            .param("selectedVersionId", selected)
            .query(
                (rs, row) -> {
                  VersionSummary version = versionSummary(rs);
                  VersionDetail detail =
                      (selected == null ? row == 0 : selected.equals(version.versionId()))
                          ? versionDetail(rs, version)
                          : null;
                  return new DetailRow(
                      rs.getString("title"), instant(rs, "workflow_created_at"), version, detail);
                })
            .list();
    DetailRow selectedRow =
        rows.stream()
            .filter(row -> row.detail() != null)
            .findFirst()
            .orElseThrow(
                () -> {
                  log.debug(
                      "event=workflow.public.detail.miss workflowId={} versionId={} durationMs={}",
                      workflow,
                      selected,
                      elapsedMillis(startedAt));
                  return WorkflowQueryException.publicWorkflowVersionNotFound();
                });
    log.debug(
        "event=workflow.public.detail.read workflowId={} versionId={} count={} durationMs={}",
        workflow,
        selectedRow.version().versionId(),
        rows.size(),
        elapsedMillis(startedAt));
    return new Detail(
        workflow,
        selectedRow.title(),
        selectedRow.createdAt(),
        rows.stream().map(DetailRow::version).toList(),
        selectedRow.detail());
  }

  public DownloadedVersion download(String workflowId, String versionId) {
    long startedAt = System.nanoTime();
    UUID workflow = parseId(workflowId);
    UUID version = parseId(versionId);
    DownloadMetadata metadata =
        jdbc.sql(DOWNLOAD)
            .param("workflowId", workflow)
            .param("versionId", version)
            .query(
                (rs, row) ->
                    new DownloadMetadata(
                        rs.getString("title"),
                        rs.getString("version_label"),
                        rs.getString("s3_object_key"),
                        rs.getString("content_sha256"),
                        rs.getString("publication_sha256")))
            .optional()
            .orElseThrow(
                () -> {
                  log.debug(
                      "event=workflow.public.download.miss workflowId={} versionId={} durationMs={}",
                      workflow,
                      version,
                      elapsedMillis(startedAt));
                  return WorkflowQueryException.publicWorkflowVersionNotFound();
                });

    byte[] content;
    try {
      content = store.get(metadata.objectKey());
    } catch (RuntimeException e) {
      log.error(
          "event=workflow.public.download.storage_failed workflowId={} versionId={} errorType={} causeType={} durationMs={}",
          workflow,
          version,
          e.getClass().getSimpleName(),
          e.getCause() == null ? "none" : e.getCause().getClass().getSimpleName(),
          elapsedMillis(startedAt),
          ExceptionStackTrace.sanitized(e));
      throw WorkflowQueryException.storageUnavailable();
    }
    String actual = WorkflowFileIdentity.of(content).sha256();
    if (!actual.equals(metadata.contentSha256()) || !actual.equals(metadata.publicationSha256())) {
      log.error(
          "event=workflow.public.download.hash_mismatch workflowId={} versionId={} durationMs={}",
          workflow,
          version,
          elapsedMillis(startedAt));
      throw WorkflowQueryException.storageUnavailable();
    }
    log.debug(
        "event=workflow.public.download.read workflowId={} versionId={} size={} durationMs={}",
        workflow,
        version,
        content.length,
        elapsedMillis(startedAt));
    return new DownloadedVersion(metadata.title(), metadata.versionLabel(), content);
  }

  private static long elapsedMillis(long startedAt) {
    return (System.nanoTime() - startedAt) / 1_000_000;
  }

  private VersionDetail versionDetail(ResultSet rs, VersionSummary version) throws SQLException {
    String type = rs.getString("redistribution_type");
    String summary =
        switch (type) {
          case "MIT" -> "MIT 라이선스의 사용·수정·재배포 조건을 확인하세요.";
          case "CC_BY_4_0" -> "CC BY 4.0 라이선스의 출처 표기 등 사용·재배포 조건을 확인하세요.";
          case "PERSONAL_USE_ONLY" -> "개인 용도로만 사용할 수 있습니다.";
          case "CUSTOM" -> "작성자가 지정한 사용·재배포 조건을 확인하세요.";
          default -> throw new IllegalStateException("Unknown redistribution type");
        };
    return new VersionDetail(
        version.versionId(),
        version.versionLabel(),
        version.createdAt(),
        version.publishedAt(),
        rs.getString("content_sha256"),
        rs.getLong("size_bytes"),
        rs.getString("author_display_name"),
        rs.getString("source_url"),
        new Redistribution(type, rs.getString("redistribution_note"), summary),
        NOTICE,
        mapper.readValue(rs.getString("scan_summary"), ScanSummary.class),
        rs.getString("guide_content") == null
            ? null
            : new Guide(
                rs.getString("guide_content"),
                rs.getObject("guide_generated_at") != null,
                rs.getBoolean("guide_author_edited")));
  }

  private static VersionSummary versionSummary(ResultSet rs) throws SQLException {
    return new VersionSummary(
        rs.getObject("version_id", UUID.class),
        rs.getString("version_label"),
        instant(rs, "version_created_at"),
        instant(rs, "published_at"));
  }

  private static Instant instant(ResultSet rs, String column) throws SQLException {
    return rs.getObject(column, OffsetDateTime.class).toInstant();
  }

  private static UUID parseId(String id) {
    return WorkflowQueryService.parseId(id, WorkflowQueryException::publicWorkflowVersionNotFound);
  }

  enum Sort {
    NAME("name", "w.title"),
    CREATED_AT("createdAt", "w.created_at"),
    UPDATED_AT("updatedAt", "latest.version_created_at");

    final String parameter;
    final String column;

    Sort(String parameter, String column) {
      this.parameter = parameter;
      this.column = column;
    }

    static Sort parse(String value) {
      return switch (value) {
        case "name" -> NAME;
        case "createdAt" -> CREATED_AT;
        case "updatedAt" -> UPDATED_AT;
        default -> throw WorkflowQueryException.invalidPublicSort();
      };
    }
  }

  record Cursor(Object value, UUID id) {
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    static String encode(Sort sort, Item item) {
      String payload =
          switch (sort) {
            case NAME ->
                ENCODER.encodeToString(
                    (item.workflowId() + ":" + item.title()).getBytes(StandardCharsets.UTF_8));
            case CREATED_AT -> new WorkflowCursor(item.createdAt(), item.workflowId()).encode();
            case UPDATED_AT ->
                new WorkflowCursor(item.latestPublishedVersion().createdAt(), item.workflowId())
                    .encode();
          };
      return sort.parameter + "." + payload;
    }

    static Cursor decode(Sort sort, String token) {
      if (token == null) {
        return null;
      }
      String prefix = sort.parameter + ".";
      if (!token.startsWith(prefix)) {
        throw WorkflowQueryException.invalidCursor();
      }
      String payload = token.substring(prefix.length());
      if (sort != Sort.NAME) {
        WorkflowCursor cursor = WorkflowCursor.decode(payload);
        return new Cursor(
            OffsetDateTime.ofInstant(cursor.createdAt(), ZoneOffset.UTC), cursor.id());
      }
      // 제목은 최대 200 코드 포인트이고 UTF-8에서 코드 포인트마다 최대 4바이트를 쓴다.
      if (payload.length() > ((37 + 200 * 4) * 8 + 5) / 6) {
        throw WorkflowQueryException.invalidCursor();
      }
      String decoded;
      try {
        decoded = new String(DECODER.decode(payload), StandardCharsets.UTF_8);
      } catch (IllegalArgumentException e) {
        throw WorkflowQueryException.invalidCursor();
      }
      if (decoded.length() < 37
          || decoded.charAt(36) != ':'
          || decoded.indexOf(0) >= 0
          || decoded.codePointCount(37, decoded.length()) > 200
          || !ENCODER.encodeToString(decoded.getBytes(StandardCharsets.UTF_8)).equals(payload)) {
        throw WorkflowQueryException.invalidCursor();
      }
      UUID id =
          WorkflowQueryService.parseId(
              decoded.substring(0, 36), WorkflowQueryException::invalidCursor);
      return new Cursor(decoded.substring(37), id);
    }
  }

  public record Page(
      List<Item> items, @JsonInclude(JsonInclude.Include.ALWAYS) String nextCursor) {}

  public record Item(
      UUID workflowId, String title, Instant createdAt, VersionSummary latestPublishedVersion) {}

  public record Detail(
      UUID workflowId,
      String title,
      Instant createdAt,
      List<VersionSummary> publishedVersions,
      VersionDetail version) {}

  public record VersionSummary(
      UUID versionId, String versionLabel, Instant createdAt, Instant publishedAt) {}

  public record VersionDetail(
      UUID versionId,
      String versionLabel,
      Instant createdAt,
      Instant publishedAt,
      String sha256,
      long sizeBytes,
      String authorDisplayName,
      @JsonInclude(JsonInclude.Include.ALWAYS) String sourceUrl,
      Redistribution redistribution,
      String notice,
      ScanSummary scanSummary,
      @JsonInclude(JsonInclude.Include.ALWAYS) Guide guide) {}

  @io.swagger.v3.oas.annotations.media.Schema(name = "PublicWorkflowGuide")
  public record Guide(String content, boolean aiGenerated, boolean authorEdited) {}

  public record Redistribution(
      String type, @JsonInclude(JsonInclude.Include.ALWAYS) String note, String summary) {}

  public record ScanSummary(
      String analysisCoverage,
      String freshnessAtPublication,
      Instant finishedAt,
      ScanVersions versions,
      Policy policy,
      String headline,
      int findingCount,
      int highRiskFindingCount,
      int analysisGapCount) {}

  public record ScanVersions(String engineVersion, String rulesVersion, String adapterVersion) {}

  public record Policy(String policyVersion, String decision, boolean warning) {}

  private record DetailRow(
      String title, Instant createdAt, VersionSummary version, VersionDetail detail) {}

  private record DownloadMetadata(
      String title,
      String versionLabel,
      String objectKey,
      String contentSha256,
      String publicationSha256) {}
}
