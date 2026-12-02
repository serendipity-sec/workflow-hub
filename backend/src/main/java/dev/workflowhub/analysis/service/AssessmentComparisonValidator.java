package dev.workflowhub.analysis.service;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

/**
 * 워커 compareAssessment() 출력 계약(worker/src/assessment/assessment-compare.ts의
 * assessmentComparisonSchema)을 그대로 옮긴 검증기다. 비교 자체는 계산하지 않고 형태와 불변식만 확인한다.
 *
 * <p>정수는 JSON 정수 표기여야 한다(워커는 JSON.stringify로 직렬화하므로 1.0 같은 표기를 내지 않는다). 예외 메시지에는 입력 값을 넣지 않는다.
 */
@Component
public class AssessmentComparisonValidator {

  private static final String COMPARISON_VERSION = "1.0.0";

  // assessmentLimits: depth 3, children 8. files 상한은 2 * (children + 1)
  private static final int MAX_DEPTH = 3;
  private static final int MAX_FILES = 2 * (8 + 1);
  private static final int MAX_ROWS = 4096;
  private static final int MAX_RESULT_BYTES = 2 * 1024 * 1024;

  private static final Set<String> STATUSES = Set.of("compared", "inconclusive");
  private static final Set<String> BASES =
      Set.of("same_input", "same_assessment_contract", "incompatible_or_failed");
  private static final Set<String> ENTRY_STATUSES =
      Set.of("persisting", "not_observed", "newly_observed", "inconclusive");
  private static final Set<String> CORRESPONDENCES =
      Set.of("root", "same_child_hash", "changed_child_hash", "before_only", "after_only");
  private static final Set<String> COVERAGE_STATUSES =
      Set.of("analyzed", "partial", "unsupported", "error");
  private static final Set<String> POLICY_DECISIONS =
      Set.of("allow", "review", "block", "inconclusive");
  private static final Set<String> SEVERITIES = Set.of("info", "low", "medium", "high");
  private static final Set<String> CLAIMS = Set.of("configuration", "candidate", "supported_path");

  // static-contract.ts categories
  private static final Set<String> CATEGORIES =
      Set.of(
          "secrets",
          "pii",
          "request_auth",
          "egress",
          "ssrf",
          "sql",
          "code_execution",
          "transport",
          "output",
          "dependencies");

  // supportedRules: 기본 10개 + assessmentExtensionRules(legacy 13 + previous 5 + vector 1)
  private static final Set<String> RULES =
      Set.of(
          "CONTENT_SECRET_CANDIDATE",
          "CONTENT_PII_CANDIDATE",
          "N8N_REQUEST_AUTH_SETTINGS",
          "N8N_HTTP_EGRESS",
          "N8N_HTTP_SSRF",
          "N8N_SQL_TEXT_FLOW",
          "N8N_EXECUTABLE_CONTENT",
          "N8N_TRANSPORT_SETTINGS",
          "N8N_RESPONSE_EXPOSURE",
          "N8N_DEPENDENCY_CAPABILITIES",
          "N8N_EXTENDED_OUTBOUND_DATA",
          "N8N_EXTENDED_OUTPUT_DATA",
          "N8N_ADVANCED_SQL",
          "N8N_ADVANCED_EXECUTION",
          "PRESIDIO_PII_CANDIDATES",
          "PYTHON_STATIC_CAPABILITIES",
          "PYTHON_STATIC_OUTPUT",
          "CONTEXT_PACKAGE_ADVISORIES",
          "CONTEXT_RUNTIME_EVIDENCE",
          "CONTEXT_AI_APPROVAL_BOUNDARY",
          "CONTEXT_SYNTHETIC_RECEIPTS",
          "N8N_SUBWORKFLOW_DEFINITIONS",
          "N8N_VALUE_FLOW_COVERAGE",
          "N8N_DATABASE_OPERATIONS",
          "N8N_FILE_OPERATION_PATHS",
          "N8N_MAPPED_HTTP_DESTINATION",
          "N8N_AI_CONNECTION_CONTRACTS",
          "N8N_AI_PROMPT_DATA",
          "N8N_AI_VECTOR_DATA",
          "GOOGLE_VISUALIZATION_QUERY",
          "N8N_TOOL_EFFECT_ARGUMENTS",
          "N8N_EXECUTION_EFFECT_PATHS");

  private static final Set<String> REASONS =
      Set.of(
          "invalid_before_report",
          "invalid_after_report",
          "before_assessment_failed",
          "after_assessment_failed",
          "unsupported_rule_set",
          "ambiguous_file_correspondence",
          "comparison_output_limit",
          "assessment_engine_changed",
          "assessment_contract_changed",
          "isolation_boundary_changed",
          "base_analysis_failed",
          "base_profile_changed",
          "node_inventory_unavailable",
          "evidence_context_changed",
          "policy_context_changed",
          "policy_evaluation_time_changed",
          "dependency_context_changed",
          "scanner_profile_changed",
          "native_profile_changed",
          "tool_failed",
          "child_definition_changed",
          "child_definition_missing",
          "child_definition_added",
          "child_disabled",
          "child_invalid",
          "child_analysis_limit",
          "child_cycle",
          "child_caller_unmatched",
          "rule_missing",
          "rule_profile_changed",
          "node_removed",
          "node_added",
          "node_disabled",
          "node_identity_unmatched",
          "node_identity_kind_changed",
          "node_kind_changed",
          "name_derived_identity",
          "evidence_node_removed",
          "evidence_node_added",
          "evidence_node_disabled",
          "coverage_changed",
          "scope_not_checked",
          "analysis_path_changed",
          "observation_present_both",
          "observation_details_changed",
          "observation_not_seen_in_checked_scope",
          "observation_new_in_checked_scope");

  private static final String PRESENT_BOTH = "observation_present_both";
  private static final String DETAILS_CHANGED = "observation_details_changed";
  private static final String NOT_SEEN = "observation_not_seen_in_checked_scope";
  private static final String NEW_IN_SCOPE = "observation_new_in_checked_scope";
  private static final String NAME_DERIVED = "name_derived_identity";

  private static final Set<String> PERSISTING_CODES =
      Set.of(PRESENT_BOTH, DETAILS_CHANGED, NAME_DERIVED);
  private static final Set<String> NOT_OBSERVED_CODES = Set.of(NOT_SEEN, NAME_DERIVED);
  private static final Set<String> NEWLY_OBSERVED_CODES = Set.of(NEW_IN_SCOPE, NAME_DERIVED);

  private record Observation(
      String id, String ruleId, String category, String severity, String claim, String nodeKey) {}

  private record FileRef(
      String analysisKey,
      String inputSha256,
      int depth,
      String coverageStatus,
      String policyDecision) {}

  private record FilePair(
      String key, FileRef before, FileRef after, String correspondence, List<String> codes) {}

  private record Entry(
      String filePairKey,
      Observation before,
      Observation after,
      String status,
      boolean detailsChanged,
      List<String> codes) {}

  private record Header(
      String status, String basis, String beforeSha256, String afterSha256, List<String> codes) {}

  /** 계약을 위반하면 {@link InvalidComparisonException}을 던진다. */
  public ValidatedComparison validate(JsonNode comparison) {
    // 1단계: 스키마(strictObject, 타입, enum, 길이). 2단계: refine 불변식
    JsonNode root = object(comparison, "comparison");
    requireFields(
        root,
        "comparisonVersion",
        "status",
        "basis",
        "beforeSha256",
        "afterSha256",
        "scope",
        "execution",
        "behaviorPreserved",
        "exploitBlocked",
        "securityEquivalent",
        "files",
        "rechecks",
        "newFindings",
        "counts",
        "codes");
    literal(root, "comparisonVersion", COMPARISON_VERSION);
    String status = enumValue(root.get("status"), STATUSES, "status");
    String basis = enumValue(root.get("basis"), BASES, "basis");
    String beforeSha256 = nullableHash(root.get("beforeSha256"), "beforeSha256");
    String afterSha256 = nullableHash(root.get("afterSha256"), "afterSha256");
    literal(root, "scope", "all_reported_static_findings");
    literal(root, "execution", "not_run");
    literal(root, "behaviorPreserved", "not_verified");
    literal(root, "exploitBlocked", "not_verified");
    literal(root, "securityEquivalent", "not_claimed");
    List<FilePair> files = parseFiles(root.get("files"));
    List<Entry> rechecks = parseEntries(root.get("rechecks"), "rechecks");
    List<Entry> newFindings = parseEntries(root.get("newFindings"), "newFindings");
    ValidatedComparison.Counts counts = parseCounts(root.get("counts"));
    List<String> codes = reasons(root.get("codes"), 0, "codes");

    checkInvariants(
        comparison,
        new Header(status, basis, beforeSha256, afterSha256, codes),
        files,
        rechecks,
        newFindings,
        counts);
    return new ValidatedComparison(
        COMPARISON_VERSION, status, basis, beforeSha256, afterSha256, counts, codes);
  }

  // ---------------------------------------------------------------- 스키마 단계

  private static List<FilePair> parseFiles(JsonNode node) {
    List<JsonNode> items = array(node, MAX_FILES, "files");
    List<FilePair> pairs = new ArrayList<>();
    for (JsonNode item : items) {
      requireFields(object(item, "file pair"), "key", "before", "after", "correspondence", "codes");
      pairs.add(
          new FilePair(
              hash(item.get("key"), "file pair key"),
              nullable(item.get("before"), AssessmentComparisonValidator::parseFileRef),
              nullable(item.get("after"), AssessmentComparisonValidator::parseFileRef),
              enumValue(item.get("correspondence"), CORRESPONDENCES, "correspondence"),
              reasons(item.get("codes"), 0, "file pair codes")));
    }
    return pairs;
  }

  private static FileRef parseFileRef(JsonNode node) {
    requireFields(
        object(node, "file reference"),
        "analysisKey",
        "inputSha256",
        "depth",
        "coverageStatus",
        "policyDecision");
    return new FileRef(
        hash(node.get("analysisKey"), "analysisKey"),
        hash(node.get("inputSha256"), "inputSha256"),
        integer(node.get("depth"), 0, MAX_DEPTH, "depth"),
        enumValue(node.get("coverageStatus"), COVERAGE_STATUSES, "coverageStatus"),
        enumValue(node.get("policyDecision"), POLICY_DECISIONS, "policyDecision"));
  }

  private static List<Entry> parseEntries(JsonNode node, String name) {
    List<Entry> entries = new ArrayList<>();
    for (JsonNode item : array(node, MAX_ROWS, name)) {
      requireFields(
          object(item, "comparison entry"),
          "filePairKey",
          "before",
          "after",
          "status",
          "detailsChanged",
          "codes");
      JsonNode detailsChanged = item.get("detailsChanged");
      if (!detailsChanged.isBoolean()) {
        throw invalid("detailsChanged must be a boolean");
      }
      entries.add(
          new Entry(
              hash(item.get("filePairKey"), "filePairKey"),
              nullable(item.get("before"), AssessmentComparisonValidator::parseObservation),
              nullable(item.get("after"), AssessmentComparisonValidator::parseObservation),
              enumValue(item.get("status"), ENTRY_STATUSES, "entry status"),
              detailsChanged.booleanValue(),
              reasons(item.get("codes"), 1, "entry codes")));
    }
    return entries;
  }

  private static Observation parseObservation(JsonNode node) {
    requireFields(
        object(node, "observation"), "id", "ruleId", "category", "severity", "claim", "nodeKey");
    return new Observation(
        hash(node.get("id"), "observation id"),
        enumValue(node.get("ruleId"), RULES, "ruleId"),
        enumValue(node.get("category"), CATEGORIES, "category"),
        enumValue(node.get("severity"), SEVERITIES, "severity"),
        enumValue(node.get("claim"), CLAIMS, "claim"),
        nullableHash(node.get("nodeKey"), "nodeKey"));
  }

  private static ValidatedComparison.Counts parseCounts(JsonNode node) {
    requireFields(
        object(node, "counts"),
        "beforeFindings",
        "afterFindings",
        "persisting",
        "notObserved",
        "newlyObserved",
        "inconclusive");
    return new ValidatedComparison.Counts(
        count(node, "beforeFindings"),
        count(node, "afterFindings"),
        count(node, "persisting"),
        count(node, "notObserved"),
        count(node, "newlyObserved"),
        count(node, "inconclusive"));
  }

  // ---------------------------------------------------------------- refine 불변식

  private static void checkInvariants(
      JsonNode comparison,
      Header header,
      List<FilePair> files,
      List<Entry> rechecks,
      List<Entry> newFindings,
      ValidatedComparison.Counts counts) {
    List<Entry> entries = new ArrayList<>(rechecks);
    entries.addAll(newFindings);
    Map<String, FilePair> pairs = new HashMap<>();
    for (FilePair pair : files) {
      if (pairs.putIfAbsent(pair.key(), pair) != null) {
        throw invalid("duplicate file pair key");
      }
    }
    if (entries.size() > MAX_ROWS) {
      throw invalid("too many comparison entries");
    }
    // 워커는 파싱된 결과를 compact JSON으로 직렬화한 UTF-8 바이트 수를 잰다
    if (comparison.toString().getBytes(StandardCharsets.UTF_8).length > MAX_RESULT_BYTES) {
      throw invalid("comparison exceeds the result size limit");
    }
    requireUnique(header.codes(), "duplicate comparison codes");
    checkEntryPlacement(rechecks, newFindings);

    for (FilePair pair : files) {
      checkFilePair(pair, header);
    }
    checkEntries(entries, pairs);
    checkCounts(entries, counts);
    checkBasisAndStatus(header, files, entries);
  }

  private static void checkEntryPlacement(List<Entry> rechecks, List<Entry> newFindings) {
    for (Entry item : rechecks) {
      if (item.before() == null || "newly_observed".equals(item.status())) {
        throw invalid("rechecks entry must have a before observation and not be newly_observed");
      }
    }
    for (Entry item : newFindings) {
      if (item.before() != null
          || item.after() == null
          || !("newly_observed".equals(item.status()) || "inconclusive".equals(item.status()))) {
        throw invalid("newFindings entry must be after-only and newly_observed or inconclusive");
      }
    }
  }

  private static void checkFilePair(FilePair pair, Header header) {
    FileRef before = pair.before();
    FileRef after = pair.after();
    if (before == null && after == null) {
      throw invalid("file pair has neither side");
    }
    requireUnique(pair.codes(), "duplicate file pair codes");
    // 깊이 0 파일은 보고서 전체의 입력 해시와 묶인다
    if (before != null
        && before.depth() == 0
        && !before.inputSha256().equals(header.beforeSha256())) {
      throw invalid("root before hash does not match beforeSha256");
    }
    if (after != null && after.depth() == 0 && !after.inputSha256().equals(header.afterSha256())) {
      throw invalid("root after hash does not match afterSha256");
    }
    switch (pair.correspondence()) {
      case "before_only" -> {
        if (before == null || after != null) {
          throw invalid("before_only pair must have only the before side");
        }
      }
      case "after_only" -> {
        if (after == null || before != null) {
          throw invalid("after_only pair must have only the after side");
        }
      }
      default -> checkMatchedPair(pair);
    }
  }

  // root / same_child_hash / changed_child_hash
  private static void checkMatchedPair(FilePair pair) {
    FileRef before = pair.before();
    FileRef after = pair.after();
    if (before == null || after == null) {
      throw invalid("matched file pair must have both sides");
    }
    boolean root = "root".equals(pair.correspondence());
    if (root && (before.depth() != 0 || after.depth() != 0)) {
      throw invalid("root pair must be at depth 0");
    }
    if (!root && (before.depth() == 0 || before.depth() != after.depth())) {
      throw invalid("child pair depth mismatch");
    }
    boolean sameHash = before.inputSha256().equals(after.inputSha256());
    if ("same_child_hash".equals(pair.correspondence()) && !sameHash) {
      throw invalid("same_child_hash pair has different hashes");
    }
    if ("changed_child_hash".equals(pair.correspondence()) && sameHash) {
      throw invalid("changed_child_hash pair has identical hashes");
    }
  }

  private static void checkEntries(List<Entry> entries, Map<String, FilePair> pairs) {
    Set<List<String>> beforeKeys = new HashSet<>();
    Set<List<String>> afterKeys = new HashSet<>();
    for (Entry entry : entries) {
      FilePair pair = pairs.get(entry.filePairKey());
      if (pair == null) {
        throw invalid("entry references an unknown file pair");
      }
      if (entry.before() == null && entry.after() == null) {
        throw invalid("entry has neither observation");
      }
      requireUnique(entry.codes(), "duplicate entry codes");
      // 같은 파일 쌍·규칙·관찰 ID는 한쪽에서 한 번만 나온다
      checkObservationSide(entry, entry.before(), pair.before(), beforeKeys);
      checkObservationSide(entry, entry.after(), pair.after(), afterKeys);
      checkEntryStatus(entry, pair);
    }
  }

  private static void checkObservationSide(
      Entry entry, Observation observation, FileRef side, Set<List<String>> seen) {
    if (observation == null) {
      return;
    }
    List<String> key = List.of(entry.filePairKey(), observation.ruleId(), observation.id());
    if (side == null || !seen.add(key)) {
      throw invalid("observation is missing its file side or duplicated");
    }
  }

  private static void checkEntryStatus(Entry entry, FilePair pair) {
    Observation before = entry.before();
    Observation after = entry.after();
    List<String> codes = entry.codes();
    if (entry.detailsChanged() && (before == null || after == null)) {
      throw invalid("detailsChanged requires both observations");
    }
    if (entry.detailsChanged() != codes.contains(DETAILS_CHANGED)) {
      throw invalid("detailsChanged does not match observation_details_changed code");
    }
    switch (entry.status()) {
      case "persisting" -> {
        if (before == null
            || after == null
            || !before.id().equals(after.id())
            || !before.ruleId().equals(after.ruleId())
            || !before.category().equals(after.category())
            || !Objects.equals(before.nodeKey(), after.nodeKey())
            || !codes.contains(PRESENT_BOTH)) {
          throw invalid("persisting entry is inconsistent");
        }
        requireOnly(codes, PERSISTING_CODES);
      }
      case "not_observed" -> {
        if (before == null || after != null || !codes.contains(NOT_SEEN)) {
          throw invalid("not_observed entry is inconsistent");
        }
        requireOnly(codes, NOT_OBSERVED_CODES);
      }
      case "newly_observed" -> {
        if (before != null || after == null || !codes.contains(NEW_IN_SCOPE)) {
          throw invalid("newly_observed entry is inconsistent");
        }
        requireOnly(codes, NEWLY_OBSERVED_CODES);
      }
      default -> {
        if (codes.contains(NOT_SEEN) || codes.contains(NEW_IN_SCOPE)) {
          throw invalid("inconclusive entry carries a conclusive code");
        }
      }
    }
    if (!"inconclusive".equals(entry.status()) && !pair.codes().isEmpty()) {
      throw invalid("conclusive entry on a file pair with analysis-gap codes");
    }
  }

  private static void checkCounts(List<Entry> entries, ValidatedComparison.Counts counts) {
    ValidatedComparison.Counts expected =
        new ValidatedComparison.Counts(
            (int) entries.stream().filter(e -> e.before() != null).count(),
            (int) entries.stream().filter(e -> e.after() != null).count(),
            countStatus(entries, "persisting"),
            countStatus(entries, "not_observed"),
            countStatus(entries, "newly_observed"),
            countStatus(entries, "inconclusive"));
    if (!expected.equals(counts)) {
      throw invalid("counts do not match the entries");
    }
  }

  private static int countStatus(List<Entry> entries, String status) {
    return (int) entries.stream().filter(e -> e.status().equals(status)).count();
  }

  private static void checkBasisAndStatus(
      Header header, List<FilePair> files, List<Entry> entries) {
    boolean anyInconclusive = entries.stream().anyMatch(e -> "inconclusive".equals(e.status()));
    if ("incompatible_or_failed".equals(header.basis())) {
      if (!"inconclusive".equals(header.status())
          || !entries.stream().allMatch(e -> "inconclusive".equals(e.status()))
          || header.codes().isEmpty()) {
        throw invalid("incompatible_or_failed comparison must be inconclusive with codes");
      }
      return;
    }
    if (header.beforeSha256() == null || header.afterSha256() == null) {
      throw invalid("compatible comparison requires both hashes");
    }
    if (files.isEmpty()) {
      throw invalid("compatible comparison requires files");
    }
    String expectedBasis =
        header.beforeSha256().equals(header.afterSha256())
            ? "same_input"
            : "same_assessment_contract";
    if (!expectedBasis.equals(header.basis())) {
      throw invalid("basis does not match the input hashes");
    }
    boolean fileGap = files.stream().anyMatch(pair -> !pair.codes().isEmpty());
    String expectedStatus = anyInconclusive || fileGap ? "inconclusive" : "compared";
    if (!expectedStatus.equals(header.status())) {
      throw invalid("status does not match the entries and file codes");
    }
  }

  // ---------------------------------------------------------------- 원시 값 헬퍼

  private static InvalidComparisonException invalid(String reason) {
    return new InvalidComparisonException(reason);
  }

  private static JsonNode object(JsonNode node, String what) {
    if (node == null || !node.isObject()) {
      throw invalid(what + " must be a JSON object");
    }
    return node;
  }

  // strictObject: 필수 필드가 모두 있고 그 밖의 필드는 없어야 한다. null 허용 필드도 키는 있어야 한다.
  private static void requireFields(JsonNode node, String... fields) {
    if (node.size() != fields.length) {
      throw invalid("unexpected or missing fields");
    }
    for (String field : fields) {
      if (!node.has(field)) {
        throw invalid("unexpected or missing fields");
      }
    }
  }

  private static List<JsonNode> array(JsonNode node, int max, String name) {
    if (node == null || !node.isArray()) {
      throw invalid(name + " must be an array");
    }
    if (node.size() > max) {
      throw invalid(name + " has too many items");
    }
    List<JsonNode> items = new ArrayList<>(node.size());
    node.forEach(items::add);
    return items;
  }

  private static List<String> reasons(JsonNode node, int min, String name) {
    List<JsonNode> items = array(node, REASONS.size(), name);
    if (items.size() < min) {
      throw invalid(name + " must not be empty");
    }
    List<String> codes = new ArrayList<>(items.size());
    for (JsonNode item : items) {
      codes.add(enumValue(item, REASONS, name));
    }
    return codes;
  }

  private static String enumValue(JsonNode node, Set<String> allowed, String name) {
    if (node == null || !node.isString() || !allowed.contains(node.stringValue())) {
      throw invalid(name + " is not an allowed value");
    }
    return node.stringValue();
  }

  private static void literal(JsonNode parent, String field, String expected) {
    JsonNode node = parent.get(field);
    if (node == null || !node.isString() || !expected.equals(node.stringValue())) {
      throw invalid(field + " has an unsupported value");
    }
  }

  private static String hash(JsonNode node, String name) {
    if (node == null || !node.isString() || !isHash(node.stringValue())) {
      throw invalid(name + " must be a lowercase SHA-256 hex string");
    }
    return node.stringValue();
  }

  private static String nullableHash(JsonNode node, String name) {
    return node != null && node.isNull() ? null : hash(node, name);
  }

  // 정규식 ^[a-f0-9]{64}$ 와 같다. 끝 개행도 허용하지 않는다
  private static boolean isHash(String value) {
    if (value.length() != 64) {
      return false;
    }
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
        return false;
      }
    }
    return true;
  }

  private static <T> T nullable(JsonNode node, java.util.function.Function<JsonNode, T> parser) {
    return node.isNull() ? null : parser.apply(node);
  }

  private static int integer(JsonNode node, int min, int max, String name) {
    if (node == null || !node.isIntegralNumber() || !node.canConvertToLong()) {
      throw invalid(name + " must be an integer");
    }
    long value = node.longValue();
    if (value < min || value > max) {
      throw invalid(name + " is out of range");
    }
    return (int) value;
  }

  private static int count(JsonNode counts, String field) {
    return integer(counts.get(field), 0, MAX_ROWS, "counts." + field);
  }

  private static void requireUnique(List<String> codes, String message) {
    if (new HashSet<>(codes).size() != codes.size()) {
      throw invalid(message);
    }
  }

  private static void requireOnly(List<String> codes, Set<String> allowed) {
    if (!allowed.containsAll(codes)) {
      throw invalid("entry carries a code not allowed for its status");
    }
  }
}
