package dev.workflowhub.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.DoubleNode;
import tools.jackson.databind.node.ObjectNode;

/** 워커가 실제로 만든 픽스처(src/test/resources/analysis/comparison)로 출력 계약 검증을 확인한다. */
class AssessmentComparisonValidatorTests {

  private static final Path DIR = Path.of("src/test/resources/analysis/comparison");
  private static final ObjectMapper MAPPER = JsonMapper.builder().build();
  private static final String HASH_A = "a".repeat(64);
  private static final String HASH_B = "b".repeat(64);

  private final AssessmentComparisonValidator validator = new AssessmentComparisonValidator();

  // ------------------------------------------------------------------ 픽스처

  @ParameterizedTest
  @ValueSource(strings = {"secret-removed", "unsupported-node", "engine-changed", "persisting"})
  void fixtureComparisonMatchesItsAssessmentReports(String name) throws IOException {
    JsonNode fixture = fixture(name);
    JsonNode comparison = fixture.get("comparison");
    JsonNode base = read(name + ".base-assessment.json");
    JsonNode target = read(name + ".target-assessment.json");

    ValidatedComparison result = validator.validate(comparison);

    assertThat(result.beforeSha256()).isEqualTo(base.get("inputSha256").stringValue());
    assertThat(result.afterSha256()).isEqualTo(target.get("inputSha256").stringValue());
    assertThat(fixture.get("base").get("inputSha256").stringValue())
        .isEqualTo(result.beforeSha256());
    assertThat(fixture.get("target").get("inputSha256").stringValue())
        .isEqualTo(result.afterSha256());
    assertThat(fixture.get("base").get("engineVersion").stringValue())
        .isEqualTo(base.get("engineVersion").stringValue());
    assertThat(result.comparisonVersion()).isEqualTo("1.0.0");
    assertThat(result.status()).isEqualTo(comparison.get("status").stringValue());
    assertThat(result.basis()).isEqualTo(comparison.get("basis").stringValue());
    JsonNode counts = comparison.get("counts");
    assertThat(result.counts())
        .isEqualTo(
            new ValidatedComparison.Counts(
                counts.get("beforeFindings").intValue(),
                counts.get("afterFindings").intValue(),
                counts.get("persisting").intValue(),
                counts.get("notObserved").intValue(),
                counts.get("newlyObserved").intValue(),
                counts.get("inconclusive").intValue()));
    assertThat(result.codes()).isEqualTo(strings(comparison.get("codes")));
  }

  @Test
  void secretRemovedFixtureReportsNotObservedWithoutClaimingAFix() throws IOException {
    JsonNode comparison = fixture("secret-removed").get("comparison");

    ValidatedComparison result = validator.validate(comparison);

    assertThat(result.status()).isEqualTo("compared");
    assertThat(result.basis()).isEqualTo("same_assessment_contract");
    assertThat(result.counts().notObserved()).isEqualTo(1);
    assertThat(result.counts().inconclusive()).isZero();
    assertThat(comparison.get("securityEquivalent").stringValue()).isEqualTo("not_claimed");
  }

  @Test
  void unsupportedNodeFixtureIsInconclusiveNeverNotObserved() throws IOException {
    ValidatedComparison result = validator.validate(fixture("unsupported-node").get("comparison"));

    assertThat(result.status()).isEqualTo("inconclusive");
    assertThat(result.counts().notObserved()).isZero();
    assertThat(result.counts().inconclusive()).isEqualTo(6);
  }

  @Test
  void engineChangedFixtureIsIncompatibleWithDifferentEngines() throws IOException {
    JsonNode fixture = fixture("engine-changed");

    ValidatedComparison result = validator.validate(fixture.get("comparison"));

    assertThat(result.status()).isEqualTo("inconclusive");
    assertThat(result.basis()).isEqualTo("incompatible_or_failed");
    assertThat(result.codes()).containsExactly("assessment_engine_changed");
    assertThat(fixture.get("base").get("engineVersion").stringValue())
        .isNotEqualTo(fixture.get("target").get("engineVersion").stringValue());
  }

  @Test
  void persistingFixtureIsComparedWithOnlyPersistingEntries() throws IOException {
    ValidatedComparison result = validator.validate(fixture("persisting").get("comparison"));

    assertThat(result.status()).isEqualTo("compared");
    assertThat(result.counts()).isEqualTo(new ValidatedComparison.Counts(6, 6, 6, 0, 0, 0));
  }

  @Test
  void acceptsANewlyObservedEntryInNewFindings() throws IOException {
    ObjectNode comparison = persisting();
    ArrayNode rechecks = (ArrayNode) comparison.get("rechecks");
    ObjectNode moved = (ObjectNode) rechecks.remove(0);
    moved.putNull("before");
    moved.put("status", "newly_observed");
    moved.putArray("codes").add("observation_new_in_checked_scope");
    ((ArrayNode) comparison.get("newFindings")).add(moved);
    ObjectNode counts = (ObjectNode) comparison.get("counts");
    counts.put("beforeFindings", 5);
    counts.put("persisting", 5);
    counts.put("newlyObserved", 1);

    assertThat(validator.validate(comparison).counts())
        .isEqualTo(new ValidatedComparison.Counts(5, 6, 5, 0, 1, 0));
  }

  @Test
  void acceptsAnInvalidReportComparisonWithNullHashes() {
    ObjectNode comparison = MAPPER.createObjectNode();
    comparison.put("comparisonVersion", "1.0.0");
    comparison.put("status", "inconclusive");
    comparison.put("basis", "incompatible_or_failed");
    comparison.putNull("beforeSha256");
    comparison.putNull("afterSha256");
    comparison.put("scope", "all_reported_static_findings");
    comparison.put("execution", "not_run");
    comparison.put("behaviorPreserved", "not_verified");
    comparison.put("exploitBlocked", "not_verified");
    comparison.put("securityEquivalent", "not_claimed");
    comparison.putArray("files");
    comparison.putArray("rechecks");
    comparison.putArray("newFindings");
    ObjectNode counts = comparison.putObject("counts");
    for (String field :
        List.of(
            "beforeFindings",
            "afterFindings",
            "persisting",
            "notObserved",
            "newlyObserved",
            "inconclusive")) {
      counts.put(field, 0);
    }
    comparison.putArray("codes").add("invalid_before_report");

    ValidatedComparison result = validator.validate(comparison);

    assertThat(result.beforeSha256()).isNull();
    assertThat(result.afterSha256()).isNull();
    assertThat(result.codes()).containsExactly("invalid_before_report");
  }

  // ------------------------------------------------------------------ 스키마 위반

  @Test
  void rejectsNonObjectRoot() {
    assertThatThrownBy(() -> validator.validate(MAPPER.createArrayNode()))
        .isInstanceOf(InvalidComparisonException.class);
    assertThatThrownBy(() -> validator.validate(MAPPER.nullNode()))
        .isInstanceOf(InvalidComparisonException.class);
    assertThatThrownBy(() -> validator.validate(null))
        .isInstanceOf(InvalidComparisonException.class);
  }

  @Test
  void rejectsUnknownTopLevelField() throws IOException {
    assertInvalid(persisting(c -> c.put("raw", "unexpected")), "unexpected or missing fields");
  }

  @Test
  void rejectsMissingTopLevelField() throws IOException {
    assertInvalid(persisting(c -> c.remove("codes")), "unexpected or missing fields");
  }

  @Test
  void rejectsUnknownNestedFieldInAnObservation() throws IOException {
    assertInvalid(
        persisting(c -> ((ObjectNode) first(c, "rechecks").get("before")).put("evidence", "raw")),
        "unexpected or missing fields");
  }

  @Test
  void rejectsUnknownFieldInFilePairAndCounts() throws IOException {
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("files").get(0)).put("x", 1)),
        "unexpected or missing fields");
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("files").get(0).get("before")).put("x", 1)),
        "unexpected or missing fields");
    assertInvalid(persisting(c -> ((ObjectNode) c.get("counts")).put("x", 1)), "fields");
  }

  @Test
  void rejectsUnsupportedLiteralValues() throws IOException {
    assertInvalid(persisting(c -> c.put("securityEquivalent", "claimed")), "securityEquivalent");
    assertInvalid(persisting(c -> c.put("execution", "run")), "execution");
    assertInvalid(persisting(c -> c.put("behaviorPreserved", "verified")), "behaviorPreserved");
    assertInvalid(persisting(c -> c.put("exploitBlocked", "verified")), "exploitBlocked");
    assertInvalid(persisting(c -> c.put("scope", "everything")), "scope");
    assertInvalid(persisting(c -> c.put("comparisonVersion", "1.0.1")), "comparisonVersion");
    assertInvalid(persisting(c -> c.put("securityEquivalent", true)), "securityEquivalent");
  }

  @Test
  void rejectsUnknownEnumValues() throws IOException {
    assertInvalid(persisting(c -> c.put("status", "fixed")), "status");
    assertInvalid(persisting(c -> c.put("basis", "other")), "basis");
    assertInvalid(
        persisting(c -> ((ObjectNode) first(c, "rechecks").get("before")).put("ruleId", "OTHER")),
        "ruleId");
    assertInvalid(
        persisting(c -> ((ObjectNode) first(c, "rechecks").get("before")).put("category", "x")),
        "category");
    assertInvalid(
        persisting(c -> ((ArrayNode) first(c, "rechecks").get("codes")).add("not_a_reason")),
        "entry codes");
  }

  @Test
  void rejectsStringWhereIntegerExpected() throws IOException {
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("counts")).put("beforeFindings", "6")),
        "counts.beforeFindings must be an integer");
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("files").get(0).get("before")).put("depth", "0")),
        "depth must be an integer");
  }

  @Test
  void rejectsNonIntegralAndNonNumericIntegers() throws IOException {
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("counts")).put("persisting", 1.5)),
        "counts.persisting must be an integer");
    // 워커는 정수를 1.0 형태로 쓰지 않으므로 정수 값 부동소수점 표기도 받지 않는다
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("counts")).set("persisting", DoubleNode.valueOf(6.0))),
        "counts.persisting must be an integer");
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("counts")).put("persisting", true)),
        "counts.persisting must be an integer");
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("counts")).putNull("persisting")),
        "counts.persisting must be an integer");
  }

  @Test
  void rejectsIntegersOutOfRange() throws IOException {
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("counts")).put("persisting", -1)), "out of range");
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("counts")).put("persisting", 4097)), "out of range");
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("files").get(0).get("before")).put("depth", 4)),
        "depth is out of range");
    assertInvalid(
        persisting(
            c ->
                ((ObjectNode) c.get("counts"))
                    .put("persisting", new java.math.BigInteger("99999999999999999999"))),
        "counts.persisting must be an integer");
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD",
        "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
        "abc",
        "",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
      })
  void rejectsNonHexHashes(String value) throws IOException {
    assertInvalid(persisting(c -> c.put("beforeSha256", value)), "SHA-256");
    assertInvalid(
        persisting(c -> ((ObjectNode) first(c, "rechecks").get("before")).put("id", value)),
        "SHA-256");
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("files").get(0)).put("key", value)), "SHA-256");
  }

  @Test
  void rejectsNullWhereHashRequired() throws IOException {
    assertInvalid(
        persisting(c -> ((ObjectNode) first(c, "rechecks").get("before")).putNull("id")),
        "SHA-256");
  }

  @Test
  void rejectsNonBooleanDetailsChanged() throws IOException {
    assertInvalid(
        persisting(c -> ((ObjectNode) first(c, "rechecks")).put("detailsChanged", "false")),
        "detailsChanged must be a boolean");
  }

  @Test
  void rejectsEmptyEntryCodes() throws IOException {
    assertInvalid(
        persisting(c -> ((ObjectNode) first(c, "rechecks")).putArray("codes")),
        "must not be empty");
  }

  @Test
  void rejectsMoreThanEighteenFiles() throws IOException {
    assertInvalid(
        persisting(
            c -> {
              ArrayNode files = (ArrayNode) c.get("files");
              for (int i = 0; i < 18; i++) {
                files.add(files.get(0).deepCopy());
              }
            }),
        "files has too many items");
  }

  // ------------------------------------------------------------------ refine 불변식

  @Test
  void rejectsCountsOffByOne() throws IOException {
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("counts")).put("beforeFindings", 7)),
        "counts do not match");
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("counts")).put("persisting", 5)),
        "counts do not match");
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("counts")).put("inconclusive", 1)),
        "counts do not match");
  }

  @Test
  void rejectsDuplicateTopLevelCodes() throws IOException {
    ObjectNode comparison = fixtureComparison("engine-changed");
    ((ArrayNode) comparison.get("codes")).add("assessment_engine_changed");

    assertInvalid(comparison, "duplicate comparison codes");
  }

  @Test
  void rejectsDuplicateEntryCodes() throws IOException {
    assertInvalid(
        persisting(
            c -> ((ArrayNode) first(c, "rechecks").get("codes")).add("observation_present_both")),
        "duplicate entry codes");
  }

  @Test
  void rejectsDuplicateFilePairCodes() throws IOException {
    ObjectNode comparison = fixtureComparison("engine-changed");
    ((ArrayNode) comparison.get("files").get(0).get("codes")).add("tool_failed").add("tool_failed");

    assertInvalid(comparison, "duplicate file pair codes");
  }

  @Test
  void rejectsRecheckWithoutBeforeObservation() throws IOException {
    assertInvalid(
        persisting(c -> ((ObjectNode) first(c, "rechecks")).putNull("before")),
        "rechecks entry must have a before observation");
  }

  @Test
  void rejectsNewlyObservedInRechecks() throws IOException {
    ObjectNode comparison = fixtureComparison("secret-removed");
    JsonNode notObserved = notObservedEntry(comparison);
    ((ObjectNode) notObserved).put("status", "newly_observed");

    assertInvalid(comparison, "rechecks entry must have a before observation");
  }

  @Test
  void rejectsNewFindingsEntryWithPersistingStatus() throws IOException {
    ObjectNode comparison = persisting();
    ObjectNode moved = (ObjectNode) ((ArrayNode) comparison.get("rechecks")).remove(0);
    moved.putNull("before");
    moved.put("status", "persisting");
    ((ArrayNode) comparison.get("newFindings")).add(moved);

    assertInvalid(comparison, "newFindings entry must be after-only");
  }

  @Test
  void rejectsNewFindingsEntryWithBeforeObservation() throws IOException {
    ObjectNode comparison = persisting();
    ObjectNode moved = (ObjectNode) ((ArrayNode) comparison.get("rechecks")).remove(0);
    moved.put("status", "inconclusive");
    ((ArrayNode) comparison.get("newFindings")).add(moved);

    assertInvalid(comparison, "newFindings entry must be after-only");
  }

  @Test
  void rejectsPersistingEntryWithDifferentObservationIds() throws IOException {
    assertInvalid(
        persisting(c -> ((ObjectNode) first(c, "rechecks").get("after")).put("id", HASH_A)),
        "persisting entry is inconsistent");
  }

  @Test
  void rejectsPersistingEntryWithDifferentRuleCategoryOrNode() throws IOException {
    assertInvalid(
        persisting(
            c -> {
              ObjectNode after = (ObjectNode) first(c, "rechecks").get("after");
              after.put(
                  "ruleId",
                  after.get("ruleId").stringValue().equals("N8N_HTTP_EGRESS")
                      ? "N8N_HTTP_SSRF"
                      : "N8N_HTTP_EGRESS");
            }),
        "persisting entry is inconsistent");
    assertInvalid(
        persisting(c -> ((ObjectNode) first(c, "rechecks").get("after")).put("nodeKey", HASH_A)),
        "persisting entry is inconsistent");
    assertInvalid(
        persisting(c -> ((ObjectNode) first(c, "rechecks").get("after")).putNull("nodeKey")),
        "persisting entry is inconsistent");
  }

  @Test
  void rejectsPersistingEntryMissingPresentBothCode() throws IOException {
    assertInvalid(
        persisting(
            c ->
                ((ObjectNode) first(c, "rechecks")).putArray("codes").add("name_derived_identity")),
        "persisting entry is inconsistent");
  }

  @Test
  void rejectsNotObservedEntryMissingItsRequiredCode() throws IOException {
    ObjectNode comparison = fixtureComparison("secret-removed");
    ((ObjectNode) notObservedEntry(comparison)).putArray("codes").add("name_derived_identity");

    assertInvalid(comparison, "not_observed entry is inconsistent");
  }

  @Test
  void rejectsNotObservedEntryWithAnAfterObservation() throws IOException {
    ObjectNode comparison = fixtureComparison("secret-removed");
    ObjectNode entry = (ObjectNode) notObservedEntry(comparison);
    entry.set("after", entry.get("before").deepCopy());

    assertInvalid(comparison, "not_observed entry is inconsistent");
  }

  @Test
  void rejectsNotObservedEntryWithAForeignCode() throws IOException {
    ObjectNode comparison = fixtureComparison("secret-removed");
    ((ArrayNode) notObservedEntry(comparison).get("codes")).add("tool_failed");

    assertInvalid(comparison, "code not allowed for its status");
  }

  @Test
  void rejectsPersistingEntryWithAForeignCode() throws IOException {
    assertInvalid(
        persisting(c -> ((ArrayNode) first(c, "rechecks").get("codes")).add("scope_not_checked")),
        "code not allowed for its status");
  }

  @Test
  void rejectsDetailsChangedWithoutItsCode() throws IOException {
    assertInvalid(
        persisting(c -> ((ObjectNode) first(c, "rechecks")).put("detailsChanged", true)),
        "detailsChanged does not match");
  }

  @Test
  void rejectsDetailsChangedCodeWithoutTheFlag() throws IOException {
    assertInvalid(
        persisting(
            c ->
                ((ArrayNode) first(c, "rechecks").get("codes")).add("observation_details_changed")),
        "detailsChanged does not match");
  }

  @Test
  void rejectsDetailsChangedOnAnEntryWithoutBothObservations() throws IOException {
    ObjectNode comparison = fixtureComparison("secret-removed");
    ObjectNode entry = (ObjectNode) notObservedEntry(comparison);
    entry.put("detailsChanged", true);
    ((ArrayNode) entry.get("codes")).add("observation_details_changed");

    assertInvalid(comparison, "detailsChanged requires both observations");
  }

  @Test
  void rejectsInconclusiveEntryCarryingAConclusiveCode() throws IOException {
    ObjectNode comparison = fixtureComparison("unsupported-node");
    ((ArrayNode) first(comparison, "rechecks").get("codes"))
        .add("observation_not_seen_in_checked_scope");

    assertInvalid(comparison, "inconclusive entry carries a conclusive code");
  }

  @Test
  void rejectsConclusiveEntryOnAFilePairWithGapCodes() throws IOException {
    ObjectNode comparison = persisting();
    ((ArrayNode) comparison.get("files").get(0).get("codes")).add("tool_failed");

    assertInvalid(comparison, "conclusive entry on a file pair");
  }

  @Test
  void rejectsFilePairKeyMissingFromFiles() throws IOException {
    assertInvalid(
        persisting(c -> ((ObjectNode) first(c, "rechecks")).put("filePairKey", HASH_A)),
        "unknown file pair");
  }

  @Test
  void rejectsDuplicateFilePairKeys() throws IOException {
    assertInvalid(
        persisting(c -> ((ArrayNode) c.get("files")).add(c.get("files").get(0).deepCopy())),
        "duplicate file pair key");
  }

  @Test
  void rejectsDuplicateObservationOnTheSameSide() throws IOException {
    assertInvalid(
        persisting(c -> ((ArrayNode) c.get("rechecks")).add(first(c, "rechecks").deepCopy())),
        "duplicated");
  }

  @Test
  void rejectsObservationOnAMissingFileSide() throws IOException {
    ObjectNode comparison = persisting();
    ((ObjectNode) comparison.get("files").get(0)).putNull("after");
    ((ObjectNode) comparison.get("files").get(0)).put("correspondence", "before_only");

    assertInvalid(comparison, "observation is missing its file side");
  }

  @Test
  void rejectsFilePairWithNeitherSide() throws IOException {
    assertInvalid(
        persisting(
            c -> {
              ObjectNode pair = (ObjectNode) c.get("files").get(0);
              pair.putNull("before");
              pair.putNull("after");
            }),
        "file pair has neither side");
  }

  @Test
  void rejectsRootPairDepthMismatch() throws IOException {
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("files").get(0).get("before")).put("depth", 1)),
        "root pair must be at depth 0");
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("files").get(0).get("after")).put("depth", 2)),
        "root pair must be at depth 0");
  }

  @Test
  void rejectsRootHashesThatDifferFromTheReportHashes() throws IOException {
    assertInvalid(
        persisting(c -> c.put("beforeSha256", HASH_A)), "root before hash does not match");
    assertInvalid(persisting(c -> c.put("afterSha256", HASH_B)), "root after hash does not match");
    assertInvalid(persisting(c -> c.putNull("beforeSha256")), "root before hash does not match");
  }

  @Test
  void rejectsBeforeOnlyPairWithAnAfterSide() throws IOException {
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("files").get(0)).put("correspondence", "before_only")),
        "before_only pair must have only the before side");
    assertInvalid(
        persisting(c -> ((ObjectNode) c.get("files").get(0)).put("correspondence", "after_only")),
        "after_only pair must have only the after side");
  }

  @Test
  void rejectsChildPairRules() throws IOException {
    // 깊이 0이 아닌 자식 대응에 깊이 0 파일이 있으면 안 된다
    assertInvalid(
        persisting(
            c -> ((ObjectNode) c.get("files").get(0)).put("correspondence", "same_child_hash")),
        "child pair depth mismatch");
    assertInvalid(
        persisting(
            c -> ((ObjectNode) c.get("files").get(0)).put("correspondence", "changed_child_hash")),
        "child pair depth mismatch");
    // 루트가 아닌 깊이 1 쌍: 해시 동일 여부가 대응 종류와 맞아야 한다
    assertInvalid(
        persisting(
            c -> {
              ObjectNode pair = (ObjectNode) c.get("files").get(0);
              pair.put("correspondence", "changed_child_hash");
              ((ObjectNode) pair.get("before")).put("depth", 1);
              ((ObjectNode) pair.get("after")).put("depth", 1);
              ((ObjectNode) pair.get("after"))
                  .put("inputSha256", pair.get("before").get("inputSha256").stringValue());
            }),
        "changed_child_hash pair has identical hashes");
    assertInvalid(
        persisting(
            c -> {
              ObjectNode pair = (ObjectNode) c.get("files").get(0);
              pair.put("correspondence", "same_child_hash");
              ((ObjectNode) pair.get("before")).put("depth", 1);
              ((ObjectNode) pair.get("after")).put("depth", 1);
            }),
        "same_child_hash pair has different hashes");
  }

  @Test
  void rejectsIncompatibleBasisWithComparedStatus() throws IOException {
    assertInvalid(
        persisting(c -> c.put("basis", "incompatible_or_failed")),
        "incompatible_or_failed comparison must be inconclusive");
    ObjectNode comparison = fixtureComparison("engine-changed");
    comparison.put("status", "compared");
    assertInvalid(comparison, "incompatible_or_failed comparison must be inconclusive");
  }

  @Test
  void rejectsIncompatibleBasisWithoutCodesOrWithConclusiveEntries() throws IOException {
    ObjectNode withoutCodes = fixtureComparison("engine-changed");
    ((ArrayNode) withoutCodes.get("codes")).removeAll();
    assertInvalid(withoutCodes, "incompatible_or_failed comparison must be inconclusive");

    // 비호환인데 persisting 항목이 있으면 안 된다
    assertInvalid(
        persisting(
            c -> {
              c.put("basis", "incompatible_or_failed");
              c.put("status", "inconclusive");
              ((ArrayNode) c.get("codes")).add("assessment_engine_changed");
            }),
        "incompatible_or_failed comparison must be inconclusive");
  }

  @Test
  void rejectsComparedStatusWhileAnEntryIsInconclusive() throws IOException {
    ObjectNode comparison = fixtureComparison("unsupported-node");
    comparison.put("status", "compared");

    assertInvalid(comparison, "status does not match");
  }

  @Test
  void rejectsInconclusiveStatusWhenNothingIsInconclusive() throws IOException {
    assertInvalid(persisting(c -> c.put("status", "inconclusive")), "status does not match");
  }

  @Test
  void rejectsComparedStatusWhileAFilePairHasGapCodes() throws IOException {
    ObjectNode comparison = persisting();
    comparison.put("status", "compared");
    ArrayNode entries = (ArrayNode) comparison.get("rechecks");
    entries.removeAll();
    ObjectNode counts = (ObjectNode) comparison.get("counts");
    counts.put("beforeFindings", 0);
    counts.put("afterFindings", 0);
    counts.put("persisting", 0);
    ((ArrayNode) comparison.get("files").get(0).get("codes")).add("tool_failed");

    assertInvalid(comparison, "status does not match");
  }

  @Test
  void rejectsBasisThatDisagreesWithTheHashes() throws IOException {
    assertInvalid(persisting(c -> c.put("basis", "same_input")), "basis does not match");
  }

  @Test
  void rejectsCompatibleComparisonWithoutFiles() throws IOException {
    ObjectNode comparison = fixtureComparison("persisting");
    ((ArrayNode) comparison.get("files")).removeAll();
    ((ArrayNode) comparison.get("rechecks")).removeAll();
    ObjectNode counts = (ObjectNode) comparison.get("counts");
    counts.put("beforeFindings", 0);
    counts.put("afterFindings", 0);
    counts.put("persisting", 0);

    assertInvalid(comparison, "compatible comparison requires files");
  }

  @Test
  void rejectsCompatibleComparisonWithNullHash() throws IOException {
    ObjectNode comparison = fixtureComparison("persisting");
    // 파일은 유지해 파일 누락 검사와 분리한다. 루트 쌍을 before_only로 바꿔 이후 쪽 루트 해시 바인딩 검사가 먼저 실패하지 않게 한다.
    ObjectNode root = (ObjectNode) comparison.get("files").get(0);
    root.put("correspondence", "before_only");
    root.putNull("after");
    ((ArrayNode) comparison.get("rechecks")).removeAll();
    ((ArrayNode) comparison.get("newFindings")).removeAll();
    ObjectNode counts = (ObjectNode) comparison.get("counts");
    counts.put("beforeFindings", 0);
    counts.put("afterFindings", 0);
    counts.put("persisting", 0);
    counts.put("notObserved", 0);
    counts.put("newlyObserved", 0);
    counts.put("inconclusive", 0);
    comparison.putNull("afterSha256");

    assertInvalid(comparison, "compatible comparison requires both hashes");
    // 대조: 같은 입력에서 afterSha256만 되돌리면 유효하다. 위 실패가 해시 검사 때문임을 보인다.
    ObjectNode control = comparison.deepCopy();
    control.put("afterSha256", fixtureComparison("persisting").get("afterSha256").stringValue());
    assertThat(validator.validate(control).status()).isEqualTo("compared");
  }

  // ------------------------------------------------------------------ 크기 한계

  @Test
  void rejectsMoreThanFourThousandNinetySixRows() throws IOException {
    ObjectNode comparison = persisting();
    ArrayNode rechecks = (ArrayNode) comparison.get("rechecks");
    ArrayNode newFindings = (ArrayNode) comparison.get("newFindings");
    ObjectNode template = (ObjectNode) rechecks.get(0).deepCopy();
    template.put("status", "inconclusive");
    template.putArray("codes").add("tool_failed");
    rechecks.removeAll();
    for (int i = 0; i < 4096; i++) {
      rechecks.add(inconclusive(template, i));
    }
    ObjectNode extra = inconclusive(template, 5000);
    extra.putNull("before");
    extra.set("after", template.get("before").deepCopy());
    ((ObjectNode) extra.get("after")).put("id", hex(5000));
    newFindings.add(extra);

    assertInvalid(comparison, "too many comparison entries");
  }

  @Test
  void rejectsMoreThanFourThousandNinetySixRowsInOneArray() throws IOException {
    ObjectNode comparison = persisting();
    ArrayNode rechecks = (ArrayNode) comparison.get("rechecks");
    ObjectNode template = (ObjectNode) rechecks.get(0).deepCopy();
    rechecks.removeAll();
    for (int i = 0; i < 4097; i++) {
      rechecks.add(inconclusive(template, i));
    }

    assertInvalid(comparison, "rechecks has too many items");
  }

  @Test
  void acceptsFourThousandNinetySixRowsWithinTheSizeLimit() throws IOException {
    ObjectNode comparison = manyRows(1);

    ValidatedComparison result = validator.validate(comparison);

    assertThat(result.counts().inconclusive()).isEqualTo(4096);
  }

  @Test
  void rejectsPayloadsOverTwoMebibytes() throws IOException {
    ObjectNode comparison = manyRows(FILLER_CODES.size());

    // 구조는 모두 유효하고 크기만 한계를 넘는 경우다
    assertThat(comparison.toString().length()).isGreaterThan(2 * 1024 * 1024);
    assertInvalid(comparison, "result size limit");
  }

  @Test
  void exceptionMessagesNeverEchoInputValues() throws IOException {
    ObjectNode comparison = persisting();
    comparison.put("beforeSha256", "SECRET-VALUE-XYZ");

    assertThatThrownBy(() -> validator.validate(comparison))
        .isInstanceOf(InvalidComparisonException.class)
        .hasMessageNotContaining("SECRET-VALUE-XYZ");
  }

  // ------------------------------------------------------------------ 헬퍼

  // 4096행, 각 행에 코드 codesPerRow개. 모든 행이 inconclusive라 계약상 유효하다.
  private ObjectNode manyRows(int codesPerRow) throws IOException {
    ObjectNode comparison = persisting();
    ArrayNode rechecks = (ArrayNode) comparison.get("rechecks");
    ObjectNode template = (ObjectNode) rechecks.get(0).deepCopy();
    template.put("status", "inconclusive");
    template.put("detailsChanged", false);
    ArrayNode codes = template.putArray("codes");
    for (int i = 0; i < codesPerRow; i++) {
      codes.add(FILLER_CODES.get(i));
    }
    rechecks.removeAll();
    for (int i = 0; i < 4096; i++) {
      ObjectNode row = inconclusive(template, i);
      row.putNull("after");
      rechecks.add(row);
    }
    ObjectNode counts = (ObjectNode) comparison.get("counts");
    counts.put("beforeFindings", 4096);
    counts.put("afterFindings", 0);
    counts.put("persisting", 0);
    counts.put("inconclusive", 4096);
    comparison.put("status", "inconclusive");
    return comparison;
  }

  private static final List<String> FILLER_CODES =
      List.of(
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
          "evidence_node_removed",
          "evidence_node_added",
          "evidence_node_disabled",
          "coverage_changed",
          "scope_not_checked",
          "analysis_path_changed");

  private static ObjectNode inconclusive(ObjectNode template, int index) {
    ObjectNode row = template.deepCopy();
    ((ObjectNode) row.get("before")).put("id", hex(index));
    if (row.get("after").isObject()) {
      ((ObjectNode) row.get("after")).put("id", hex(index));
    }
    return row;
  }

  private static String hex(int value) {
    return "%064x".formatted(value);
  }

  private static JsonNode first(JsonNode comparison, String array) {
    return comparison.get(array).get(0);
  }

  private static JsonNode notObservedEntry(JsonNode comparison) {
    for (JsonNode entry : comparison.get("rechecks")) {
      if ("not_observed".equals(entry.get("status").stringValue())) {
        return entry;
      }
    }
    throw new AssertionError("fixture has no not_observed entry");
  }

  private ObjectNode persisting() throws IOException {
    return fixtureComparison("persisting");
  }

  private ObjectNode persisting(Consumer<ObjectNode> mutation) throws IOException {
    ObjectNode comparison = persisting();
    mutation.accept(comparison);
    return comparison;
  }

  private ObjectNode fixtureComparison(String name) throws IOException {
    return (ObjectNode) fixture(name).get("comparison").deepCopy();
  }

  private void assertInvalid(JsonNode comparison, String messagePart) {
    if (messagePart == null) {
      assertThat(validator.validate(comparison)).isNotNull();
      return;
    }
    assertThatThrownBy(() -> validator.validate(comparison))
        .isInstanceOf(InvalidComparisonException.class)
        .hasMessageContaining(messagePart);
  }

  private static JsonNode fixture(String name) throws IOException {
    return read(name + ".json");
  }

  private static JsonNode read(String file) throws IOException {
    return MAPPER.readTree(Files.readString(DIR.resolve(file)));
  }

  private static List<String> strings(JsonNode array) {
    return array.valueStream().map(JsonNode::stringValue).toList();
  }
}
