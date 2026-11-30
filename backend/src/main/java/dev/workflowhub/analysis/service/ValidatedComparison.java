package dev.workflowhub.analysis.service;

import java.util.List;

/** 출력 계약 검증을 통과한 워커 비교 결과의 요약. beforeSha256·afterSha256은 무효 보고서 쪽에서 null일 수 있다. */
public record ValidatedComparison(
    String comparisonVersion,
    String status,
    String basis,
    String beforeSha256,
    String afterSha256,
    Counts counts,
    List<String> codes) {

  public record Counts(
      int beforeFindings,
      int afterFindings,
      int persisting,
      int notObserved,
      int newlyObserved,
      int inconclusive) {}
}
