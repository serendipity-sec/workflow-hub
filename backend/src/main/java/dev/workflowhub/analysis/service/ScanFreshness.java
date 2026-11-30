package dev.workflowhub.analysis.service;

/**
 * 완료된 검사가 현재 운영 중인 엔진·규칙 버전으로 수행됐는지 판정한다(#62).
 *
 * <p>비교할 수 없는 모든 경우(완료가 아님, 기준 버전 미설정, 실행에 기록된 버전 없음)는 outdated가 아니라 unknown이다.
 */
final class ScanFreshness {
  static final String CURRENT = "current";
  static final String OUTDATED = "outdated";
  static final String UNKNOWN = "unknown";

  private ScanFreshness() {}

  static String evaluate(
      String executionStatus,
      String engineVersion,
      String rulesVersion,
      String currentEngineVersion,
      String currentRulesVersion) {
    if (!"completed".equals(executionStatus)) {
      return UNKNOWN;
    }
    if (isBlank(currentEngineVersion) || isBlank(currentRulesVersion)) {
      return UNKNOWN;
    }
    if (engineVersion == null || rulesVersion == null) {
      return UNKNOWN;
    }
    return currentEngineVersion.equals(engineVersion) && currentRulesVersion.equals(rulesVersion)
        ? CURRENT
        : OUTDATED;
  }

  private static boolean isBlank(String value) {
    return value == null || value.isBlank();
  }
}
