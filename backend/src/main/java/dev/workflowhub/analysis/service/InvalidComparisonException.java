package dev.workflowhub.analysis.service;

/** 워커 비교 결과가 출력 계약(comparisonVersion 1.0.0)을 위반했다. 메시지에는 입력 값을 넣지 않는다. */
public class InvalidComparisonException extends RuntimeException {
  public InvalidComparisonException(String reason) {
    super(reason);
  }
}
