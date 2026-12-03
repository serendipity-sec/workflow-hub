package dev.workflowhub.common.logging;

public final class ExceptionStackTrace {
  private ExceptionStackTrace() {}

  /** 원문 메시지와 원인 객체를 제외하고 예외 타입과 스택 프레임만 로그에 남긴다. */
  public static RuntimeException sanitized(RuntimeException error) {
    var trace = new RuntimeException(error.getClass().getName());
    trace.setStackTrace(error.getStackTrace());
    return trace;
  }
}
