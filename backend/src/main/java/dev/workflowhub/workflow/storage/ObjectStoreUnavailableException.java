package dev.workflowhub.workflow.storage;

/**
 * 저장소 자체에 닿지 못한 실패(시간 초과·연결 끊김·서버 오류)다. 특정 객체만 거부된 실패와 달리 다른 객체도 같은 이유로 실패할 가능성이 높으므로, 여러 객체를 차례로
 * 지우는 작업은 이 예외를 받으면 그 실행을 멈춘다.
 */
public class ObjectStoreUnavailableException extends RuntimeException {
  public ObjectStoreUnavailableException(String message, Throwable cause) {
    super(message, cause);
  }
}
