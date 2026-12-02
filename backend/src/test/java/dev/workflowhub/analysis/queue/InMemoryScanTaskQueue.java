package dev.workflowhub.analysis.queue;

import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/** 테스트용 SQS 작업 큐 대역. 실제 AWS SQS 동작은 검증하지 못한다. */
public class InMemoryScanTaskQueue implements ScanTaskQueue {
  private final List<WorkerTaskMessage> messages = new CopyOnWriteArrayList<>();

  /** 결과를 알 수 없는 발행 실패(시간 초과 등)를 흉내 낸다. */
  public volatile boolean failEnqueue;

  /** 큐가 요청을 명확히 거부한 발행 실패를 흉내 낸다. */
  public volatile boolean rejectEnqueue;

  /** 다음 enqueue 시작 시 한 번만 실행한다. 발행 응답을 기다리는 사이 다른 작업이 끼어드는 상황을 만든다. */
  public volatile Runnable beforeEnqueue;

  /** 성공 여부와 관계없이 enqueue가 호출된 횟수. 실패하는 비동기 발행이 시도됐는지 기다릴 때 쓴다. */
  public final AtomicInteger enqueueAttempts = new AtomicInteger();

  @Override
  public void enqueue(WorkerTaskMessage message) {
    // 실패 플래그를 읽은 뒤에 센다. 카운터를 보고 플래그를 바꾸는 테스트가 판정 전에 끼어들지 못하게 한다.
    try {
      Runnable hook = beforeEnqueue;
      beforeEnqueue = null;
      if (hook != null) {
        hook.run();
      }
      if (rejectEnqueue) {
        throw new ScanDispatchRejectedException(
            "simulated SQS rejection", new IllegalStateException("rejected"));
      }
      if (failEnqueue) {
        throw new IllegalStateException("simulated SQS dispatch failure");
      }
      messages.add(message);
    } finally {
      enqueueAttempts.incrementAndGet();
    }
  }

  /** 보안 검사 메시지만 돌려준다. 비교 메시지는 {@link #comparisonMessages()}로 읽는다. */
  public List<ScanTaskMessage> messages() {
    return messages.stream()
        .filter(ScanTaskMessage.class::isInstance)
        .map(ScanTaskMessage.class::cast)
        .toList();
  }

  public ScanTaskMessage lastMessage() {
    return messages().getLast();
  }

  public List<ComparisonTaskMessage> comparisonMessages() {
    return messages.stream()
        .filter(ComparisonTaskMessage.class::isInstance)
        .map(ComparisonTaskMessage.class::cast)
        .toList();
  }

  public ComparisonTaskMessage lastComparisonMessage() {
    return comparisonMessages().getLast();
  }

  /** 한 버전의 메시지를 지운다. 자동 시작 검사를 치우는 테스트 보조에서 쓴다. */
  public void discard(UUID workflowVersionId) {
    messages.removeIf(
        message ->
            message instanceof ScanTaskMessage scan
                && scan.workflowVersionId().equals(workflowVersionId));
  }

  public void reset() {
    messages.clear();
    enqueueAttempts.set(0);
    failEnqueue = false;
    rejectEnqueue = false;
    beforeEnqueue = null;
  }
}
