package dev.workflowhub.analysis.service;

import dev.workflowhub.analysis.queue.ScanTaskMessage;
import jakarta.annotation.PreDestroy;
import java.util.concurrent.RejectedExecutionException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * 자동 시작한 검사의 SQS 발행을 등록 트랜잭션 커밋 뒤 전용 스레드 풀에서 처리한다.
 *
 * <p>풀은 이 클래스가 직접 소유한다. {@code Executor}·{@code TaskExecutor} 빈을 등록하면 Spring Boot가 기본
 * applicationTaskExecutor를 만들지 않으므로 빈으로 노출하지 않는다. 풀이 가득 차거나 발행이 실패해도 등록 응답은 영향받지 않는다. 발행되지 않은
 * queued 시도는 {@link ScanLeaseRecovery}가 재발행 간격 뒤 같은 attemptId로 다시 보낸다.
 */
@Component
class ScanAutoDispatcher {
  private static final Logger log = LoggerFactory.getLogger(ScanAutoDispatcher.class);
  private static final int THREADS = 4;
  private static final int QUEUE_CAPACITY = 200;
  private static final int AWAIT_TERMINATION_SECONDS = 30;
  private static final String THREAD_NAME_PREFIX = "scan-auto-dispatch-";

  private final ScanTaskDispatcher dispatcher;
  private final ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();

  ScanAutoDispatcher(ScanTaskDispatcher dispatcher) {
    this.dispatcher = dispatcher;
    executor.setCorePoolSize(THREADS);
    executor.setMaxPoolSize(THREADS);
    executor.setQueueCapacity(QUEUE_CAPACITY);
    executor.setThreadNamePrefix(THREAD_NAME_PREFIX);
    executor.setWaitForTasksToCompleteOnShutdown(true);
    executor.setAwaitTerminationSeconds(AWAIT_TERMINATION_SECONDS);
    executor.initialize();
  }

  /** 현재 트랜잭션이 커밋된 뒤에 발행을 맡긴다. 롤백되면 발행하지 않는다. 트랜잭션 밖에서 호출하면 바로 맡긴다. */
  void dispatchAfterCommit(ScanTaskMessage message) {
    if (!TransactionSynchronizationManager.isSynchronizationActive()) {
      submit(message);
      return;
    }
    TransactionSynchronizationManager.registerSynchronization(
        new TransactionSynchronization() {
          @Override
          public void afterCommit() {
            submit(message);
          }
        });
  }

  /** afterCommit 안에서 호출되므로 어떤 예외도 밖으로 던지지 않는다. 이미 커밋된 등록의 응답을 바꾸면 안 된다. */
  private void submit(ScanTaskMessage message) {
    try {
      executor.execute(() -> dispatch(message));
    } catch (RejectedExecutionException e) {
      // 풀 포화는 예상한 상황이다. 회수기가 재발행 간격 뒤 보낸다.
      logDeferred(message, e);
    } catch (RuntimeException e) {
      logFailed(message, e);
    }
  }

  private void dispatch(ScanTaskMessage message) {
    try {
      // SQS 장애 중에는 풀 대기가 재발행 간격보다 길어질 수 있다. 그사이 회수기가 이 시도를 넘겨받았으면 오래된 메시지를 보내지 않는다.
      if (!dispatcher.isFirstSendPending(message.attemptId())) {
        log.info(
            "event=analysis.auto_scan.dispatch_superseded scanRunId={} taskId={} attemptId={}",
            message.scanRunId(),
            message.taskId(),
            message.attemptId());
        return;
      }
      // 발행 결과(SENT·UNKNOWN·REJECTED)와 관계없이 실행은 그대로 둔다. 확인되지 않은 시도는 회수기가 다시 보낸다.
      ScanTaskDispatcher.Outcome outcome = dispatcher.dispatch(message, "auto_scan");
      if (outcome == ScanTaskDispatcher.Outcome.SENT) {
        log.info(
            "event=analysis.auto_scan.dispatched scanRunId={} taskId={} attemptId={}",
            message.scanRunId(),
            message.taskId(),
            message.attemptId());
      } else {
        log.warn(
            "event=analysis.auto_scan.dispatch_unconfirmed scanRunId={} taskId={} attemptId={} outcome={}",
            message.scanRunId(),
            message.taskId(),
            message.attemptId(),
            outcome);
      }
    } catch (RuntimeException e) {
      // 시도 상태 조회 실패 등 예상하지 못한 오류다. 실행은 queued로 남아 회수기가 다시 보낸다.
      logFailed(message, e);
    }
  }

  private void logDeferred(ScanTaskMessage message, RuntimeException e) {
    log.warn(
        "event=analysis.auto_scan.dispatch_deferred scanRunId={} taskId={} attemptId={}",
        message.scanRunId(),
        message.taskId(),
        message.attemptId(),
        e);
  }

  private void logFailed(ScanTaskMessage message, RuntimeException e) {
    log.error(
        "event=analysis.auto_scan.dispatch_failed scanRunId={} taskId={} attemptId={}",
        message.scanRunId(),
        message.taskId(),
        message.attemptId(),
        e);
  }

  @PreDestroy
  void shutdown() {
    executor.shutdown();
  }
}
