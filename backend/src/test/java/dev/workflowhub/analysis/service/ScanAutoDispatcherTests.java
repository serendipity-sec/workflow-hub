package dev.workflowhub.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import dev.workflowhub.analysis.queue.ScanTaskMessage;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

class ScanAutoDispatcherTests {
  private ScanTaskDispatcher dispatcher;
  private ScanAutoDispatcher autoDispatcher;

  @BeforeEach
  void setUp() {
    dispatcher = mock(ScanTaskDispatcher.class);
    when(dispatcher.isFirstSendPending(any())).thenReturn(true);
    autoDispatcher = new ScanAutoDispatcher(dispatcher);
    TransactionSynchronizationManager.initSynchronization();
  }

  @AfterEach
  void tearDown() {
    TransactionSynchronizationManager.clearSynchronization();
    autoDispatcher.shutdown();
  }

  @Test
  void dispatchesOnlyAfterCommitOnADedicatedThread() throws Exception {
    ScanTaskMessage message = message();
    AtomicInteger threads = new AtomicInteger();
    CountDownLatch answered = new CountDownLatch(1);
    when(dispatcher.dispatch(any(), eq("auto_scan")))
        .thenAnswer(
            invocation -> {
              if (Thread.currentThread().getName().startsWith("scan-auto-dispatch-")) {
                threads.incrementAndGet();
              }
              answered.countDown();
              return ScanTaskDispatcher.Outcome.SENT;
            });

    autoDispatcher.dispatchAfterCommit(message);
    verify(dispatcher, never()).dispatch(any(), any());

    commit();

    verify(dispatcher, timeout(5000)).dispatch(message, "auto_scan");
    // Mockito는 Answer 실행 전에 호출을 기록하므로 Answer가 끝난 뒤 카운터를 확인한다.
    assertThat(answered.await(5, TimeUnit.SECONDS)).isTrue();
    assertThat(threads.get()).isEqualTo(1);
  }

  @Test
  void skipsAStaleSendWhenRecoveryAlreadyTookOverTheAttempt() {
    ScanTaskMessage message = message();
    when(dispatcher.isFirstSendPending(message.attemptId())).thenReturn(false);

    autoDispatcher.dispatchAfterCommit(message);
    commit();

    verify(dispatcher, timeout(5000)).isFirstSendPending(message.attemptId());
    verify(dispatcher, never()).dispatch(any(), any());
  }

  @Test
  void doesNotDispatchWhenTheTransactionRollsBack() throws Exception {
    autoDispatcher.dispatchAfterCommit(message());

    for (TransactionSynchronization sync :
        TransactionSynchronizationManager.getSynchronizations()) {
      sync.afterCompletion(TransactionSynchronization.STATUS_ROLLED_BACK);
    }

    Thread.sleep(200);
    verify(dispatcher, never()).dispatch(any(), any());
  }

  @Test
  void afterCommitNeverThrowsEvenWhenThePoolIsFull() throws Exception {
    CountDownLatch release = new CountDownLatch(1);
    when(dispatcher.dispatch(any(), any()))
        .thenAnswer(
            invocation -> {
              release.await();
              return ScanTaskDispatcher.Outcome.SENT;
            });
    try {
      // 스레드 4개와 대기열 200개를 모두 채운 뒤에도 afterCommit은 예외를 던지지 않는다.
      for (int i = 0; i < 4 + 200 + 10; i++) {
        autoDispatcher.dispatchAfterCommit(message());
      }
      assertThatCode(this::commit).doesNotThrowAnyException();
    } finally {
      release.countDown();
    }
  }

  @Test
  void aFailingDispatcherDoesNotEscapeTheWorkerThread() {
    when(dispatcher.dispatch(any(), any())).thenThrow(new IllegalStateException("boom"));
    ScanTaskMessage message = message();

    autoDispatcher.dispatchAfterCommit(message);
    commit();

    verify(dispatcher, timeout(5000)).dispatch(message, "auto_scan");
  }

  private void commit() {
    for (TransactionSynchronization sync :
        java.util.List.copyOf(TransactionSynchronizationManager.getSynchronizations())) {
      sync.afterCommit();
    }
    TransactionSynchronizationManager.clearSynchronization();
    TransactionSynchronizationManager.initSynchronization();
  }

  private static ScanTaskMessage message() {
    return new ScanTaskMessage(
        "1.0.0",
        ScanTaskMessage.TASK_KIND,
        UUID.randomUUID(),
        UUID.randomUUID(),
        UUID.randomUUID(),
        UUID.randomUUID(),
        "a".repeat(64),
        10,
        1,
        3,
        Instant.now());
  }
}
