package dev.workflowhub.analysis.queue;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

/** 버전 등록이 자동으로 시작하는 검사(#62)가 실제 SQS를 호출하지 않게 인메모리 큐로 바꾼다. */
@TestConfiguration(proxyBeanMethods = false)
public class InMemoryScanQueueConfiguration {
  @Bean
  @Primary
  InMemoryScanTaskQueue inMemoryScanTaskQueue() {
    return new InMemoryScanTaskQueue();
  }
}
