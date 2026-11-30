package dev.workflowhub.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ScanFreshnessTests {
  @Test
  void isCurrentWhenBothVersionsMatchTheConfiguredOnes() {
    assertThat(ScanFreshness.evaluate("completed", "e2", "r2", "e2", "r2")).isEqualTo("current");
  }

  @Test
  void isOutdatedWhenEitherVersionDiffers() {
    assertThat(ScanFreshness.evaluate("completed", "e1", "r2", "e2", "r2")).isEqualTo("outdated");
    assertThat(ScanFreshness.evaluate("completed", "e2", "r1", "e2", "r2")).isEqualTo("outdated");
    assertThat(ScanFreshness.evaluate("completed", "e1", "r1", "e2", "r2")).isEqualTo("outdated");
  }

  @ParameterizedTest
  @ValueSource(
      strings = {"queued", "running", "failed", "timed_out", "cancelled", "skipped", "unexpected"})
  void isUnknownUnlessTheRunCompleted(String status) {
    assertThat(ScanFreshness.evaluate(status, "e2", "r2", "e2", "r2")).isEqualTo("unknown");
    assertThat(ScanFreshness.evaluate(status, "e1", "r1", "e2", "r2")).isEqualTo("unknown");
  }

  @Test
  void isUnknownWhenAConfiguredVersionIsBlank() {
    assertThat(ScanFreshness.evaluate("completed", "e2", "r2", "", "r2")).isEqualTo("unknown");
    assertThat(ScanFreshness.evaluate("completed", "e2", "r2", "e2", "  ")).isEqualTo("unknown");
    assertThat(ScanFreshness.evaluate("completed", "e2", "r2", null, "r2")).isEqualTo("unknown");
    assertThat(ScanFreshness.evaluate("completed", "e2", "r2", "e2", null)).isEqualTo("unknown");
    assertThat(ScanFreshness.evaluate("completed", "e2", "r2", "", "")).isEqualTo("unknown");
  }

  @Test
  void isUnknownWhenTheRunHasNoRecordedVersion() {
    assertThat(ScanFreshness.evaluate("completed", null, "r2", "e2", "r2")).isEqualTo("unknown");
    assertThat(ScanFreshness.evaluate("completed", "e2", null, "e2", "r2")).isEqualTo("unknown");
    assertThat(ScanFreshness.evaluate("completed", null, null, "e2", "r2")).isEqualTo("unknown");
  }
}
