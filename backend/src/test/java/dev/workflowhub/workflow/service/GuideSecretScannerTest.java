package dev.workflowhub.workflow.service;

import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class GuideSecretScannerTest {
  @Test
  void missingScannerFailsClosed() {
    var scanner = new GuideSecretScanner("no-such-gitleaks-executable-922774");
    assertThrows(IllegalStateException.class, () -> scanner.containsSecrets("example"));
  }
}
