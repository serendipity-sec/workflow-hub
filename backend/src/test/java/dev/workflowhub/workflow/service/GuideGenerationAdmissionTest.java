package dev.workflowhub.workflow.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

class GuideGenerationAdmissionTest {
  @Test
  void nullCharacterRejectedBeforeScanner() {
    var guides = mock(WorkflowGuideService.class);
    var scanner = mock(GuideSecretScanner.class);
    var admission = new GuideGenerationAdmission(guides, scanner);
    var e =
        assertThrows(
            GuideException.class, () -> admission.update("owner", "workflow", "version", "a\0b"));
    assertEquals(HttpStatus.UNPROCESSABLE_ENTITY, e.status());
    assertEquals("INVALID_GUIDE", e.code());
    verifyNoInteractions(scanner);
    verify(guides, never()).update(anyString(), anyString(), anyString(), anyString(), any());
  }

  @Test
  void saturationRejectsAndPermitsAreReleased() throws Exception {
    var guides = mock(WorkflowGuideService.class);
    var scanner = mock(GuideSecretScanner.class);
    var admission = new GuideGenerationAdmission(guides, scanner);
    var entered = new java.util.concurrent.CountDownLatch(4);
    var release = new java.util.concurrent.CountDownLatch(1);
    when(guides.generate(anyString(), anyString(), anyString(), anyBoolean()))
        .thenAnswer(
            invocation -> {
              entered.countDown();
              if (!release.await(10, java.util.concurrent.TimeUnit.SECONDS))
                throw new AssertionError("Timed out");
              return null;
            });
    try (var executor = java.util.concurrent.Executors.newFixedThreadPool(4)) {
      var futures = new java.util.ArrayList<java.util.concurrent.Future<?>>();
      try {
        for (int i = 0; i < 4; i++)
          futures.add(
              executor.submit(() -> admission.generate("owner", "workflow", "version", true)));
        assertTrue(entered.await(10, java.util.concurrent.TimeUnit.SECONDS));
        var error =
            assertThrows(
                GuideException.class,
                () -> admission.generate("owner", "workflow", "version", true));
        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, error.status());
      } finally {
        release.countDown();
      }
      for (var future : futures) future.get(10, java.util.concurrent.TimeUnit.SECONDS);
      assertDoesNotThrow(() -> admission.generate("owner", "workflow", "version", true));
    }
  }
}
