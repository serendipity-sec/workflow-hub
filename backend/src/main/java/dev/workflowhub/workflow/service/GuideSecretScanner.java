package dev.workflowhub.workflow.service;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class GuideSecretScanner {
  private static final Logger log = LoggerFactory.getLogger(GuideSecretScanner.class);
  private final String executable;

  public GuideSecretScanner(@Value("${GITLEAKS_EXECUTABLE:gitleaks}") String executable) {
    this.executable = executable;
  }

  public boolean containsSecrets(String content) {
    Path dir = null;
    Process process = null;
    try {
      dir = Files.createTempDirectory("guide-secret-scan-");
      Path config = dir.resolve("config.toml"), ignore = dir.resolve("ignore");
      Files.writeString(config, "[extend]\nuseDefault = true\n");
      Files.writeString(ignore, "");
      ProcessBuilder builder =
          new ProcessBuilder(
              executable,
              "stdin",
              "--config",
              config.toString(),
              "--gitleaks-ignore-path",
              ignore.toString(),
              "--redact=100",
              "--exit-code=2",
              "--ignore-gitleaks-allow",
              "--max-decode-depth=0",
              "--no-banner",
              "--no-color",
              "--log-level=fatal",
              "--timeout",
              "30");
      builder
          .directory(dir.toFile())
          .redirectOutput(ProcessBuilder.Redirect.DISCARD)
          .redirectError(ProcessBuilder.Redirect.DISCARD);
      builder
          .environment()
          .keySet()
          .removeIf(k -> k.toUpperCase(Locale.ROOT).startsWith("GITLEAKS_"));
      process = builder.start();
      Process target = process;
      AtomicReference<IOException> failure = new AtomicReference<>();
      Thread writer =
          Thread.ofVirtual()
              .start(
                  () -> {
                    try (var stream = target.getOutputStream()) {
                      stream.write(
                          "__WORKFLOW_SCAN_TEXT_HEADER__\n".getBytes(StandardCharsets.UTF_8));
                      stream.write(content.getBytes(StandardCharsets.UTF_8));
                    } catch (IOException e) {
                      failure.set(e);
                    }
                  });
      if (!process.waitFor(35, TimeUnit.SECONDS)) {
        log.error("event=workflow.guide.secret_scan_failed reason=timeout");
        throw new IllegalStateException("Secret scan unavailable");
      }
      writer.join(1000);
      if (writer.isAlive() || failure.get() != null) {
        log.error("event=workflow.guide.secret_scan_failed reason=stdin_write");
        throw new IllegalStateException("Secret scan unavailable");
      }
      return switch (process.exitValue()) {
        case 0 -> false;
        case 2 -> true;
        default -> {
          log.error(
              "event=workflow.guide.secret_scan_failed reason=exit_code exitCode={}",
              process.exitValue());
          throw new IllegalStateException("Secret scan unavailable");
        }
      };
    } catch (IOException e) {
      log.error(
          "event=workflow.guide.secret_scan_failed reason=start errorType={}",
          e.getClass().getSimpleName());
      throw new IllegalStateException("Secret scan unavailable");
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException("Secret scan unavailable");
    } finally {
      if (process != null && process.isAlive()) process.destroyForcibly();
      if (dir != null)
        try {
          Files.deleteIfExists(dir.resolve("config.toml"));
          Files.deleteIfExists(dir.resolve("ignore"));
          Files.deleteIfExists(dir);
        } catch (IOException ignored) {
        }
    }
  }
}
