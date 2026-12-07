package dev.workflowhub.workflow.service;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class OpenAiGuideClientTest {
  @Test
  void malformedResponseIsMappedToSafeError() {
    var client = new OpenAiGuideClient(JsonMapper.builder().build(), "test");
    var failure =
        assertThrows(
            OpenAiGuideClient.GuideGenerationUnavailableException.class,
            () -> client.parseResponse("{invalid secret"));
    assertEquals("Guide generation unavailable", failure.getMessage());
    assertNull(failure.getCause());
  }

  @Test
  void invalidKeyIsMappedToSafeError() {
    var client = new OpenAiGuideClient(JsonMapper.builder().build(), "synthetic-key\ninvalid");
    var failure =
        assertThrows(
            OpenAiGuideClient.GuideGenerationUnavailableException.class,
            () -> client.generate("{}"));
    assertEquals("Guide generation unavailable", failure.getMessage());
    assertNull(failure.getCause());
  }

  @Test
  void invalidOutputIsRejected() {
    var client = new OpenAiGuideClient(JsonMapper.builder().build(), "test");
    for (String invalid : java.util.List.of("123", "null", "\"   \"", "\"a\\u0000b\"")) {
      String body =
          "{\"status\":\"completed\",\"output\":[{\"content\":[{\"type\":\"output_text\",\"text\":"
              + invalid
              + "}]}]}";
      assertThrows(
          OpenAiGuideClient.GuideGenerationUnavailableException.class,
          () -> client.parseResponse(body));
    }
  }

  @Test
  void outputAboveLengthCapIsRejectedAndAtCapIsAccepted() {
    var client = new OpenAiGuideClient(JsonMapper.builder().build(), "test");
    String at = "a".repeat(OpenAiGuideClient.MAX_GUIDE_CHARS);
    String over = at + "a";
    assertEquals(at, client.parseResponse(response(at)));
    assertThrows(
        OpenAiGuideClient.GuideGenerationUnavailableException.class,
        () -> client.parseResponse(response(over)));
  }

  private static String response(String text) {
    return "{\"status\":\"completed\",\"output\":[{\"content\":[{\"type\":\"output_text\",\"text\":\""
        + text
        + "\"}]}]}";
  }
}
