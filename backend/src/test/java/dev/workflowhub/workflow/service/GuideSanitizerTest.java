package dev.workflowhub.workflow.service;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

class GuideSanitizerTest {
  @Test
  void removesUntrustedValuesAndPreservesSafeStructure() {
    var mapper = JsonMapper.builder().build();
    var sanitizer = new GuideSanitizer(mapper);
    var workflow =
        """
      {"nodes":[{"name":"secret-node","type":"n8n-nodes-base.httpRequest","parameters":{"url":"https://private.example/a","method":"private-token","apiKey-EXPOSED":"private-secret"},"credentials":{"httpHeaderAuth":{"name":"secret-credential"}}},{"name":"second","type":"n8n-nodes-base.secret-token","parameters":{}}],"pinData":{"secret-node":[{"secret":"EXPOSED"}]},"connections":{"secret-node":{"main":[[{"node":"second","type":"main","index":0}]]}}}
      """;
    String output =
        sanitizer.sanitize(
            mapper.readTree(workflow),
            mapper.readTree("{\"findingCount\":2,\"headline\":\"secret-warning\"}"));
    assertFalse(output.contains("private"));
    assertFalse(output.contains("secret"));
    assertFalse(output.contains("EXPOSED"));
    assertTrue(output.contains("httpRequest"));
    assertTrue(output.contains("httpHeaderAuth"));
    assertTrue(output.contains("findingCount"));
    assertTrue(output.contains("\"to\":1"));
  }

  @Test
  void allowsOnlyKnownFindingCategoriesAndSeverity() {
    var mapper = JsonMapper.builder().build();
    var sanitizer = new GuideSanitizer(mapper);
    var warnings =
        mapper.readTree(
            """
       {"findings":[{"category":"secrets","severity":"high","title":"privateValue"},
       {"category":"privateValue","severity":"high"}, {"category":"sql","severity":"privateValue"}]}
       """);
    String output = sanitizer.sanitize(mapper.readTree("{}"), warnings);
    assertTrue(output.contains("secrets"));
    assertTrue(output.contains("high"));
    assertFalse(output.contains("privateValue"));
    assertFalse(output.contains("sql"));
  }
}
