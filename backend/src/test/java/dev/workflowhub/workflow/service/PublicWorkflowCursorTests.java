package dev.workflowhub.workflow.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.workflowhub.workflow.service.PublicWorkflowQueryService.Cursor;
import dev.workflowhub.workflow.service.PublicWorkflowQueryService.Item;
import dev.workflowhub.workflow.service.PublicWorkflowQueryService.Sort;
import dev.workflowhub.workflow.service.PublicWorkflowQueryService.VersionSummary;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class PublicWorkflowCursorTests {
  private static final UUID WORKFLOW = UUID.fromString("0b6a8d7e-2f4c-4e0a-9a43-1d1f5c3e7a10");
  private static final UUID VERSION = UUID.fromString("5d2f7c1a-8b3e-4c6d-a1f0-9e4b2c7d8a33");
  private static final Instant CREATED_AT = Instant.parse("2026-11-22T04:15:30.123456Z");
  private static final Instant UPDATED_AT = Instant.parse("2026-11-25T09:00:00.123456Z");
  private static final Item ITEM =
      new Item(
          WORKFLOW,
          "🙋:공개 워크플로",
          CREATED_AT,
          new VersionSummary(VERSION, "v2", UPDATED_AT, UPDATED_AT));

  @Test
  void bindsCursorPositionToItsSort() {
    assertThat(Cursor.decode(Sort.NAME, Cursor.encode(Sort.NAME, ITEM)))
        .isEqualTo(new Cursor(ITEM.title(), WORKFLOW));
    assertThat(Cursor.decode(Sort.CREATED_AT, Cursor.encode(Sort.CREATED_AT, ITEM)))
        .isEqualTo(new Cursor(CREATED_AT.atOffset(ZoneOffset.UTC), WORKFLOW));
    assertThat(Cursor.decode(Sort.UPDATED_AT, Cursor.encode(Sort.UPDATED_AT, ITEM)))
        .isEqualTo(new Cursor(UPDATED_AT.atOffset(ZoneOffset.UTC), WORKFLOW));

    assertThatThrownBy(() -> Cursor.decode(Sort.CREATED_AT, Cursor.encode(Sort.UPDATED_AT, ITEM)))
        .isInstanceOfSatisfying(
            WorkflowQueryException.class, e -> assertThat(e.code()).isEqualTo("INVALID_CURSOR"));
  }

  @Test
  void rejectsMalformedNameCursor() {
    for (String token :
        new String[] {
          "", "name.", "name.???", Cursor.encode(Sort.NAME, ITEM) + "=", "name." + "a".repeat(1200)
        }) {
      assertThatThrownBy(() -> Cursor.decode(Sort.NAME, token))
          .isInstanceOfSatisfying(
              WorkflowQueryException.class, e -> assertThat(e.code()).isEqualTo("INVALID_CURSOR"));
    }
  }
}
