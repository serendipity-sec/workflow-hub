package dev.workflowhub.common.events;

import java.util.UUID;

/**
 * 새 워크플로 버전(v1 업로드 또는 MINOR/MAJOR 등록) 행이 만들어진 트랜잭션 안에서 발행하는 도메인 이벤트. 보안 검사 등 다른 도메인이 같은 트랜잭션에서 후속
 * 작업을 만들 수 있게 한다. 멱등 재시도로 기존 결과를 돌려주는 경로에서는 발행하지 않는다.
 */
public record WorkflowVersionRegisteredEvent(
    UUID workflowId, UUID versionId, String contentSha256, long sizeBytes) {}
