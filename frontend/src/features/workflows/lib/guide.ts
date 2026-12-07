import { ApiError } from '../../../shared/api/client';
import type { ScanRun } from '../../security/api/types';
import type {
  PublicWorkflowGuide,
  VersionGuide,
  VersionMetadata,
} from '../api/types';
import { describeWorkflowError } from './errorMessages';

/** Mandatory notices shown to the owner before requesting AI guide generation (#92, #93). */
export const GUIDE_CONSENT_ITEMS: readonly string[] = [
  '외부 AI 전송: 적용 안내 생성을 위해 허용 목록에 포함된 노드 종류, 파라미터 이름, 자격 증명 종류, 연결 구조와 정제된 검사 경고만 외부 AI(OpenAI)로 전송합니다. 원본 파라미터 값, pinData, 자격 증명 이름, URL과 탐지된 비밀값은 전송 전 제거하거나 가립니다.',
  'AI 안내의 오류 가능성: AI가 생성한 적용 안내는 틀리거나 실제 n8n 화면·버전과 다를 수 있으므로 생성 후 직접 검토·수정해야 합니다.',
  '검사 결과 우선: 적용 안내는 참고 설명일 뿐이며, 보안 검사 결과가 항상 우선합니다.',
];

/** Warning shown before generating AI guide over an existing (copied/edited) guide (#97). */
export const GUIDE_OVERWRITE_WARNING =
  '덮어쓰기 주의: 이 버전에 이미 저장된 적용 안내(작성자 수정 내용 포함)가 새 AI 생성 결과로 덮어쓰입니다.';

/** Warning banner shown to visitors reading an AI-generated guide on the public detail page (#93). */
export const GUIDE_PUBLIC_WARNING =
  'AI가 생성한 적용 안내는 틀리거나 실제 n8n 환경과 다를 수 있습니다. 사용하기 전에 보안 검사 결과를 우선 확인해 주세요.';

/** Warning banner shown for author-written (non-AI) guides so provenance and warning stay consistent. */
export const GUIDE_AUTHOR_WARNING =
  '적용 안내는 참고 설명일 뿐이며 실제 n8n 환경과 다를 수 있습니다. 사용하기 전에 보안 검사 결과를 우선 확인해 주세요.';

/** Returns whether an owner-view guide originated from AI generation (`generatedAt !== null`). */
export function isOwnerGuideAiGenerated(
  guide: Pick<VersionGuide, 'generatedAt'>,
): boolean {
  return guide.generatedAt !== null;
}

/** Selects the visitor-facing caution text matching whether the guide was AI-generated. */
export function guidePublicWarning(
  guide: Pick<PublicWorkflowGuide, 'aiGenerated'>,
): string {
  return guide.aiGenerated ? GUIDE_PUBLIC_WARNING : GUIDE_AUTHOR_WARNING;
}

/**
 * Explains why AI guide generation is currently disabled for a version, or
 * returns `null` when generation is allowed. Matches backend `WorkflowGuideService`:
 * download enabled + completed latest security scan.
 */
export function guideGenerationBlockReason(
  version: Pick<VersionMetadata, 'downloadEnabled'>,
  scan: Pick<ScanRun, 'executionStatus'> | null,
  options: { scanLoading?: boolean; scanError?: boolean } = {},
): string | null {
  if (!version.downloadEnabled) {
    return '이 버전의 다운로드 허용이 꺼져 있어 적용 안내를 생성할 수 없습니다. 다운로드 허용을 켠 뒤 다시 시도해 주세요.';
  }
  if (options.scanLoading) {
    return '보안 검사 상태를 확인하는 중입니다.';
  }
  if (options.scanError) {
    return '보안 검사 상태를 확인하지 못해 적용 안내를 생성할 수 없습니다. 잠시 후 다시 시도해 주세요.';
  }
  if (scan === null) {
    return '보안 검사가 완료되지 않아 적용 안내를 생성할 수 없습니다. 먼저 보안 검사를 실행해 완료해 주세요.';
  }
  if (scan.executionStatus === 'queued' || scan.executionStatus === 'running') {
    return '보안 검사가 진행 중입니다. 검사가 완료된 뒤 적용 안내를 생성할 수 있습니다.';
  }
  if (scan.executionStatus !== 'completed') {
    return '최신 보안 검사가 완료되지 않아 적용 안내를 생성할 수 없습니다. 검사를 다시 완료한 뒤 시도해 주세요.';
  }
  return null;
}

/**
 * Validates guide content before saving. Matches `GuideGenerationAdmission`:
 * non-blank and free of NUL characters; HTTP body limit (1 MiB) is enforced by server.
 */
export function validateGuideContent(content: string): string | null {
  if (content.trim() === '') {
    return '적용 안내 내용을 입력해 주세요.';
  }
  if (content.includes('\0')) {
    return '적용 안내에 허용되지 않는 제어 문자(NUL)가 포함되어 있습니다.';
  }
  return null;
}

/** Human-readable provenance badges shown on public and owner guide views. */
export function guideProvenanceTags(
  guide: Pick<PublicWorkflowGuide, 'aiGenerated' | 'authorEdited'>,
): string[] {
  const tags: string[] = [];
  if (guide.aiGenerated) tags.push('AI 생성');
  else tags.push('작성자 작성');
  tags.push(guide.authorEdited ? '작성자 수정됨' : '작성자 미수정');
  return tags;
}

const GUIDE_MESSAGES_BY_CODE: Record<string, string> = {
  COMPLETED_SCAN_REQUIRED:
    '보안 검사가 완료된 버전에서만 적용 안내를 생성할 수 있습니다.',
  VERSION_DOWNLOAD_DISABLED:
    '다운로드가 비활성화된 버전은 적용 안내를 생성할 수 없습니다. 다운로드 허용을 켠 뒤 다시 시도해 주세요.',
  GUIDE_ALREADY_GENERATED:
    '이 버전은 이미 AI 적용 안내를 생성했습니다. 아래 편집 화면에서 직접 수정해 주세요.',
  GUIDE_CONSENT_REQUIRED:
    '외부 AI 전송 및 주의 사항에 동의해야 적용 안내를 생성할 수 있습니다.',
  GUIDE_GENERATION_UNAVAILABLE:
    '외부 AI 서비스 호출에 실패했거나 현재 생성 요청이 몰려 있습니다. 생성 횟수는 소모되지 않았으니 잠시 후 다시 시도해 주세요.',
  GUIDE_INPUT_HASH_MISMATCH:
    '워크플로 파일이 최신 보안 검사 대상과 일치하지 않아 생성할 수 없습니다. 보안 검사를 다시 완료한 뒤 시도해 주세요.',
  GUIDE_INPUT_CHANGED:
    '생성 중 워크플로 또는 보안 검사 결과가 바뀌어 저장하지 않았습니다. 생성 횟수는 소모되지 않았으니 다시 시도해 주세요.',
  GUIDE_SECRET_DETECTED:
    '안내 내용에서 비밀값으로 보이는 문자열이 감지되어 저장할 수 없습니다. 키·토큰·비밀번호를 제거한 뒤 다시 저장해 주세요.',
  GUIDE_SECRET_SCAN_UNAVAILABLE:
    '비밀값 검사기를 지금 사용할 수 없어 저장하지 못했습니다. 잠시 후 다시 시도해 주세요.',
  INVALID_GUIDE:
    '적용 안내 내용이 비어 있거나 허용되지 않는 문자가 포함되어 있습니다.',
  GUIDE_BUSY:
    '이 버전의 다른 적용 안내 작업이 진행 중입니다. 잠시 후 다시 시도해 주세요.',
  GUIDE_CHANGED:
    '비밀값 검사 중 다른 곳에서 적용 안내가 변경되어 저장하지 않았습니다. 최신 안내를 확인한 뒤 다시 저장해 주세요.',
  GUIDE_COPY_UNAVAILABLE:
    '이전 버전 안내를 복사할 수 없습니다. 대상 버전에 이미 안내가 있거나 선택한 이전 버전에 안내가 없을 수 있습니다.',
  GUIDE_REQUEST_TOO_LARGE:
    '요청 본문이 허용 크기(1 MiB)를 넘었습니다. 내용을 줄여 다시 시도해 주세요.',
  GUIDE_NOT_FOUND:
    '적용 안내를 찾을 수 없습니다. 먼저 적용 안내를 생성하거나 이전 버전에서 복사해 주세요.',
  STORAGE_UNAVAILABLE:
    '워크플로 또는 검사 보고서를 불러오지 못했습니다. 잠시 후 다시 시도해 주세요.',
};

/** Maps guide generation/copy/save server error codes into Korean user guidance. */
export function describeGuideError(error: unknown): string {
  if (error instanceof ApiError && error.code) {
    const known = GUIDE_MESSAGES_BY_CODE[error.code];
    if (known) return known;
  }
  return describeWorkflowError(error);
}
