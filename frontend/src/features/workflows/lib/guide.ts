import { ApiError } from '../../../shared/api/client';
import type { ScanRun } from '../../security/api/types';
import type { PublicWorkflowGuide, VersionMetadata } from '../api/types';
import { describeWorkflowError } from './errorMessages';

/** Mandatory notices shown to the owner before requesting AI guide generation (#92, #93). */
export const GUIDE_CONSENT_ITEMS: readonly string[] = [
  '외부 AI 전송: 적용 안내 생성을 위해 노드 종류, 파라미터 이름, 자격 증명 종류, 연결 구조와 검사 경고만 정제해 외부 AI(OpenAI)로 전송합니다. 원본 파라미터 값, pinData, 자격 증명 이름, URL과 탐지된 비밀값은 전송 전 제거하거나 가립니다.',
  'AI 안내의 오류 가능성: AI가 생성한 적용 안내는 틀리거나 실제 n8n 화면·버전과 다를 수 있으므로 생성 후 직접 검토·수정해야 합니다.',
  '검사 결과 우선: 적용 안내는 참고 설명일 뿐이며, 보안 검사 결과가 항상 우선합니다.',
];

/** Warning banner shown to visitors reading an AI-generated guide on the public detail page (#93). */
export const GUIDE_PUBLIC_WARNING =
  'AI가 생성한 적용 안내는 틀리거나 실제 n8n 환경과 다를 수 있습니다. 사용하기 전에 보안 검사 결과를 우선 확인해 주세요.';

/** Warning banner shown for author-written (non-AI) guides so provenance and warning stay consistent. */
export const GUIDE_AUTHOR_WARNING =
  '적용 안내는 참고 설명일 뿐이며 실제 n8n 환경과 다를 수 있습니다. 사용하기 전에 보안 검사 결과를 우선 확인해 주세요.';

/** Selects the visitor-facing caution text matching whether the guide was AI-generated. */
export function guidePublicWarning(
  guide: Pick<PublicWorkflowGuide, 'aiGenerated'>,
): string {
  return guide.aiGenerated ? GUIDE_PUBLIC_WARNING : GUIDE_AUTHOR_WARNING;
}

/**
 * Explains why AI guide generation is currently disabled for a version, or
 * returns `null` when generation is allowed. Mirrors backend #92 rules:
 * completed security scan + download enabled.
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

/** Validates guide content before saving. Maximum length is enforced by the server/DB (#92). */
export function validateGuideContent(contentMarkdown: string): string | null {
  if (contentMarkdown.trim() === '') {
    return '적용 안내 내용을 입력해 주세요.';
  }
  return null;
}

/** Human-readable provenance badges shown on public and owner guide views. */
export function guideProvenanceTags(
  guide: Pick<PublicWorkflowGuide, 'aiGenerated' | 'editedByAuthor'>,
): string[] {
  const tags: string[] = [];
  if (guide.aiGenerated) tags.push('AI 생성');
  else tags.push('작성자 작성');
  tags.push(guide.editedByAuthor ? '작성자 수정됨' : '작성자 미수정');
  return tags;
}

const GUIDE_MESSAGES_BY_CODE: Record<string, string> = {
  GUIDE_SCAN_NOT_COMPLETED:
    '보안 검사가 완료된 버전에서만 적용 안내를 생성할 수 있습니다.',
  GUIDE_DOWNLOAD_DISABLED:
    '다운로드가 비활성화된 버전은 적용 안내를 생성할 수 없습니다. 다운로드 허용을 켠 뒤 다시 시도해 주세요.',
  VERSION_DOWNLOAD_DISABLED:
    '다운로드가 비활성화된 버전은 적용 안내를 생성할 수 없습니다. 다운로드 허용을 켠 뒤 다시 시도해 주세요.',
  GUIDE_ALREADY_GENERATED:
    '이 버전은 이미 AI 적용 안내를 생성했습니다. 아래 편집 화면에서 직접 수정해 주세요.',
  GUIDE_SECRET_DETECTED:
    '안내 내용에서 비밀값으로 보이는 문자열이 감지되어 저장할 수 없습니다. 키·토큰·비밀번호를 제거한 뒤 다시 저장해 주세요.',
  GUIDE_CONSENT_REQUIRED:
    '외부 AI 전송 및 주의 사항에 동의해야 적용 안내를 생성할 수 있습니다.',
  GUIDE_CONTENT_REQUIRED: '적용 안내 내용을 입력해 주세요.',
  GUIDE_CONTENT_EMPTY: '적용 안내 내용을 입력해 주세요.',
  GUIDE_CONTENT_TOO_LONG:
    '안내 내용이 저장 가능한 최대 길이를 넘었습니다. 내용을 줄여 다시 저장해 주세요.',
  GUIDE_LLM_UNAVAILABLE:
    '외부 AI 서비스 호출에 실패했습니다. 생성 횟수는 소모되지 않았으니 잠시 후 다시 시도해 주세요.',
  LLM_PROVIDER_UNAVAILABLE:
    '외부 AI 서비스 호출에 실패했습니다. 생성 횟수는 소모되지 않았으니 잠시 후 다시 시도해 주세요.',
  GUIDE_GENERATION_FAILED:
    '적용 안내 생성에 실패했습니다. 생성 횟수는 소모되지 않았으니 잠시 후 다시 시도해 주세요.',
  GUIDE_NOT_FOUND:
    '적용 안내를 찾을 수 없습니다. 먼저 적용 안내를 생성해 주세요.',
};

/** Maps guide generation/save server error codes into Korean user guidance. */
export function describeGuideError(error: unknown): string {
  if (error instanceof ApiError && error.code) {
    const known = GUIDE_MESSAGES_BY_CODE[error.code];
    if (known) return known;
  }
  return describeWorkflowError(error);
}
