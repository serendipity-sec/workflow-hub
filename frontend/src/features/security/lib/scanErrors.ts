import { ApiError } from '../../../shared/api/client';
import type { ScanError } from '../api/types';

const REQUEST_MESSAGES: Record<string, string> = {
  UNAUTHORIZED: '로그인이 필요하거나 만료되었습니다. 다시 로그인해 주세요.',
  WORKFLOW_VERSION_NOT_FOUND:
    '버전을 찾을 수 없습니다. 이미 삭제되었을 수 있습니다.',
  SCAN_RUN_NOT_FOUND: '검사 기록을 찾을 수 없습니다.',
  VERSION_HASH_UNAVAILABLE:
    '이 버전은 파일 해시가 기록되지 않아 검사할 수 없습니다. 새 버전으로 다시 등록해 주세요.',
  SCAN_FILE_TOO_LARGE: '파일이 검사 한도(256 KiB)를 넘어 검사할 수 없습니다.',
  SCAN_ALREADY_IN_PROGRESS: '이미 진행 중인 검사가 있습니다.',
  SCAN_NOT_CANCELLABLE: '이미 끝난 검사라 취소할 수 없습니다.',
  SCAN_DISPATCH_UNAVAILABLE:
    '검사 요청을 큐에 넣지 못했습니다. 잠시 후 다시 시도해 주세요.',
  SCAN_REPORT_NOT_AVAILABLE: '상세 리포트가 아직 없습니다.',
  STORAGE_UNAVAILABLE:
    '결과 저장소에 일시적인 문제가 있습니다. 잠시 후 다시 시도해 주세요.',
  INVALID_IDEMPOTENCY_KEY:
    '요청 식별값이 올바르지 않습니다. 다시 시도해 주세요.',
  IDEMPOTENCY_KEY_CONFLICT:
    '같은 요청 식별값이 다른 버전에 쓰였습니다. 다시 시도해 주세요.',
};

function withRequestId(message: string, requestId?: string): string {
  return requestId ? `${message} (요청 ID: ${requestId})` : message;
}

/** Turns a thrown value from a scan call into a short Korean sentence. */
export function describeScanError(error: unknown): string {
  if (error instanceof ApiError) {
    const known = error.code ? REQUEST_MESSAGES[error.code] : undefined;
    if (known) return known;
    if (error.status === 401) return REQUEST_MESSAGES.UNAUTHORIZED;
    // A 404 without a known code is not "version deleted": the server did not
    // recognise the scan route at all (for example an older backend).
    if (error.status === 404) {
      return withRequestId(
        '검사 기능을 찾을 수 없습니다. 서버 버전을 확인해 주세요.',
        error.requestId,
      );
    }
    return withRequestId(
      '검사 요청을 처리하지 못했습니다. 잠시 후 다시 시도해 주세요.',
      error.requestId,
    );
  }
  return '서버에 연결하지 못했습니다. 네트워크를 확인하고 다시 시도해 주세요.';
}

const FAILURE_MESSAGES: Record<string, string> = {
  hash_mismatch: '검사 중 받은 파일이 기록된 파일과 달라 검사를 중단했습니다.',
  assessment_timeout: '분석이 허용 시간을 넘겨 중단되었습니다.',
  depth_limit: '워크플로의 중첩이 검사 한도를 넘었습니다.',
  graph_limit: '노드·연결 수가 검사 한도를 넘었습니다.',
  scan_dispatch_failed: '검사 작업을 시작하지 못했습니다.',
};

const SKIP_MESSAGES: Record<string, string> = {
  file_too_large:
    '파일이 검사 한도(256 KiB)를 넘어 검사하지 않았습니다. 파일을 줄이거나 한도가 올라간 뒤 다시 검사해 주세요.',
};

/** Why a scan was not started, from `skipReason`. Unknown reasons get a generic line. */
export function describeSkipReason(skipReason: string | null): string {
  const known = skipReason ? SKIP_MESSAGES[skipReason] : undefined;
  return known ?? '이 버전은 검사하지 않았습니다.';
}

/** Why a scan failed or timed out, from the server's `error.code`. Unknown codes get a generic line. */
export function describeScanFailure(error: ScanError | null): string {
  const known = error ? FAILURE_MESSAGES[error.code] : undefined;
  return known ?? '검사를 끝내지 못했습니다.';
}

/**
 * `retryable` is the server's own automatic retry: false means it will not try
 * this run again. A person can always start a new scan, so say both apart.
 */
export function describeScanRetry(error: ScanError | null): string {
  if (!error) return '새 검사를 요청할 수 있습니다.';
  return error.retryable
    ? '일시적인 문제일 수 있습니다. 잠시 후 새 검사를 요청해 보세요.'
    : '같은 검사를 자동으로 다시 시도하지 않습니다. 원인을 확인한 뒤 새 검사를 직접 요청할 수 있습니다.';
}
