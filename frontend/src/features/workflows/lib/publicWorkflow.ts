import type { PublicScanSummary, PublicSort } from '../api/types';
import { REDISTRIBUTION_OPTIONS, isWebUrl } from './publication';

export const DEFAULT_PUBLIC_SORT: PublicSort = 'name';

export const PUBLIC_SORT_OPTIONS: { value: PublicSort; label: string }[] = [
  { value: 'name', label: '이름순' },
  { value: 'createdAt', label: '생성일순' },
  // `updatedAt` orders by the registration time of the representative published
  // version, not by the last edit of the workflow, so the label says so.
  { value: 'updatedAt', label: '최신 공개 버전 등록일순' },
];

/** The sort in the address, or the default when it is missing or unknown. */
export function parsePublicSort(value: string | null): PublicSort {
  const option = PUBLIC_SORT_OPTIONS.find((item) => item.value === value);
  return option ? option.value : DEFAULT_PUBLIC_SORT;
}

export function publicWorkflowPath(workflowId: string): string {
  return `/workflows/${encodeURIComponent(workflowId)}`;
}

/** The address of one published version, used by the version switcher. */
export function publicVersionPath(
  workflowId: string,
  versionId: string,
): string {
  return `${publicWorkflowPath(workflowId)}/versions/${encodeURIComponent(versionId)}`;
}

/**
 * Short Korean texts for the scan codes. None of them says the workflow is safe,
 * and a code the screen does not know reads as "cannot be checked".
 */
export function coverageLabel(code: string): string {
  switch (code) {
    case 'checked':
      return '지원 범위를 모두 분석했습니다';
    case 'partial':
      return '일부만 분석했습니다';
    case 'unsupported':
      return '지원하지 않는 부분이 있어 분석하지 못했습니다';
    default:
      return '분석 범위를 확인할 수 없습니다';
  }
}

export function freshnessLabel(code: string): string {
  switch (code) {
    case 'current':
      return '공개 당시 최신 검사 규칙으로 검사했습니다';
    case 'outdated':
      return '공개 당시 이전 검사 규칙으로 검사했습니다';
    default:
      return '검사 규칙의 최신성을 확인할 수 없습니다';
  }
}

export function policyLabel(decision: string): string {
  switch (decision) {
    case 'allow':
      return '공개 기준을 충족했습니다';
    case 'review':
      return '경고와 함께 공개했습니다';
    case 'block':
      return '공개 기준에 맞지 않습니다';
    default:
      return '판정을 확인할 수 없습니다';
  }
}

export function redistributionLabel(type: string): string {
  return (
    REDISTRIBUTION_OPTIONS.find((option) => option.value === type)?.label ??
    type
  );
}

/**
 * The owner's source address when it is safe to link: http or https, no
 * account in it. Anything else is not shown as a link.
 */
export function safeSourceUrl(value: string | null): string | null {
  const url = value?.trim();
  return url && isWebUrl(url) ? url : null;
}

export function sourceHost(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}

/** Whether the screen must point out the limits of the scan (partial, warning, findings). */
export function hasScanCaution(summary: PublicScanSummary): boolean {
  return (
    summary.analysisCoverage !== 'checked' ||
    summary.policy.warning ||
    summary.findingCount > 0 ||
    summary.analysisGapCount > 0
  );
}
