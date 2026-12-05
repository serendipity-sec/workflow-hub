import type { FindingCard, ScanRun, ServiceReport } from '../api/types';

/**
 * What the screen shows for a scan (docs/SCAN_API_CONTRACT.md, truth table 4.3).
 * Zero findings is only reported when the scan completed AND covered everything
 * it supports; anything less is `partial`, so a gap can never read as "nothing
 * found".
 */
export type ScanViewKind =
  | 'none'
  | 'queued'
  | 'running'
  | 'zero_findings'
  | 'findings'
  | 'partial'
  | 'failed'
  | 'timed_out'
  | 'cancelled'
  | 'skipped'
  | 'dispatch_failed';

export function classifyScan(run: ScanRun | null): ScanViewKind {
  if (!run) return 'none';
  switch (run.executionStatus) {
    case 'queued':
      return 'queued';
    case 'running':
      return 'running';
    case 'failed':
      // Contract 4.3: the request could not be put on the queue (#62 splits this row).
      return run.error?.code === 'scan_dispatch_failed'
        ? 'dispatch_failed'
        : 'failed';
    case 'timed_out':
      return 'timed_out';
    case 'cancelled':
      return 'cancelled';
    case 'skipped':
      return 'skipped';
    case 'completed': {
      const { summary } = run;
      // A completed scan without a summary or with any gap is never "zero".
      if (
        run.analysisCoverage !== 'checked' ||
        !summary ||
        summary.analysisGapCount > 0
      ) {
        return 'partial';
      }
      return summary.findingCount > 0 ? 'findings' : 'zero_findings';
    }
  }
}

/** Keep polling only while the scan can still change. */
export function shouldPoll(run: ScanRun | null): boolean {
  const kind = classifyScan(run);
  return kind === 'queued' || kind === 'running';
}

/** A new scan can be requested when there is none or the last one ended. */
export function canRequestScan(run: ScanRun | null): boolean {
  return !shouldPoll(run);
}

/** Short Korean label per kind. None of them states that the workflow is safe. */
export const SCAN_VIEW_LABEL: Record<ScanViewKind, string> = {
  none: '아직 검사하지 않았습니다',
  queued: '검사 대기 중',
  running: '검사 중',
  zero_findings: '지원 범위에서 탐지된 위험 후보 없음',
  findings: '위험 후보가 있습니다',
  partial: '일부만 분석했습니다',
  failed: '검사에 실패했습니다',
  timed_out: '검사 시간이 초과되었습니다',
  cancelled: '검사가 취소되었습니다',
  skipped: '검사하지 않았습니다',
  dispatch_failed: '검사를 시작하지 못했습니다',
};

export type FileMatch = 'same' | 'different' | 'unknown';

/**
 * Whether the scan covered the file this version has now. `unknown` when the
 * version has no recorded hash (versions registered before #29).
 */
export function compareFileHash(
  scannedSha256: string,
  versionSha256: string | null,
): FileMatch {
  if (!versionSha256) return 'unknown';
  return scannedSha256.toLowerCase() === versionSha256.toLowerCase()
    ? 'same'
    : 'different';
}

/** How many risk candidates the short summary lists; the rest is in the full report. */
export const SUMMARY_FINDING_LIMIT = 3;

const SEVERITY_RANK: Record<FindingCard['severity'], number> = {
  high: 0,
  medium: 1,
  low: 2,
  info: 3,
};

export type FindingSummary = {
  shown: FindingCard[];
  /** Risk candidates not listed, including ones the report itself cut for size. */
  remaining: number;
};

/**
 * The first few risk candidates, most severe first. Candidates of the same
 * severity keep the order of the report (the contract does not sort them, and
 * `Array.prototype.sort` is stable).
 */
export function summarizeFindings(report: ServiceReport): FindingSummary {
  const shown = [...report.findings]
    .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity])
    .slice(0, SUMMARY_FINDING_LIMIT);
  return {
    shown,
    remaining: Math.max(0, report.counts.findings - shown.length),
  };
}
