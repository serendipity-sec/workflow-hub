/**
 * DEVELOPMENT MOCK (#59). Contract-based sample data, NOT results from a real
 * scan. It exists only so every screen state can be seen before the backend
 * (PR #58) and the worker are connected. Remove together with ./mockScanApi.ts
 * once the real API is connected; the unit tests may keep using these samples.
 */
import type { ScanReport, ScanRun, ServiceReport } from '../types';

export const MOCK_SHA256 = 'a'.repeat(64);

export type MockScenario =
  'zero' | 'findings' | 'partial' | 'failed' | 'timed_out' | 'cancelled';

export const MOCK_SCENARIOS: MockScenario[] = [
  'zero',
  'findings',
  'partial',
  'failed',
  'timed_out',
  'cancelled',
];

const versions = {
  contractVersion: '1.0.0',
  inspectionVersion: '1.1.0',
  assessmentVersion: '1.0.0',
  engineVersion: '0.10.0',
  rulesVersion: '0.10.0',
  adapterVersion: 'n8n@2.48.7/workflow-json@1',
};

const noCounts = {
  findings: 0,
  observations: 0,
  analysisGaps: 0,
  environmentChecks: 0,
  scopeNotes: 0,
};

const location = { nodeKey: 'b'.repeat(64), pointer: '/nodes/2/parameters' };

const environmentCheck = {
  id: 'env-check-01',
  location: { nodeKey: null, pointer: '' },
  code: 'database_runtime_schema_and_permissions_unverified',
  title: '실제 실행 권한 확인',
  explanation: 'JSON 설정만으로 실제 DB 권한과 실행 영향을 확인할 수 없습니다.',
  action: '운영자가 실행 계정의 최소 권한을 확인하세요.',
};

const finding = {
  id: 'c'.repeat(64),
  location,
  severity: 'high' as const,
  claim: 'supported_path' as const,
  title: '외부 입력이 SQL 문자열에 직접 들어갑니다',
  explanation:
    '웹훅으로 받은 값이 쿼리 문자열에 보간되어 SQL 조건을 바꿀 수 있는 경로가 있습니다.',
  action: '값을 쿼리 파라미터로 전달하도록 바꾸고 다시 검사하세요.',
  evidence: [
    {
      location,
      explanation: '웹훅의 body 값이 Postgres 쿼리 필드에 연결됩니다.',
    },
  ],
  omittedEvidence: 0,
  remediation: [
    {
      id: 'd'.repeat(64),
      automatic: false,
      label: '값 파라미터로 전달',
      conditions: ['수정 후 같은 파일을 다시 검사해야 합니다.'],
    },
  ],
  omittedRemediation: 0,
};

const gap = {
  id: 'e'.repeat(64),
  location: { nodeKey: 'f'.repeat(64), pointer: '/nodes/4' },
  code: 'unsupported_node',
  title: '분석하지 못한 노드가 있습니다',
  explanation: '이 노드의 동작은 현재 검사 범위에서 해석하지 못했습니다.',
  action: '이 노드가 외부로 데이터를 보내는지 직접 확인하세요.',
};

const baseReport: ServiceReport = {
  headline: '지원 범위의 검사 결과와 사용 조건을 확인하세요',
  explanation: '정적 검사 결과이며 워크플로는 실행하지 않았습니다.',
  analysisStatus: 'complete',
  findings: [],
  observations: [],
  analysisGaps: [],
  environmentChecks: [environmentCheck],
  scopeNotes: [],
  counts: { ...noCounts, environmentChecks: 1 },
  omitted: noCounts,
  truncated: false,
};

export function mockReport(scenario: MockScenario): ServiceReport {
  if (scenario === 'findings') {
    return {
      ...baseReport,
      headline: '위험 후보를 확인하세요',
      analysisStatus: 'review_required',
      findings: [finding],
      counts: { ...noCounts, findings: 1, environmentChecks: 1 },
    };
  }
  if (scenario === 'partial') {
    return {
      ...baseReport,
      headline: '검사 결과와 분석하지 못한 위치를 확인하세요',
      analysisStatus: 'review_required',
      findings: [finding],
      analysisGaps: [gap],
      environmentChecks: [],
      counts: { ...noCounts, findings: 1, analysisGaps: 1 },
    };
  }
  return baseReport;
}

/** The finished state of a scan for each scenario. */
export function finishedRun(
  base: Pick<
    ScanRun,
    'scanRunId' | 'workflowId' | 'workflowVersionId' | 'versionLabel'
  >,
  scenario: MockScenario,
  createdAt: string,
): ScanRun {
  const common = {
    ...base,
    inputSha256: MOCK_SHA256,
    policy: {
      evaluationStatus: 'not_applicable',
      decision: null,
      advisoryDecision: null,
    },
    publicationStatus: 'private',
    llm: { status: 'not_requested' as const },
    createdAt,
    startedAt: createdAt,
    finishedAt: createdAt,
  };
  const none = {
    versions: null,
    summary: null,
    reportAvailable: false,
    analysisCoverage: 'unknown' as const,
  };
  switch (scenario) {
    case 'failed':
      return {
        ...common,
        ...none,
        executionStatus: 'failed',
        error: {
          code: 'hash_mismatch',
          message: 'Downloaded workflow bytes did not match the recorded hash',
          retryable: false,
        },
      };
    case 'timed_out':
      return {
        ...common,
        ...none,
        executionStatus: 'timed_out',
        error: {
          code: 'assessment_timeout',
          message: 'Security scan exceeded the allowed execution time',
          retryable: false,
        },
      };
    case 'cancelled':
      return {
        ...common,
        ...none,
        executionStatus: 'cancelled',
        error: null,
      };
    default: {
      const report = mockReport(scenario);
      return {
        ...common,
        versions,
        executionStatus: 'completed',
        analysisCoverage: scenario === 'partial' ? 'partial' : 'checked',
        summary: {
          headline: report.headline,
          analysisStatus: report.analysisStatus,
          findingCount: report.counts.findings,
          highRiskFindingCount: report.counts.findings,
          observationCount: 0,
          analysisGapCount: report.counts.analysisGaps,
          sinkReachableGapCount: report.counts.analysisGaps,
          environmentCheckCount: report.counts.environmentChecks,
          securityReviewRequired: scenario !== 'zero',
        },
        reportAvailable: true,
        error: null,
      };
    }
  }
}

export function finishedReport(
  run: ScanRun,
  scenario: MockScenario,
): ScanReport {
  return {
    scanRunId: run.scanRunId,
    workflowId: run.workflowId,
    workflowVersionId: run.workflowVersionId,
    versionLabel: run.versionLabel,
    inputSha256: run.inputSha256,
    versions: run.versions,
    serviceReport: mockReport(scenario),
  };
}
