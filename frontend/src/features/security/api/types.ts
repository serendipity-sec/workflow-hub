/**
 * Response shapes of the security scan API, as defined in
 * docs/SCAN_API_CONTRACT.md (#39) and implemented by PR #58 (`ScanModels`).
 * The report card shapes follow the worker's `serviceReportSchema`.
 */

/** `skipped` (#62): the scan was not started because the file is over the scan limit. */
export type ExecutionStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'failed'
  | 'timed_out'
  | 'cancelled'
  | 'skipped';

/** Whether a result was made with the current engine and rules (#62). */
export type ScanFreshness = 'current' | 'outdated' | 'unknown';

export type AnalysisCoverage =
  'checked' | 'partial' | 'unsupported' | 'unknown';

/** Null while the scan has no result yet (queued, running, or ended without one). */
export type ScanVersions = {
  contractVersion: string;
  inspectionVersion: string;
  assessmentVersion: string;
  engineVersion: string;
  rulesVersion: string;
  adapterVersion: string;
};

/** Only on completed scans. */
export type ScanSummary = {
  headline: string;
  analysisStatus: 'complete' | 'review_required' | 'failed';
  findingCount: number;
  highRiskFindingCount: number;
  observationCount: number;
  analysisGapCount: number;
  sinkReachableGapCount: number;
  environmentCheckCount: number;
  securityReviewRequired: boolean;
  /**
   * `true`: a medium personal data candidate was found. `false`: the evidence was
   * checked and there is none. `null`: it could not be decided (it can change on
   * a later read), so no warning is shown but the owner must still check the file.
   */
  personalDataWarning: boolean | null;
};

export type ScanError = {
  /** Worker or backend code such as `hash_mismatch`; unknown codes must be tolerated. */
  code: string;
  /** English server text. Not shown to the user; the UI maps `code` to Korean. */
  message: string;
  retryable: boolean;
};

export type ScanRun = {
  scanRunId: string;
  workflowId: string;
  workflowVersionId: string;
  versionLabel: string;
  /** SHA-256 of the exact bytes that were scanned. */
  inputSha256: string;
  versions: ScanVersions | null;
  executionStatus: ExecutionStatus;
  analysisCoverage: AnalysisCoverage;
  /**
   * Not displayed in this screen (#59): there is no policy engine yet, and
   * `advisoryDecision: "allow"` would read as a safety verdict.
   */
  policy: {
    evaluationStatus: string;
    decision: string | null;
    advisoryDecision: string | null;
  };
  publicationStatus: string;
  llm: { status: 'not_requested' | 'generated' | 'failed' };
  summary: ScanSummary | null;
  reportAvailable: boolean;
  error: ScanError | null;
  /** Only when `executionStatus` is `skipped`; today always `file_too_large`. */
  skipReason: string | null;
  freshness: ScanFreshness;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
};

/** Known structural location only; node names and values are never included. */
export type ReportLocation = {
  nodeKey: string | null;
  pointer: string;
};

export type FindingCard = {
  id: string;
  location: ReportLocation;
  /** Check area such as `sql` or `output`; the report groups findings by it. Reports of older engine versions may lack it. */
  category?: string;
  severity: 'info' | 'low' | 'medium' | 'high';
  claim: 'configuration' | 'candidate' | 'supported_path';
  title: string;
  explanation: string;
  action: string;
  evidence: { location: ReportLocation; explanation: string }[];
  omittedEvidence: number;
  remediation: {
    id: string;
    automatic: boolean;
    label: string;
    conditions: string[];
  }[];
  omittedRemediation: number;
};

export type DiagnosticReference = {
  analysisKey?: string;
  inputSha256?: string;
  kind?: string;
  id?: string;
};

/** An analysis gap, an environment check or a scope note. */
export type DiagnosticCard = {
  id: string;
  reference?: DiagnosticReference;
  location: ReportLocation;
  code: string;
  title: string;
  explanation: string;
  action: string;
};

type Counts = {
  findings: number;
  observations: number;
  analysisGaps: number;
  environmentChecks: number;
  scopeNotes: number;
};

/** What a file of the workflow is made of, from its active nodes (`service-report.md`). */
export type ReportFunction = {
  /** Known feature groups such as "웹 요청으로 시작". */
  declaredCapabilities: string[];
  explanation: string;
};

export type ServiceReport = {
  headline: string;
  explanation: string;
  analysisStatus: 'complete' | 'review_required' | 'failed';
  /** Reports of older engine versions may lack it. */
  functions?: ReportFunction[];
  findings: FindingCard[];
  observations: FindingCard[];
  analysisGaps: DiagnosticCard[];
  environmentChecks: DiagnosticCard[];
  scopeNotes: DiagnosticCard[];
  /** Totals before the lists were cut for size; `omitted` is what was left out. */
  counts: Counts;
  omitted: Counts;
  truncated: boolean;
};

export type ScanReport = {
  scanRunId: string;
  workflowId: string;
  workflowVersionId: string;
  versionLabel: string;
  inputSha256: string;
  versions: ScanVersions | null;
  serviceReport: ServiceReport;
};

/** The scan calls this screen needs (implemented in ./scanApi.ts). */
export type ScanApi = {
  requestScan(
    workflowId: string,
    versionId: string,
    idempotencyKey: string,
  ): Promise<ScanRun>;
  /** Null when this version has never been scanned. */
  getLatestScan(workflowId: string, versionId: string): Promise<ScanRun | null>;
  getScan(
    workflowId: string,
    versionId: string,
    scanRunId: string,
  ): Promise<ScanRun>;
  getScanReport(
    workflowId: string,
    versionId: string,
    scanRunId: string,
  ): Promise<ScanReport>;
  /** Cancels a queued or running scan and returns it as the server now has it. */
  cancelScan(
    workflowId: string,
    versionId: string,
    scanRunId: string,
  ): Promise<ScanRun>;
};
