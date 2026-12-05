import { useCallback } from 'react';
import { useRequest } from '../../../shared/api/useRequest';
import { Button } from '../../../shared/ui/Button';
import { ErrorState, LoadingState } from '../../../shared/ui/PageStates';
import { scanApi } from '../api/scanApi';
import type { ServiceReport } from '../api/types';
import { SEVERITY_LABEL } from '../lib/reportDocument';
import { describeScanError } from '../lib/scanErrors';
import { summarizeFindings } from '../lib/scanView';

function SummaryBody({
  report,
  onOpenReport,
}: {
  report: ServiceReport;
  onOpenReport: () => void;
}) {
  const { shown, remaining } = summarizeFindings(report);
  // The panel above already counts risk candidates, gaps and checks.
  const otherCounts = [
    report.counts.observations > 0
      ? `확인한 기능·설정 ${report.counts.observations}건`
      : null,
    report.counts.scopeNotes > 0
      ? `검사 범위 안내 ${report.counts.scopeNotes}건`
      : null,
  ].filter((part): part is string => part !== null);
  // Opening the summary must never show an empty area.
  const nothingToShow =
    shown.length === 0 && remaining === 0 && otherCounts.length === 0;

  return (
    <div className="scan-summary">
      {nothingToShow && (
        <p className="muted">
          표시할 위험 후보가 없습니다. 분석하지 못한 곳과 사용 전 확인 등 자세한
          내용은 상세 보고서에서 확인하세요.
        </p>
      )}
      {shown.length > 0 && (
        <ul className="scan-summary-list">
          {shown.map((card) => (
            <li key={card.id} className="scan-summary-item">
              <span className={`scan-severity scan-severity-${card.severity}`}>
                {SEVERITY_LABEL[card.severity]}
              </span>
              <span className="scan-summary-title">{card.title}</span>
              {card.location.pointer && (
                <span className="muted scan-card-where">
                  위치: {card.location.pointer}
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
      {remaining > 0 && (
        <div className="scan-actions">
          <span className="muted">
            나머지 {remaining}건은 상세 보고서에서 확인하세요.
          </span>
          <Button variant="secondary" size="sm" onClick={onOpenReport}>
            상세 보고서 열기
          </Button>
        </div>
      )}
      {otherCounts.length > 0 && (
        <p className="muted">
          {otherCounts.join(' · ')}: 상세 보고서에서 확인하세요.
        </p>
      )}
    </div>
  );
}

/**
 * The short summary behind "자세히 보기": a few risk candidates, one line each.
 * Everything else lives in the detailed report. The report is loaded only when
 * the summary is opened.
 */
export function ScanReportSummary({
  workflowId,
  versionId,
  scanRunId,
  onOpenReport,
}: {
  workflowId: string;
  versionId: string;
  scanRunId: string;
  onOpenReport: () => void;
}) {
  const fetchReport = useCallback(
    () => scanApi.getScanReport(workflowId, versionId, scanRunId),
    [workflowId, versionId, scanRunId],
  );
  const { state, retry } = useRequest(fetchReport);
  if (state.status === 'loading') return <LoadingState />;
  if (state.status === 'error') {
    return (
      <ErrorState message={describeScanError(state.error)} onRetry={retry} />
    );
  }
  return (
    <SummaryBody
      report={state.data.serviceReport}
      onOpenReport={onOpenReport}
    />
  );
}
