import { useCallback } from 'react';
import { useRequest } from '../../../shared/api/useRequest';
import { ErrorState, LoadingState } from '../../../shared/ui/PageStates';
import { scanApi } from '../api/scanApi';
import type { DiagnosticCard, FindingCard, ServiceReport } from '../api/types';
import { describeScanError } from '../lib/scanErrors';

const SEVERITY_LABEL: Record<FindingCard['severity'], string> = {
  high: '높음',
  medium: '보통',
  low: '낮음',
  info: '참고',
};

function Where({ pointer }: { pointer: string }) {
  return pointer ? (
    <p className="muted scan-card-where">위치: {pointer}</p>
  ) : null;
}

function FindingCards({
  title,
  cards,
  omitted,
}: {
  title: string;
  cards: FindingCard[];
  omitted: number;
}) {
  if (cards.length === 0 && omitted === 0) return null;
  return (
    <section className="scan-section">
      <h3>{title}</h3>
      <ul className="scan-cards">
        {cards.map((card) => (
          <li key={card.id} className="scan-card">
            <p className="scan-card-title">
              <span className={`scan-severity scan-severity-${card.severity}`}>
                {SEVERITY_LABEL[card.severity]}
              </span>{' '}
              {card.title}
            </p>
            <p>{card.explanation}</p>
            <p>
              <strong>조치:</strong> {card.action}
            </p>
            <Where pointer={card.location.pointer} />
            {card.evidence.length > 0 && (
              <ul className="scan-evidence">
                {card.evidence.map((item, index) => (
                  <li key={`${item.location.pointer}-${index}`}>
                    {item.location.pointer && (
                      <span className="muted scan-card-where">
                        근거 위치: {item.location.pointer}
                      </span>
                    )}
                    <span>{item.explanation}</span>
                  </li>
                ))}
              </ul>
            )}
            {card.remediation.map((fix) => (
              <p key={fix.id} className="muted">
                수정 방법: {fix.label}
                {fix.conditions.length > 0 &&
                  ` (${fix.conditions.join(' / ')})`}
              </p>
            ))}
            {(card.omittedEvidence > 0 || card.omittedRemediation > 0) && (
              <p className="muted">
                표시하지 않은 근거 {card.omittedEvidence}건, 수정 방법{' '}
                {card.omittedRemediation}건이 더 있습니다.
              </p>
            )}
          </li>
        ))}
      </ul>
      {omitted > 0 && (
        <p className="muted">
          목록 한도 때문에 {omitted}건을 표시하지 않았습니다.
        </p>
      )}
    </section>
  );
}

function DiagnosticCards({
  title,
  cards,
  omitted,
}: {
  title: string;
  cards: DiagnosticCard[];
  omitted: number;
}) {
  if (cards.length === 0 && omitted === 0) return null;
  return (
    <section className="scan-section">
      <h3>{title}</h3>
      <ul className="scan-cards">
        {cards.map((card) => (
          <li key={card.id} className="scan-card">
            <p className="scan-card-title">{card.title}</p>
            <p>{card.explanation}</p>
            <p>
              <strong>확인:</strong> {card.action}
            </p>
            <Where pointer={card.location.pointer} />
          </li>
        ))}
      </ul>
      {omitted > 0 && (
        <p className="muted">
          목록 한도 때문에 {omitted}건을 표시하지 않았습니다.
        </p>
      )}
    </section>
  );
}

function ReportBody({ report }: { report: ServiceReport }) {
  return (
    <div className="scan-report">
      <FindingCards
        title="위험 후보"
        cards={report.findings}
        omitted={report.omitted.findings}
      />
      <DiagnosticCards
        title="분석하지 못한 곳"
        cards={report.analysisGaps}
        omitted={report.omitted.analysisGaps}
      />
      <DiagnosticCards
        title="사용 전 확인할 것"
        cards={report.environmentChecks}
        omitted={report.omitted.environmentChecks}
      />
      <FindingCards
        title="확인한 기능·설정"
        cards={report.observations}
        omitted={report.omitted.observations}
      />
      <DiagnosticCards
        title="검사 범위 안내"
        cards={report.scopeNotes}
        omitted={report.omitted.scopeNotes}
      />
      {report.truncated && (
        <p className="muted">
          결과가 커서 일부만 표시했습니다. 표시하지 않은 항목은 위 안내의 건수를
          확인하세요.
        </p>
      )}
    </div>
  );
}

/** Loads the full report only when the user opens it ("자세히 보기"). */
export function ScanReportDetail({
  workflowId,
  versionId,
  scanRunId,
}: {
  workflowId: string;
  versionId: string;
  scanRunId: string;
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
  return <ReportBody report={state.data.serviceReport} />;
}
