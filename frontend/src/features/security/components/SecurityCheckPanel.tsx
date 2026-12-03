import { useState } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { formatDateTime } from '../../../shared/format';
import { Button } from '../../../shared/ui/Button';
import { Card } from '../../../shared/ui/Card';
import { ErrorState, LoadingState } from '../../../shared/ui/PageStates';
import { Tag } from '../../../shared/ui/Tag';
import type { VersionMetadata } from '../../workflows/api/types';
import type { ScanRun } from '../api/types';
import {
  describeScanError,
  describeScanFailure,
  describeScanRetry,
  describeSkipReason,
} from '../lib/scanErrors';
import {
  SCAN_VIEW_LABEL,
  canRequestScan,
  classifyScan,
  compareFileHash,
  shouldPoll,
} from '../lib/scanView';
import { ScanReportDetail } from './ScanReportDetail';
import { ScanReportDialog } from './ScanReportDialog';
import { useScanRun } from './useScanRun';
import '../security.css';

/**
 * Security scan of the latest version: request, progress and result.
 * It never shows a score or a "safe" badge. Nothing found is reported as "no
 * risk candidate within the supported range", with the gaps and the
 * environment checks next to it.
 */
export function SecurityCheckPanel({
  workflowId,
  version,
}: {
  workflowId: string;
  version: VersionMetadata | null;
}) {
  if (!version) {
    return (
      <Card aria-labelledby="security-heading">
        <h2 id="security-heading">보안 검사</h2>
        <p className="muted">검사할 버전이 없습니다.</p>
      </Card>
    );
  }
  // The key remounts the panel (and stops polling) when the latest version changes.
  return (
    <ScanPanel
      key={version.versionId}
      workflowId={workflowId}
      version={version}
    />
  );
}

function ScanPanel({
  workflowId,
  version,
}: {
  workflowId: string;
  version: VersionMetadata;
}) {
  const { state, requesting, requestError, request, cancel, retry } =
    useScanRun(workflowId, version.versionId);
  // Which scan the person is being asked to confirm cancelling; none by default.
  const [confirmingCancel, setConfirmingCancel] = useState<string | null>(null);
  const run = state.phase === 'ready' ? state.run : null;
  // Versions registered before the hash was recorded cannot be scanned (409).
  const hashMissing = version.sha256 === null;
  const canRequest = state.phase === 'ready' && canRequestScan(run);
  // Only a queued or running scan can be cancelled.
  const cancellableId = run && shouldPoll(run) ? run.scanRunId : null;
  const confirming =
    cancellableId !== null && confirmingCancel === cancellableId;

  return (
    <Card aria-labelledby="security-heading" className="scan-panel">
      <h2 id="security-heading">
        보안 검사 <Tag tone="outline">{version.versionLabel}</Tag>
      </h2>

      {state.phase === 'loading' && <LoadingState />}
      {state.phase === 'error' && (
        <ErrorState message={describeScanError(state.error)} onRetry={retry} />
      )}
      {state.phase === 'ready' && (
        <ScanState
          // A new scan starts with its report closed.
          key={run?.scanRunId ?? 'none'}
          workflowId={workflowId}
          version={version}
          run={run}
        />
      )}

      {hashMissing && state.phase === 'ready' && (
        <p className="muted">
          이 버전은 파일 해시가 기록되지 않아 검사할 수 없습니다. 새 버전으로
          다시 등록해 주세요.
        </p>
      )}
      {requestError && (
        <p className="scan-error" role="alert">
          {requestError}
        </p>
      )}
      {canRequest && !hashMissing && (
        <Button onClick={() => void request()} disabled={requesting}>
          {run ? '다시 검사' : '검사 요청'}
        </Button>
      )}
      {cancellableId !== null && !confirming && (
        <Button
          variant="secondary"
          onClick={() => setConfirmingCancel(cancellableId)}
          disabled={requesting}
        >
          검사 취소
        </Button>
      )}
      {confirming && (
        <div className="scan-actions" role="group" aria-label="검사 취소 확인">
          <span>
            검사를 취소할까요? 취소한 뒤에는 다시 검사를 요청해야 합니다.
          </span>
          <Button
            size="sm"
            disabled={requesting}
            onClick={() => void cancel().then(() => setConfirmingCancel(null))}
          >
            취소 확정
          </Button>
          <Button
            variant="ghost"
            size="sm"
            disabled={requesting}
            onClick={() => setConfirmingCancel(null)}
          >
            계속 진행
          </Button>
        </div>
      )}
    </Card>
  );
}

function ScanState({
  workflowId,
  version,
  run,
}: {
  workflowId: string;
  version: VersionMetadata;
  run: ScanRun | null;
}) {
  const [showReport, setShowReport] = useState(false);
  const kind = classifyScan(run);
  // The report dialog lives in the history entry, so the back button of a phone
  // closes only the dialog and a reload keeps it open.
  const location = useLocation();
  const navigate = useNavigate();
  const reportOpen =
    run !== null &&
    (location.state as { scanReport?: string } | null)?.scanReport ===
      run.scanRunId;

  if (!run) {
    return (
      <p className="muted">
        워크플로 JSON을 실행하지 않고 정적으로 검사합니다. 검사 결과가 없다는
        것은 안전하다는 뜻이 아닙니다.
      </p>
    );
  }

  const inProgress = kind === 'queued' || kind === 'running';
  const fileMatch = compareFileHash(run.inputSha256, version.sha256);
  // Only a scan that produced a result says anything about the file.
  const hasResult = run.summary !== null;
  // Say "no AI explanation" only when the server reports that none was requested.
  const meta = [
    hasResult && run.llm.status === 'not_requested' ? 'AI 설명 미사용' : null,
    run.finishedAt
      ? `${formatDateTime(run.finishedAt)} ${hasResult ? '검사' : '종료'}`
      : null,
  ].filter((part): part is string => part !== null);

  return (
    <div className="scan-state">
      <p className="scan-label" role={inProgress ? 'status' : undefined}>
        {SCAN_VIEW_LABEL[kind]}
      </p>

      {(kind === 'failed' ||
        kind === 'timed_out' ||
        kind === 'dispatch_failed') && (
        <>
          <p>
            {describeScanFailure(run.error)} {describeScanRetry(run.error)}
          </p>
          {run.error && <p className="muted">오류 코드: {run.error.code}</p>}
        </>
      )}
      {kind === 'skipped' && <p>{describeSkipReason(run.skipReason)}</p>}
      {kind === 'cancelled' && (
        <p>검사가 중단되어 결과가 없습니다. 다시 검사를 요청할 수 있습니다.</p>
      )}

      {run.summary && (
        <>
          <p>{run.summary.headline}</p>
          <dl className="scan-counts">
            <div>
              <dt>위험 후보</dt>
              <dd>{run.summary.findingCount}</dd>
            </div>
            <div>
              <dt>분석하지 못한 곳</dt>
              <dd>{run.summary.analysisGapCount}</dd>
            </div>
            <div>
              <dt>사용 전 확인</dt>
              <dd>{run.summary.environmentCheckCount}</dd>
            </div>
          </dl>
          {kind === 'zero_findings' && (
            <p className="muted">
              지원 범위 안에서 탐지된 위험 후보가 없다는 뜻이며, 실제 실행
              환경의 안전을 보증하지 않습니다. 사용 전 확인 항목을 살펴보세요.
            </p>
          )}
          {kind === 'partial' && (
            <p className="muted">
              분석하지 못한 부분이 있어 위험 후보가 없어도 문제가 없다는 뜻이
              아닙니다.
            </p>
          )}
          {run.summary.securityReviewRequired && (
            <p>
              <Tag tone="outline">추가 보안 검토 필요</Tag>
            </p>
          )}
        </>
      )}

      {hasResult && run.freshness === 'outdated' && (
        <p>
          <Tag tone="outline">이전 검사 규칙 기준</Tag> 이 결과는 지금의 검사
          규칙보다 오래되었습니다. 다시 검사하면 새 규칙으로 확인합니다.
        </p>
      )}
      {hasResult && fileMatch === 'same' && (
        <p className="muted">이 버전의 현재 파일을 검사한 결과입니다.</p>
      )}
      {hasResult && fileMatch === 'different' && (
        <p className="scan-error">
          검사한 파일이 이 버전의 현재 파일과 다릅니다. 결과를 이 버전에
          적용하지 마세요.
        </p>
      )}

      {meta.length > 0 && <p className="muted">{meta.join(' · ')}</p>}

      {run.reportAvailable && (
        <>
          <div className="scan-actions">
            <Button
              variant="secondary"
              size="sm"
              aria-expanded={showReport}
              onClick={() => setShowReport((open) => !open)}
            >
              {showReport ? '접기' : '자세히 보기'}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={() =>
                navigate(
                  {
                    pathname: location.pathname,
                    search: location.search,
                    hash: location.hash,
                  },
                  { state: { scanReport: run.scanRunId } },
                )
              }
            >
              상세 보고서
            </Button>
          </div>
          {reportOpen && (
            <ScanReportDialog
              workflowId={workflowId}
              versionId={version.versionId}
              run={run}
              fileMatch={fileMatch}
              onClose={() => {
                // Back to the entry before the dialog. If this is the first
                // entry of the session there is nothing to go back to, so
                // drop the dialog from the entry instead.
                if ((window.history.state?.idx ?? 0) > 0) navigate(-1);
                else navigate(location, { replace: true, state: null });
              }}
            />
          )}
          {showReport && (
            <ScanReportDetail
              workflowId={workflowId}
              versionId={version.versionId}
              scanRunId={run.scanRunId}
            />
          )}
        </>
      )}
    </div>
  );
}
