import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useRequest } from '../../../shared/api/useRequest';
import { Button } from '../../../shared/ui/Button';
import { ErrorState, LoadingState } from '../../../shared/ui/PageStates';
import { canCopy, copyText } from '../../workflows/lib/fileIdentityView';
import { scanApi } from '../api/scanApi';
import type { ScanRun } from '../api/types';
import {
  buildReportDocument,
  reportFileName,
  toMarkdown,
} from '../lib/reportDocument';
import { describeScanError } from '../lib/scanErrors';
import type { FileMatch } from '../lib/scanView';
import { ReportDocument } from './ReportDocument';

function saveAsFile(text: string, fileName: string) {
  const url = URL.createObjectURL(
    new Blob([text], { type: 'text/markdown;charset=utf-8' }),
  );
  const link = document.createElement('a');
  link.href = url;
  link.download = fileName;
  link.click();
  // Give the browser a moment to start the download before releasing the file.
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

type CopyState = 'idle' | 'copied' | 'failed';

/**
 * The detailed report of one finished scan in a dialog: read it, copy it as
 * Markdown, save it as a file or print it to PDF. The parent decides when it is
 * open; closing goes through `onClose` (the Esc key included), which is called once.
 */
export function ScanReportDialog({
  workflowId,
  versionId,
  run,
  fileMatch,
  onClose,
}: {
  workflowId: string;
  versionId: string;
  run: ScanRun;
  /** Whether the scanned file is still the version's file; a mismatch is written into the report. */
  fileMatch: FileMatch;
  onClose: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  // Esc, the backdrop and the close button may all fire for one closing:
  // go back in the history only once.
  const closing = useRef(false);
  const close = useCallback(() => {
    if (closing.current) return;
    closing.current = true;
    onClose();
  }, [onClose]);
  const [copy, setCopy] = useState<CopyState>('idle');
  const fetchReport = useCallback(
    () => scanApi.getScanReport(workflowId, versionId, run.scanRunId),
    [workflowId, versionId, run.scanRunId],
  );
  const { state, retry } = useRequest(fetchReport);

  // Read before the dialog takes focus; an effect would run too late (and twice
  // in development), by when focus is already inside the dialog.
  const [opener] = useState(() => document.activeElement);

  useEffect(() => {
    const element = dialog.current;
    if (element && !element.open) element.showModal();
    // Print only the report while it is open (see security.css).
    document.body.classList.add('scan-report-open');
    return () => {
      document.body.classList.remove('scan-report-open');
      // Taking the dialog out of the page does not give focus back the way
      // close() does, so return it to the button that opened the report.
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
    };
  }, [opener]);

  // The copy confirmation shows briefly.
  useEffect(() => {
    if (copy === 'idle') return;
    const timer = window.setTimeout(() => setCopy('idle'), 2000);
    return () => window.clearTimeout(timer);
  }, [copy]);

  const doc = useMemo(
    () =>
      state.status === 'ready'
        ? buildReportDocument(state.data.serviceReport, run, fileMatch)
        : null,
    [state, run, fileMatch],
  );
  const markdown = useMemo(() => (doc ? toMarkdown(doc) : ''), [doc]);

  async function copyMarkdown() {
    setCopy('idle');
    setCopy(await copyText(navigator.clipboard, markdown));
  }

  // A portal keeps the dialog directly under <body>, so printing can hide the
  // rest of the page and print only the report.
  return createPortal(
    <dialog
      ref={dialog}
      className="scan-report-dialog"
      aria-labelledby="scan-report-title"
      onCancel={(event) => {
        // Esc: close through the history right away instead of waiting for the
        // browser to close the dialog itself.
        event.preventDefault();
        close();
      }}
      onClose={close}
      onClick={(event) => {
        // A click on the backdrop lands on the dialog element itself.
        if (event.target === dialog.current) close();
      }}
    >
      <header className="scan-report-header">
        <h2 id="scan-report-title">상세 보고서</h2>
        <div className="scan-report-actions">
          {doc && canCopy(navigator.clipboard) && (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void copyMarkdown()}
            >
              {copy === 'copied'
                ? '복사함'
                : copy === 'failed'
                  ? '복사 실패'
                  : '복사'}
            </Button>
          )}
          {doc && (
            <>
              <Button
                variant="secondary"
                size="sm"
                onClick={() =>
                  saveAsFile(markdown, reportFileName(run.versionLabel))
                }
              >
                마크다운 저장
              </Button>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => window.print()}
              >
                PDF 저장
              </Button>
            </>
          )}
          <Button variant="ghost" size="sm" onClick={close}>
            닫기
          </Button>
        </div>
      </header>
      <div className="scan-report-body">
        {state.status === 'loading' && <LoadingState />}
        {state.status === 'error' && (
          <ErrorState
            message={describeScanError(state.error)}
            onRetry={retry}
          />
        )}
        {doc && <ReportDocument doc={doc} />}
        {copy === 'failed' && (
          <p className="scan-error" role="alert">
            복사하지 못했습니다. 브라우저의 클립보드 권한을 확인해 주세요.
          </p>
        )}
      </div>
    </dialog>,
    document.body,
  );
}
