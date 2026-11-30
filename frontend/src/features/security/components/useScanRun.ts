import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError } from '../../../shared/api/client';
import { scanApi } from '../api/scanApi';
import type { ScanRun } from '../api/types';
import { describeScanError } from '../lib/scanErrors';
import { createRequestKeyHolder, outcomeUnknown } from '../lib/requestKey';
import { shouldPoll } from '../lib/scanView';

/** The contract asks for a poll every 2-3 seconds while a scan is queued or running. */
export const POLL_INTERVAL_MS = 2500;

type State =
  | { phase: 'loading' }
  | { phase: 'error'; error: unknown }
  | { phase: 'ready'; run: ScanRun | null };

/**
 * Loads the latest scan of one version, requests new scans and polls the
 * running one. Remount it (change `key`) for another version: leaving the
 * screen or switching versions stops the polling, because the effect that
 * schedules the next read is cleaned up.
 */
export function useScanRun(workflowId: string, versionId: string) {
  const [state, setState] = useState<State>({ phase: 'loading' });
  const [requesting, setRequesting] = useState(false);
  const [requestError, setRequestError] = useState('');
  const keys = useRef(createRequestKeyHolder(() => crypto.randomUUID()));

  const load = useCallback(() => {
    setState({ phase: 'loading' });
    scanApi.getLatestScan(workflowId, versionId).then(
      (run) => setState({ phase: 'ready', run }),
      (error: unknown) => setState({ phase: 'error', error }),
    );
  }, [workflowId, versionId]);

  useEffect(() => {
    let cancelled = false;
    scanApi.getLatestScan(workflowId, versionId).then(
      (run) => {
        if (!cancelled) setState({ phase: 'ready', run });
      },
      (error: unknown) => {
        if (!cancelled) setState({ phase: 'error', error });
      },
    );
    return () => {
      cancelled = true;
    };
  }, [workflowId, versionId]);

  // One timer per state: read the scan again unless it has ended.
  useEffect(() => {
    if (state.phase !== 'ready' || !state.run || !shouldPoll(state.run)) return;
    const { scanRunId } = state.run;
    let cancelled = false;
    const timer = setTimeout(() => {
      scanApi.getScan(workflowId, versionId, scanRunId).then(
        (run) => {
          if (!cancelled) setState({ phase: 'ready', run });
        },
        (error: unknown) => {
          if (!cancelled) setState({ phase: 'error', error });
        },
      );
    }, POLL_INTERVAL_MS);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [state, workflowId, versionId]);

  const request = useCallback(async () => {
    setRequesting(true);
    setRequestError('');
    try {
      const run = await scanApi.requestScan(
        workflowId,
        versionId,
        keys.current.current(),
      );
      keys.current.release();
      setState({ phase: 'ready', run });
    } catch (error) {
      if (!outcomeUnknown(error)) keys.current.release();
      if (
        error instanceof ApiError &&
        error.code === 'SCAN_ALREADY_IN_PROGRESS'
      ) {
        // The scan that is already running is the latest one: follow it.
        load();
      } else {
        setRequestError(describeScanError(error));
      }
    } finally {
      setRequesting(false);
    }
  }, [workflowId, versionId, load]);

  return { state, requesting, requestError, request, retry: load };
}
