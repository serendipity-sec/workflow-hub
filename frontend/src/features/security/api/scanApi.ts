import { authenticatedFetch } from '../../auth/api';
import { readData } from '../../../shared/api/types';
import type { ScanApi, ScanReport, ScanRun } from './types';

function scansPath(workflowId: string, versionId: string): string {
  return `/api/workflows/${encodeURIComponent(workflowId)}/versions/${encodeURIComponent(versionId)}/scans`;
}

function scanPath(
  workflowId: string,
  versionId: string,
  scanRunId: string,
): string {
  return `${scansPath(workflowId, versionId)}/${encodeURIComponent(scanRunId)}`;
}

/** Calls the backend scan API (PR #58, docs/SCAN_API_CONTRACT.md section 5). */
export const scanApi: ScanApi = {
  /**
   * `idempotencyKey` makes a network retry return the same scan instead of
   * starting another one; the caller reuses the key until it got an answer.
   */
  async requestScan(workflowId, versionId, idempotencyKey) {
    const response = await authenticatedFetch(
      scansPath(workflowId, versionId),
      {
        method: 'POST',
        headers: { 'Idempotency-Key': idempotencyKey },
      },
    );
    return readData<ScanRun>(response);
  },

  async getLatestScan(workflowId, versionId) {
    const response = await authenticatedFetch(
      `${scansPath(workflowId, versionId)}/latest`,
    );
    return readData<ScanRun | null>(response);
  },

  async getScan(workflowId, versionId, scanRunId) {
    const response = await authenticatedFetch(
      scanPath(workflowId, versionId, scanRunId),
    );
    return readData<ScanRun>(response);
  },

  async getScanReport(workflowId, versionId, scanRunId) {
    const response = await authenticatedFetch(
      `${scanPath(workflowId, versionId, scanRunId)}/report`,
    );
    return readData<ScanReport>(response);
  },

  /** No body and no Idempotency-Key: cancelling a cancelled scan answers 200 again. */
  async cancelScan(workflowId, versionId, scanRunId) {
    const response = await authenticatedFetch(
      `${scanPath(workflowId, versionId, scanRunId)}/cancel`,
      { method: 'POST' },
    );
    return readData<ScanRun>(response);
  },
};
