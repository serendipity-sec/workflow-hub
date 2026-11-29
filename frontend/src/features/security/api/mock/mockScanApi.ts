/**
 * DEVELOPMENT MOCK (#59). Fakes the scan API in memory so the screen can be
 * seen before PR #58 and the worker are connected. It is never used unless
 * `VITE_SCAN_API_MOCK=true` in a dev server (see ../index.ts). Delete this
 * folder after the real API is connected.
 *
 * Pick what the next scan ends as with
 * `localStorage.setItem('scanMockScenario', 'findings')` (zero, findings,
 * partial, failed, timed_out, cancelled). The scan is `queued`, then `running`,
 * then finished on later reads. `inputSha256` is a fixed sample, so the screen
 * reports a different file here; that is a property of the mock.
 */
import { ApiError } from '../../../../shared/api/client';
import type { ScanApi, ScanRun } from '../types';
import {
  MOCK_SCENARIOS,
  finishedReport,
  finishedRun,
  type MockScenario,
} from './fixtures';

type Stored = { run: ScanRun; scenario: MockScenario; reads: number };

const scans = new Map<string, Stored>();
const latestByVersion = new Map<string, string>();
let counter = 0;

function currentScenario(): MockScenario {
  const stored = globalThis.localStorage?.getItem('scanMockScenario');
  return MOCK_SCENARIOS.find((s) => s === stored) ?? 'zero';
}

function delay<T>(value: T): Promise<T> {
  return new Promise((resolve) => setTimeout(() => resolve(value), 250));
}

function advance(stored: Stored): ScanRun {
  stored.reads += 1;
  if (stored.reads === 1) {
    stored.run = { ...stored.run, executionStatus: 'running' };
  } else if (stored.reads >= 2 && stored.run.executionStatus === 'running') {
    stored.run = finishedRun(stored.run, stored.scenario, stored.run.createdAt);
  }
  return stored.run;
}

function notFound(): ApiError {
  return new ApiError(404, 'SCAN_RUN_NOT_FOUND');
}

export const mockScanApi: ScanApi = {
  requestScan(workflowId, versionId) {
    const key = `${workflowId}/${versionId}`;
    const existing = latestByVersion.get(key);
    const current = existing ? scans.get(existing) : undefined;
    if (
      current &&
      ['queued', 'running'].includes(current.run.executionStatus)
    ) {
      return Promise.reject(new ApiError(409, 'SCAN_ALREADY_IN_PROGRESS'));
    }
    counter += 1;
    const scanRunId = `00000000-0000-4000-8000-${String(counter).padStart(12, '0')}`;
    const run: ScanRun = {
      ...finishedRun(
        {
          scanRunId,
          workflowId,
          workflowVersionId: versionId,
          versionLabel: 'v1',
        },
        'zero',
        new Date().toISOString(),
      ),
      versions: null,
      executionStatus: 'queued',
      analysisCoverage: 'unknown',
      summary: null,
      reportAvailable: false,
      startedAt: null,
      finishedAt: null,
    };
    scans.set(scanRunId, { run, scenario: currentScenario(), reads: 0 });
    latestByVersion.set(key, scanRunId);
    return delay(run);
  },

  getLatestScan(workflowId, versionId) {
    const id = latestByVersion.get(`${workflowId}/${versionId}`);
    const stored = id ? scans.get(id) : undefined;
    return delay(stored ? stored.run : null);
  },

  getScan(_workflowId, _versionId, scanRunId) {
    const stored = scans.get(scanRunId);
    return stored ? delay(advance(stored)) : Promise.reject(notFound());
  },

  getScanReport(_workflowId, _versionId, scanRunId) {
    const stored = scans.get(scanRunId);
    if (!stored) return Promise.reject(notFound());
    if (!stored.run.reportAvailable) {
      return Promise.reject(new ApiError(409, 'SCAN_REPORT_NOT_AVAILABLE'));
    }
    return delay(finishedReport(stored.run, stored.scenario));
  },
};
