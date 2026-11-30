import { describe, expect, it } from 'vitest';
import { finishedRun, type SampleScenario } from '../testing/scanFixtures';
import type { ScanRun } from '../api/types';
import {
  SCAN_VIEW_LABEL,
  canRequestScan,
  classifyScan,
  compareFileHash,
  shouldPoll,
} from './scanView';

const base = {
  scanRunId: 's1',
  workflowId: 'w1',
  workflowVersionId: 'v1',
  versionLabel: 'v1',
};

function run(scenario: SampleScenario): ScanRun {
  return finishedRun(base, scenario, '2026-11-29T00:00:00Z');
}

function inProgress(executionStatus: 'queued' | 'running'): ScanRun {
  return { ...run('zero'), executionStatus, summary: null, versions: null };
}

describe('classifyScan (contract truth table 4.3)', () => {
  it('is "none" before any scan', () => {
    expect(classifyScan(null)).toBe('none');
  });

  it('tells queued and running apart', () => {
    expect(classifyScan(inProgress('queued'))).toBe('queued');
    expect(classifyScan(inProgress('running'))).toBe('running');
  });

  it('reports zero findings only for completed + checked + no findings and no gaps', () => {
    expect(classifyScan(run('zero'))).toBe('zero_findings');
  });

  it('reports findings for completed + checked with findings', () => {
    expect(classifyScan(run('findings'))).toBe('findings');
  });

  it('reports partial for gaps, even when nothing was found', () => {
    expect(classifyScan(run('partial'))).toBe('partial');
    const noFindings = run('partial');
    noFindings.summary = { ...noFindings.summary!, findingCount: 0 };
    expect(classifyScan(noFindings)).toBe('partial');
  });

  it('reports partial for unsupported coverage', () => {
    const unsupported = {
      ...run('zero'),
      analysisCoverage: 'unsupported' as const,
    };
    expect(classifyScan(unsupported)).toBe('partial');
  });

  it('never reports zero findings when coverage is unknown or the summary is missing', () => {
    expect(classifyScan({ ...run('zero'), analysisCoverage: 'unknown' })).toBe(
      'partial',
    );
    expect(classifyScan({ ...run('zero'), summary: null })).toBe('partial');
  });

  it('never reports zero findings when a gap is counted although coverage says checked', () => {
    const inconsistent = run('zero');
    inconsistent.summary = { ...inconsistent.summary!, analysisGapCount: 1 };
    expect(classifyScan(inconsistent)).toBe('partial');
  });

  it('maps failed, timed out and cancelled to their own kinds', () => {
    expect(classifyScan(run('failed'))).toBe('failed');
    expect(classifyScan(run('timed_out'))).toBe('timed_out');
    expect(classifyScan(run('cancelled'))).toBe('cancelled');
  });

  it('tells a skipped scan and a failed dispatch apart (#62)', () => {
    expect(classifyScan(run('skipped'))).toBe('skipped');
    const dispatch = run('failed');
    dispatch.error = {
      code: 'scan_dispatch_failed',
      message: 'rejected',
      retryable: false,
    };
    expect(classifyScan(dispatch)).toBe('dispatch_failed');
  });
});

describe('polling and requesting', () => {
  it('polls only while the scan is queued or running', () => {
    expect(shouldPoll(inProgress('queued'))).toBe(true);
    expect(shouldPoll(inProgress('running'))).toBe(true);
    for (const scenario of [
      'zero',
      'findings',
      'partial',
      'failed',
      'timed_out',
      'cancelled',
      'skipped',
    ] as const) {
      expect(shouldPoll(run(scenario))).toBe(false);
    }
    expect(shouldPoll(null)).toBe(false);
  });

  it('allows a new request when there is no scan or the last one ended', () => {
    expect(canRequestScan(null)).toBe(true);
    expect(canRequestScan(run('failed'))).toBe(true);
    expect(canRequestScan(run('zero'))).toBe(true);
    expect(canRequestScan(run('skipped'))).toBe(true);
    expect(canRequestScan(inProgress('running'))).toBe(false);
    expect(canRequestScan(inProgress('queued'))).toBe(false);
  });
});

describe('labels', () => {
  it('never claim the workflow is safe or without problems', () => {
    for (const label of Object.values(SCAN_VIEW_LABEL)) {
      expect(label).not.toMatch(/안전합니다|문제 없음|문제없음|이상 없음|통과/);
    }
  });
});

describe('compareFileHash', () => {
  const sha = 'a'.repeat(64);

  it('is same for equal hashes, ignoring case', () => {
    expect(compareFileHash(sha, sha)).toBe('same');
    expect(compareFileHash(sha, sha.toUpperCase())).toBe('same');
  });

  it('is different when the version holds another file now', () => {
    expect(compareFileHash(sha, 'b'.repeat(64))).toBe('different');
  });

  it('is unknown when the version has no recorded hash', () => {
    expect(compareFileHash(sha, null)).toBe('unknown');
  });
});
