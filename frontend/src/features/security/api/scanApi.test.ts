import { beforeEach, describe, expect, it, vi } from 'vitest';

const authenticatedFetch =
  vi.fn<(path: string, init?: RequestInit) => Promise<Response>>();
vi.mock('../../auth/api', () => ({
  authenticatedFetch: (path: string, init?: RequestInit) =>
    authenticatedFetch(path, init),
}));

import { scanApi } from './scanApi';

function ok(data: unknown, status = 200) {
  return new Response(JSON.stringify({ data }), { status });
}

beforeEach(() => authenticatedFetch.mockReset());

describe('requestScan', () => {
  it('posts to the scans path of the version with the given Idempotency-Key', async () => {
    authenticatedFetch.mockImplementation(() =>
      Promise.resolve(ok({ scanRunId: 's1' }, 202)),
    );

    const run = await scanApi.requestScan('wf 1', 'ver/1', 'key-1');

    const [path, init] = authenticatedFetch.mock.calls[0];
    expect(path).toBe('/api/workflows/wf%201/versions/ver%2F1/scans');
    expect(init?.method).toBe('POST');
    expect(new Headers(init?.headers).get('Idempotency-Key')).toBe('key-1');
    expect(run).toEqual({ scanRunId: 's1' });
  });

  it('sends the same key again on a retry', async () => {
    authenticatedFetch.mockImplementation(() =>
      Promise.resolve(ok({ scanRunId: 's1' }, 202)),
    );
    await scanApi.requestScan('w', 'v', 'same-key');
    await scanApi.requestScan('w', 'v', 'same-key');
    const keys = authenticatedFetch.mock.calls.map(([, init]) =>
      new Headers(init?.headers).get('Idempotency-Key'),
    );
    expect(keys).toEqual(['same-key', 'same-key']);
  });
});

describe('reads', () => {
  it('reads the latest scan, which is null before any scan', async () => {
    authenticatedFetch.mockImplementation(() => Promise.resolve(ok(null)));
    expect(await scanApi.getLatestScan('w', 'v')).toBeNull();
    expect(authenticatedFetch.mock.calls[0][0]).toBe(
      '/api/workflows/w/versions/v/scans/latest',
    );
  });

  it('reads one scan and its report by scan id', async () => {
    authenticatedFetch.mockImplementation(() =>
      Promise.resolve(ok({ scanRunId: 's/1' })),
    );
    await scanApi.getScan('w', 'v', 's/1');
    await scanApi.getScanReport('w', 'v', 's/1');
    expect(authenticatedFetch.mock.calls.map(([path]) => path)).toEqual([
      '/api/workflows/w/versions/v/scans/s%2F1',
      '/api/workflows/w/versions/v/scans/s%2F1/report',
    ]);
  });
});
