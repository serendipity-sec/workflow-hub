import { describe, expect, it, vi } from 'vitest';
import { ApiError, createPublicApiClient } from './client';

function clientFor(response: Response) {
  const fetcher = vi.fn<typeof fetch>().mockResolvedValue(response);
  return { fetcher, request: createPublicApiClient(fetcher) };
}

describe('createPublicApiClient', () => {
  it('sends no token and keeps the safe request options', async () => {
    const { fetcher, request } = clientFor(new Response('{}', { status: 200 }));

    await request('/api/public/workflows');

    const [path, init] = fetcher.mock.calls[0];
    expect(path).toBe('/api/public/workflows');
    expect(new Headers(init?.headers).has('Authorization')).toBe(false);
    expect(init?.credentials).toBe('omit');
    expect(init?.redirect).toBe('error');
    expect(init?.cache).toBe('no-store');
  });

  it('drops a token a caller tried to add', async () => {
    const { fetcher, request } = clientFor(new Response('{}', { status: 200 }));

    await request('/api/public/workflows', {
      headers: { Authorization: 'Bearer secret', Accept: 'application/json' },
    });

    const headers = new Headers(fetcher.mock.calls[0][1]?.headers);
    expect(headers.has('Authorization')).toBe(false);
    expect(headers.get('Accept')).toBe('application/json');
  });

  it('only calls same-origin /api/ paths', async () => {
    const { fetcher, request } = clientFor(new Response('{}', { status: 200 }));

    await expect(request('https://example.com/api/x')).rejects.toThrow();
    await expect(request('/other')).rejects.toThrow();
    await expect(request('/api/a\\b')).rejects.toThrow();
    expect(fetcher).not.toHaveBeenCalled();
  });

  it('turns a refusal into an ApiError with its code and request id', async () => {
    const { request } = clientFor(
      new Response(
        JSON.stringify({
          code: 'PUBLIC_WORKFLOW_VERSION_NOT_FOUND',
          message: 'not found',
          requestId: 'req-1',
        }),
        { status: 404 },
      ),
    );

    await expect(request('/api/public/workflows/x')).rejects.toEqual(
      new ApiError(404, 'PUBLIC_WORKFLOW_VERSION_NOT_FOUND', 'req-1'),
    );
  });
});
