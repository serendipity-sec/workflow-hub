import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../../shared/api/client';

const publicFetch =
  vi.fn<(path: string, init?: RequestInit) => Promise<Response>>();
const authenticatedFetch =
  vi.fn<(path: string, init?: RequestInit) => Promise<Response>>();
const saveResponseAsFile =
  vi.fn<(response: Response, fallbackName: string) => Promise<void>>();

vi.mock('../../../shared/api/publicFetch', () => ({
  publicFetch: (path: string, init?: RequestInit) => publicFetch(path, init),
}));
vi.mock('../../auth/api', () => ({
  authenticatedFetch: (path: string, init?: RequestInit) =>
    authenticatedFetch(path, init),
}));
vi.mock('../../../shared/api/download', () => ({
  saveResponseAsFile: (response: Response, fallbackName: string) =>
    saveResponseAsFile(response, fallbackName),
}));

import {
  downloadPublicVersion,
  getPublicWorkflow,
  listPublicWorkflows,
} from './publicApi';

function ok(data: unknown) {
  return new Response(JSON.stringify({ data }), { status: 200 });
}

beforeEach(() => {
  publicFetch.mockReset();
  authenticatedFetch.mockReset();
  saveResponseAsFile.mockReset();
});

describe('listPublicWorkflows', () => {
  it('asks for the first page of a sort without a cursor', async () => {
    publicFetch.mockResolvedValue(ok({ items: [], nextCursor: null }));

    const page = await listPublicWorkflows('updatedAt', null);

    expect(publicFetch.mock.calls[0][0]).toBe(
      '/api/public/workflows?sort=updatedAt',
    );
    expect(page).toEqual({ items: [], nextCursor: null });
  });

  it('sends the cursor together with the same sort and encodes it', async () => {
    publicFetch.mockResolvedValue(ok({ items: [], nextCursor: null }));

    await listPublicWorkflows('name', 'a+b/c=');

    const path = publicFetch.mock.calls[0][0];
    const params = new URL(path, 'http://x').searchParams;
    expect(params.get('sort')).toBe('name');
    expect(params.get('cursor')).toBe('a+b/c=');
  });

  it('never needs a login', async () => {
    publicFetch.mockResolvedValue(ok({ items: [], nextCursor: null }));
    await listPublicWorkflows('name', null);
    expect(authenticatedFetch).not.toHaveBeenCalled();
  });
});

describe('getPublicWorkflow', () => {
  it('reads the representative version without a version id', async () => {
    publicFetch.mockResolvedValue(ok({ workflowId: 'w 1' }));

    await getPublicWorkflow('w 1');

    expect(publicFetch.mock.calls[0][0]).toBe('/api/public/workflows/w%201');
  });

  it('reads the chosen version when a version id is given', async () => {
    publicFetch.mockResolvedValue(ok({ workflowId: 'w' }));

    await getPublicWorkflow('w', 'v/1');

    expect(publicFetch.mock.calls[0][0]).toBe(
      '/api/public/workflows/w/versions/v%2F1',
    );
    expect(authenticatedFetch).not.toHaveBeenCalled();
  });

  it('passes a refusal on, such as a version that is no longer public', async () => {
    publicFetch.mockRejectedValue(
      new ApiError(404, 'PUBLIC_WORKFLOW_VERSION_NOT_FOUND'),
    );
    await expect(getPublicWorkflow('w')).rejects.toMatchObject({
      status: 404,
      code: 'PUBLIC_WORKFLOW_VERSION_NOT_FOUND',
    });
  });
});

describe('downloadPublicVersion', () => {
  it('downloads exactly the given version with the login and saves the file', async () => {
    const response = new Response('{}', { status: 200 });
    authenticatedFetch.mockResolvedValue(response);

    await downloadPublicVersion('w 1', 'v/1', 'workflow-v2.json');

    expect(authenticatedFetch.mock.calls[0][0]).toBe(
      '/api/public/workflows/w%201/versions/v%2F1/download',
    );
    expect(saveResponseAsFile).toHaveBeenCalledWith(
      response,
      'workflow-v2.json',
    );
    expect(publicFetch).not.toHaveBeenCalled();
  });

  it('saves nothing when the download is refused', async () => {
    authenticatedFetch.mockRejectedValue(new ApiError(401));

    await expect(
      downloadPublicVersion('w', 'v', 'x.json'),
    ).rejects.toMatchObject({ status: 401 });
    expect(saveResponseAsFile).not.toHaveBeenCalled();
  });
});
