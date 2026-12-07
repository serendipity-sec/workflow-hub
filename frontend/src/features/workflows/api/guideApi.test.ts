import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../../shared/api/client';

const authenticatedFetch = vi.fn();

vi.mock('../../auth/api', () => ({
  authenticatedFetch: (...args: unknown[]) => authenticatedFetch(...args),
}));

import {
  copyVersionGuide,
  generateVersionGuide,
  getVersionGuide,
  saveVersionGuide,
} from './guideApi';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const SAMPLE_GUIDE = {
  content: '# 적용 안내\n\n1. 가져오기',
  model: 'gpt-6-luna',
  generatedAt: '2026-12-06T00:00:00Z',
  updatedAt: '2026-12-06T00:00:00Z',
  authorEdited: false,
  generationUsed: true,
};

afterEach(() => {
  authenticatedFetch.mockReset();
});

describe('guideApi (aligned with WorkflowGuideController #97)', () => {
  it('returns the guide when GET /guide responds with data', async () => {
    authenticatedFetch.mockResolvedValueOnce(
      jsonResponse({ data: SAMPLE_GUIDE }),
    );
    const guide = await getVersionGuide('wf-1', 'v-1');
    expect(guide).toEqual(SAMPLE_GUIDE);
    expect(authenticatedFetch).toHaveBeenCalledWith(
      '/api/workflows/wf-1/versions/v-1/guide',
    );
  });

  it('returns null when GET /guide responds with data: null', async () => {
    authenticatedFetch.mockResolvedValueOnce(jsonResponse({ data: null }));
    expect(await getVersionGuide('wf-1', 'v-1')).toBeNull();
  });

  it('propagates 404 WORKFLOW_VERSION_NOT_FOUND from GET /guide', async () => {
    authenticatedFetch.mockRejectedValueOnce(
      new ApiError(404, 'WORKFLOW_VERSION_NOT_FOUND'),
    );
    await expect(getVersionGuide('wf-1', 'v-1')).rejects.toMatchObject({
      status: 404,
      code: 'WORKFLOW_VERSION_NOT_FOUND',
    });
  });

  it('sends consent=true on POST /guide/generate', async () => {
    authenticatedFetch.mockResolvedValueOnce(
      jsonResponse({ data: SAMPLE_GUIDE }),
    );
    const result = await generateVersionGuide('wf-1', 'v-1');
    expect(result).toEqual(SAMPLE_GUIDE);
    expect(authenticatedFetch).toHaveBeenCalledWith(
      '/api/workflows/wf-1/versions/v-1/guide/generate',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ consent: true }),
      },
    );
  });

  it('sends content on PATCH /guide when saving author edits', async () => {
    const edited = {
      ...SAMPLE_GUIDE,
      content: '# 수정된 안내',
      authorEdited: true,
    };
    authenticatedFetch.mockResolvedValueOnce(jsonResponse({ data: edited }));
    const result = await saveVersionGuide('wf-1', 'v-1', '# 수정된 안내');
    expect(result).toEqual(edited);
    expect(authenticatedFetch).toHaveBeenCalledWith(
      '/api/workflows/wf-1/versions/v-1/guide',
      {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content: '# 수정된 안내' }),
      },
    );
  });

  it('sends sourceVersionId on POST /guide/copy', async () => {
    const copied = {
      ...SAMPLE_GUIDE,
      generationUsed: false,
    };
    authenticatedFetch.mockResolvedValueOnce(jsonResponse({ data: copied }));
    const result = await copyVersionGuide('wf-1', 'v-2', 'v-1');
    expect(result).toEqual(copied);
    expect(authenticatedFetch).toHaveBeenCalledWith(
      '/api/workflows/wf-1/versions/v-2/guide/copy',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sourceVersionId: 'v-1' }),
      },
    );
  });

  it('URL-encodes workflowId and versionId path segments', async () => {
    authenticatedFetch.mockResolvedValueOnce(jsonResponse({ data: null }));
    await getVersionGuide('wf/a b', 'v#1?x');
    expect(authenticatedFetch).toHaveBeenCalledWith(
      '/api/workflows/wf%2Fa%20b/versions/v%231%3Fx/guide',
    );
  });

  it('propagates server errors from generate, copy, and save', async () => {
    authenticatedFetch.mockRejectedValueOnce(
      new ApiError(409, 'GUIDE_ALREADY_GENERATED'),
    );
    await expect(generateVersionGuide('wf-1', 'v-1')).rejects.toMatchObject({
      status: 409,
      code: 'GUIDE_ALREADY_GENERATED',
    });

    authenticatedFetch.mockRejectedValueOnce(
      new ApiError(409, 'GUIDE_COPY_UNAVAILABLE'),
    );
    await expect(copyVersionGuide('wf-1', 'v-2', 'v-1')).rejects.toMatchObject({
      status: 409,
      code: 'GUIDE_COPY_UNAVAILABLE',
    });

    authenticatedFetch.mockRejectedValueOnce(
      new ApiError(422, 'GUIDE_SECRET_DETECTED'),
    );
    await expect(
      saveVersionGuide('wf-1', 'v-1', 'sk-secret'),
    ).rejects.toMatchObject({
      status: 422,
      code: 'GUIDE_SECRET_DETECTED',
    });
  });
});
