import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../../shared/api/client';

const authenticatedFetch = vi.fn();

vi.mock('../../auth/api', () => ({
  authenticatedFetch: (...args: unknown[]) => authenticatedFetch(...args),
}));

import {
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
  workflowId: 'wf-1',
  versionId: 'v-1',
  contentMarkdown: '# 적용 안내\n\n1. 가져오기',
  aiGenerated: true,
  editedByAuthor: false,
  model: 'gpt-6-luna',
  createdAt: '2026-12-06T00:00:00Z',
  updatedAt: '2026-12-06T00:00:00Z',
};

afterEach(() => {
  authenticatedFetch.mockReset();
});

describe('guideApi (contract-based mock tests)', () => {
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

  it('returns null when GET /guide responds with data: null or 404 GUIDE_NOT_FOUND', async () => {
    authenticatedFetch.mockResolvedValueOnce(jsonResponse({ data: null }));
    expect(await getVersionGuide('wf-1', 'v-1')).toBeNull();

    authenticatedFetch.mockRejectedValueOnce(
      new ApiError(404, 'GUIDE_NOT_FOUND'),
    );
    expect(await getVersionGuide('wf-1', 'v-1')).toBeNull();
  });

  it('propagates 404 WORKFLOW_VERSION_NOT_FOUND instead of treating it as empty guide', async () => {
    authenticatedFetch.mockRejectedValueOnce(
      new ApiError(404, 'WORKFLOW_VERSION_NOT_FOUND'),
    );
    await expect(getVersionGuide('wf-1', 'v-1')).rejects.toMatchObject({
      status: 404,
      code: 'WORKFLOW_VERSION_NOT_FOUND',
    });
  });

  it('sends consentAccepted=true when generating a guide', async () => {
    authenticatedFetch.mockResolvedValueOnce(
      jsonResponse({ data: SAMPLE_GUIDE }, 201),
    );
    const result = await generateVersionGuide('wf-1', 'v-1');
    expect(result).toEqual(SAMPLE_GUIDE);
    expect(authenticatedFetch).toHaveBeenCalledWith(
      '/api/workflows/wf-1/versions/v-1/guide/generate',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ consentAccepted: true }),
      },
    );
  });

  it('sends contentMarkdown on PUT /guide when saving author edits', async () => {
    const edited = {
      ...SAMPLE_GUIDE,
      contentMarkdown: '# 수정된 안내',
      editedByAuthor: true,
    };
    authenticatedFetch.mockResolvedValueOnce(jsonResponse({ data: edited }));
    const result = await saveVersionGuide('wf-1', 'v-1', '# 수정된 안내');
    expect(result).toEqual(edited);
    expect(authenticatedFetch).toHaveBeenCalledWith(
      '/api/workflows/wf-1/versions/v-1/guide',
      {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ contentMarkdown: '# 수정된 안내' }),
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

  it('propagates server errors from generateVersionGuide and saveVersionGuide', async () => {
    authenticatedFetch.mockRejectedValueOnce(
      new ApiError(409, 'GUIDE_ALREADY_GENERATED'),
    );
    await expect(generateVersionGuide('wf-1', 'v-1')).rejects.toMatchObject({
      status: 409,
      code: 'GUIDE_ALREADY_GENERATED',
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
