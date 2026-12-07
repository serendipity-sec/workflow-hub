import { authenticatedFetch } from '../../auth/api';
import { ApiError } from '../../../shared/api/client';
import { readData } from '../../../shared/api/types';
import type { VersionGuide } from './types';

/**
 * Contract-based client for the version application guide API (#92 / #93).
 * Backend #92 is still in progress; endpoints and response fields follow the
 * existing `/api/workflows/{workflowId}/versions/{versionId}/...` convention
 * and will be aligned with backend OpenAPI once #92 merges.
 */
function guidePath(workflowId: string, versionId: string): string {
  return `/api/workflows/${encodeURIComponent(workflowId)}/versions/${encodeURIComponent(versionId)}/guide`;
}

/**
 * Fetches the owner's guide for one version. Returns `null` when no guide has
 * been created yet (`{ data: null }` or `404 GUIDE_NOT_FOUND`).
 */
export async function getVersionGuide(
  workflowId: string,
  versionId: string,
): Promise<VersionGuide | null> {
  try {
    const response = await authenticatedFetch(guidePath(workflowId, versionId));
    return await readData<VersionGuide | null>(response);
  } catch (error) {
    if (
      error instanceof ApiError &&
      error.status === 404 &&
      error.code === 'GUIDE_NOT_FOUND'
    ) {
      return null;
    }
    throw error;
  }
}

/**
 * Requests one-time AI generation of an application guide for a completed-scan
 * version after the owner explicitly accepts the pre-generation consent notice.
 */
export async function generateVersionGuide(
  workflowId: string,
  versionId: string,
): Promise<VersionGuide> {
  const response = await authenticatedFetch(
    `${guidePath(workflowId, versionId)}/generate`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ consentAccepted: true }),
    },
  );
  return readData<VersionGuide>(response);
}

/** Saves author-edited Markdown content for one version's application guide. */
export async function saveVersionGuide(
  workflowId: string,
  versionId: string,
  contentMarkdown: string,
): Promise<VersionGuide> {
  const response = await authenticatedFetch(guidePath(workflowId, versionId), {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ contentMarkdown }),
  });
  return readData<VersionGuide>(response);
}
