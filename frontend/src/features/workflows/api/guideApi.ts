import { authenticatedFetch } from '../../auth/api';
import { readData } from '../../../shared/api/types';
import type { VersionGuide } from './types';

/**
 * Client for `WorkflowGuideController` (`/api/workflows/{workflowId}/versions/{versionId}/guide`).
 */
function guidePath(workflowId: string, versionId: string): string {
  return `/api/workflows/${encodeURIComponent(workflowId)}/versions/${encodeURIComponent(versionId)}/guide`;
}

/**
 * Fetches the owner's guide for one version regardless of publication status.
 * Returns `null` when no guide has been created yet (`200 { data: null }`).
 */
export async function getVersionGuide(
  workflowId: string,
  versionId: string,
): Promise<VersionGuide | null> {
  const response = await authenticatedFetch(guidePath(workflowId, versionId));
  return readData<VersionGuide | null>(response);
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
      body: JSON.stringify({ consent: true }),
    },
  );
  return readData<VersionGuide>(response);
}

/** Saves author-edited Markdown content for one version's application guide. */
export async function saveVersionGuide(
  workflowId: string,
  versionId: string,
  content: string,
): Promise<VersionGuide> {
  const response = await authenticatedFetch(guidePath(workflowId, versionId), {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ content }),
  });
  return readData<VersionGuide>(response);
}

/**
 * Copies the guide from an earlier version of the same workflow into a version
 * that does not yet have a guide. Does not consume the target's AI generation.
 */
export async function copyVersionGuide(
  workflowId: string,
  versionId: string,
  sourceVersionId: string,
): Promise<VersionGuide> {
  const response = await authenticatedFetch(
    `${guidePath(workflowId, versionId)}/copy`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sourceVersionId }),
    },
  );
  return readData<VersionGuide>(response);
}
