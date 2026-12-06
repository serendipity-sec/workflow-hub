import { authenticatedFetch } from '../../auth/api';
import { saveResponseAsFile } from '../../../shared/api/download';
import { publicFetch } from '../../../shared/api/publicFetch';
import { readData } from '../../../shared/api/types';
import type { Page } from '../../../shared/api/types';
import type {
  PublicSort,
  PublicWorkflowDetail,
  PublicWorkflowItem,
} from './types';

const PUBLIC_PATH = '/api/public/workflows';

function workflowPath(workflowId: string): string {
  return `${PUBLIC_PATH}/${encodeURIComponent(workflowId)}`;
}

/**
 * One page of the public list, anyone may read it. A cursor belongs to the
 * `sort` it came with, so a new sort always starts again without a cursor.
 */
export async function listPublicWorkflows(
  sort: PublicSort,
  cursor: string | null,
): Promise<Page<PublicWorkflowItem>> {
  const params = new URLSearchParams({ sort });
  if (cursor) params.set('cursor', cursor);
  const response = await publicFetch(`${PUBLIC_PATH}?${params.toString()}`);
  return readData(response);
}

/**
 * A public workflow with one published version: the chosen one, or the
 * representative one when no `versionId` is given.
 */
export async function getPublicWorkflow(
  workflowId: string,
  versionId?: string,
): Promise<PublicWorkflowDetail> {
  const path = versionId
    ? `${workflowPath(workflowId)}/versions/${encodeURIComponent(versionId)}`
    : workflowPath(workflowId);
  return readData(await publicFetch(path));
}

/**
 * Downloads the original JSON of exactly this published version. Unlike the rest
 * it needs a signed-in user, so it sends the token; without one it fails with 401.
 */
export async function downloadPublicVersion(
  workflowId: string,
  versionId: string,
  fallbackName: string,
): Promise<void> {
  const response = await authenticatedFetch(
    `${workflowPath(workflowId)}/versions/${encodeURIComponent(versionId)}/download`,
  );
  await saveResponseAsFile(response, fallbackName);
}
