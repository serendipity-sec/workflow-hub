import { ApiError } from '../../../shared/api/client';
import {
  copyVersionGuide,
  generateVersionGuide,
  saveVersionGuide,
} from '../api/guideApi';
import type { VersionGuide, VersionMetadata } from '../api/types';
import { isStaleError } from '../lib/deletion';
import { describeGuideError, validateGuideContent } from '../lib/guide';

export type GuidePanelMode = 'view' | 'consent' | 'edit';
export type GuideEditorTab = 'write' | 'preview';
export type GuideFocusTarget = 'none' | 'panel' | 'textarea';

export type GuidePanelState = {
  mode: GuidePanelMode;
  editorTab: GuideEditorTab;
  consentChecked: boolean;
  draft: string;
  savedGuide: VersionGuide | null | undefined;
  actionError: string;
  statusNotice: string;
};

export type GuidePanelApi = {
  generateVersionGuide: typeof generateVersionGuide;
  saveVersionGuide: typeof saveVersionGuide;
  copyVersionGuide: typeof copyVersionGuide;
};

const defaultApi: GuidePanelApi = {
  generateVersionGuide,
  saveVersionGuide,
  copyVersionGuide,
};

export function initialGuidePanelState(): GuidePanelState {
  return {
    mode: 'view',
    editorTab: 'write',
    consentChecked: false,
    draft: '',
    savedGuide: undefined,
    actionError: '',
    statusNotice: '',
  };
}

type StateUpdater = (
  updater: (current: GuidePanelState) => GuidePanelState,
) => void;

/**
 * Generates an AI guide once consent is granted and no block reason applies.
 * Refreshes the existing guide when the server reports `GUIDE_ALREADY_GENERATED`.
 */
export async function executeGuideGenerate({
  state,
  blockReason,
  workflowId,
  version,
  updateState,
  refreshGuide,
  onStale,
  api = defaultApi,
}: {
  state: GuidePanelState;
  blockReason: string | null;
  workflowId: string;
  version: Pick<VersionMetadata, 'versionId' | 'versionLabel'>;
  updateState: StateUpdater;
  refreshGuide: () => Promise<unknown>;
  onStale: (error: unknown) => Promise<void>;
  api?: GuidePanelApi;
}): Promise<{ ran: boolean; focusTarget: GuideFocusTarget }> {
  if (!state.consentChecked || blockReason !== null) {
    return { ran: false, focusTarget: 'none' };
  }
  updateState((current) => ({
    ...current,
    actionError: '',
    statusNotice: '',
  }));
  try {
    const created = await api.generateVersionGuide(
      workflowId,
      version.versionId,
    );
    updateState((current) => ({
      ...current,
      savedGuide: created,
      draft: created.content,
      editorTab: 'write',
      mode: 'edit',
      actionError: '',
      statusNotice:
        'AI 적용 안내를 생성했습니다. 내용을 검토·수정한 뒤 저장해 주세요.',
    }));
    return { ran: true, focusTarget: 'none' };
  } catch (error) {
    if (isStaleError(error)) {
      await onStale(error);
      return { ran: true, focusTarget: 'none' };
    }
    const message = describeGuideError(error);
    if (error instanceof ApiError && error.code === 'GUIDE_ALREADY_GENERATED') {
      updateState((current) => ({
        ...current,
        savedGuide: undefined,
        actionError: message,
        statusNotice: '',
      }));
      await refreshGuide();
      updateState((current) => ({
        ...current,
        mode: 'view',
      }));
    } else {
      updateState((current) => ({
        ...current,
        actionError: message,
        statusNotice: '',
      }));
    }
    return { ran: true, focusTarget: 'panel' };
  }
}

/**
 * Copies the guide from an earlier version into this version via
 * `POST .../guide/copy` (without consuming AI generation) and opens edit mode
 * without automatically calling `PATCH .../guide`.
 */
export async function executeGuideCopy({
  workflowId,
  version,
  sourceVersionId,
  updateState,
  refreshGuide,
  onStale,
  api = defaultApi,
}: {
  workflowId: string;
  version: Pick<VersionMetadata, 'versionId' | 'versionLabel'>;
  sourceVersionId: string;
  updateState: StateUpdater;
  refreshGuide: () => Promise<unknown>;
  onStale: (error: unknown) => Promise<void>;
  api?: GuidePanelApi;
}): Promise<{ ran: boolean; focusTarget: GuideFocusTarget }> {
  if (!sourceVersionId) {
    return { ran: false, focusTarget: 'none' };
  }
  updateState((current) => ({
    ...current,
    actionError: '',
    statusNotice: '',
  }));
  try {
    const copied = await api.copyVersionGuide(
      workflowId,
      version.versionId,
      sourceVersionId,
    );
    updateState((current) => ({
      ...current,
      savedGuide: copied,
      draft: copied.content,
      editorTab: 'write',
      mode: 'edit',
      actionError: '',
      statusNotice:
        '이전 버전의 적용 안내를 이 버전으로 복사했습니다. 필요한 부분을 수정한 뒤 저장해 주세요.',
    }));
    return { ran: true, focusTarget: 'none' };
  } catch (error) {
    if (isStaleError(error)) {
      await onStale(error);
      return { ran: true, focusTarget: 'none' };
    }
    updateState((current) => ({
      ...current,
      savedGuide: undefined,
      actionError: describeGuideError(error),
      statusNotice: '',
    }));
    await refreshGuide();
    return { ran: true, focusTarget: 'panel' };
  }
}

/**
 * Validates and saves the current `draft` via `PATCH .../guide`. Preserves
 * `draft` and edit mode when saving fails so the owner does not lose edits.
 */
export async function executeGuideSave({
  state,
  workflowId,
  version,
  updateState,
  refreshGuide,
  onSaved,
  onStale,
  api = defaultApi,
}: {
  state: GuidePanelState;
  workflowId: string;
  version: Pick<VersionMetadata, 'versionId' | 'versionLabel'>;
  updateState: StateUpdater;
  refreshGuide: () => Promise<unknown>;
  onSaved: (notice: string) => Promise<void>;
  onStale: (error: unknown) => Promise<void>;
  api?: GuidePanelApi;
}): Promise<{ ran: boolean; focusTarget: GuideFocusTarget }> {
  const validationError = validateGuideContent(state.draft);
  if (validationError) {
    const focusTarget: GuideFocusTarget =
      state.editorTab === 'write' ? 'textarea' : 'panel';
    updateState((current) => ({
      ...current,
      editorTab: 'write',
      actionError: validationError,
      statusNotice: '',
    }));
    return { ran: false, focusTarget };
  }
  updateState((current) => ({
    ...current,
    actionError: '',
    statusNotice: '',
  }));
  try {
    const updated = await api.saveVersionGuide(
      workflowId,
      version.versionId,
      state.draft,
    );
    updateState((current) => ({
      ...current,
      savedGuide: updated,
      mode: 'view',
      actionError: '',
      statusNotice: '',
    }));
    await onSaved(`${version.versionLabel}의 적용 안내를 저장했습니다.`);
    return { ran: true, focusTarget: 'none' };
  } catch (error) {
    const isGuideNotFound =
      error instanceof ApiError && error.code === 'GUIDE_NOT_FOUND';
    if (isStaleError(error) && !isGuideNotFound) {
      await onStale(error);
      return { ran: true, focusTarget: 'none' };
    }
    if (
      error instanceof ApiError &&
      (error.code === 'GUIDE_CHANGED' || error.code === 'GUIDE_NOT_FOUND')
    ) {
      updateState((current) => ({
        ...current,
        savedGuide: undefined,
        actionError: describeGuideError(error),
        statusNotice: '',
      }));
      await refreshGuide();
      return { ran: true, focusTarget: 'panel' };
    }
    updateState((current) => ({
      ...current,
      actionError: describeGuideError(error),
      statusNotice: '',
    }));
    return { ran: true, focusTarget: 'panel' };
  }
}
