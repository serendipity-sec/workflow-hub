import { ApiError } from '../../../shared/api/client';
import {
  generateVersionGuide,
  getVersionGuide,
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
  getVersionGuide: typeof getVersionGuide;
  generateVersionGuide: typeof generateVersionGuide;
  saveVersionGuide: typeof saveVersionGuide;
};

const defaultApi: GuidePanelApi = {
  getVersionGuide,
  generateVersionGuide,
  saveVersionGuide,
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
      draft: created.contentMarkdown,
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
 * Copies Markdown from another version into `draft` and enters edit mode.
 * Never persists or calls `saveVersionGuide` automatically.
 */
export async function executeGuideCopy({
  workflowId,
  sourceVersionId,
  updateState,
  api = defaultApi,
}: {
  workflowId: string;
  sourceVersionId: string;
  updateState: StateUpdater;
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
    const source = await api.getVersionGuide(workflowId, sourceVersionId);
    if (!source) {
      updateState((current) => ({
        ...current,
        actionError: '선택한 버전에 저장된 적용 안내가 없습니다.',
      }));
      return { ran: true, focusTarget: 'panel' };
    }
    updateState((current) => ({
      ...current,
      draft: source.contentMarkdown,
      editorTab: 'write',
      mode: 'edit',
      actionError: '',
      statusNotice:
        '선택한 버전의 적용 안내를 불러왔습니다. 필요한 부분을 수정한 뒤 저장해 주세요.',
    }));
    return { ran: true, focusTarget: 'none' };
  } catch (error) {
    updateState((current) => ({
      ...current,
      actionError: describeGuideError(error),
      statusNotice: '',
    }));
    return { ran: true, focusTarget: 'panel' };
  }
}

/**
 * Validates and saves the current `draft`. Preserves `draft` and edit mode
 * when saving fails so the owner does not lose edits.
 */
export async function executeGuideSave({
  state,
  workflowId,
  version,
  updateState,
  onSaved,
  onStale,
  api = defaultApi,
}: {
  state: GuidePanelState;
  workflowId: string;
  version: Pick<VersionMetadata, 'versionId' | 'versionLabel'>;
  updateState: StateUpdater;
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
    if (isStaleError(error)) {
      await onStale(error);
      return { ran: true, focusTarget: 'none' };
    }
    updateState((current) => ({
      ...current,
      actionError: describeGuideError(error),
      statusNotice: '',
    }));
    return { ran: true, focusTarget: 'panel' };
  }
}
