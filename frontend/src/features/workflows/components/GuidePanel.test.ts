import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../../shared/api/client';
import type { VersionGuide } from '../api/types';
import {
  executeGuideCopy,
  executeGuideGenerate,
  executeGuideSave,
  initialGuidePanelState,
} from './guidePanelActions';
import type { GuidePanelApi, GuidePanelState } from './guidePanelActions';

const VERSION = { versionId: 'v-2', versionLabel: 'v2' };

const GENERATED_GUIDE: VersionGuide = {
  workflowId: 'wf-1',
  versionId: 'v-2',
  contentMarkdown: '# AI 생성 안내\n\n1. 워크플로를 가져옵니다.',
  aiGenerated: true,
  editedByAuthor: false,
  model: 'gpt-6-luna',
  createdAt: '2026-12-06T00:00:00Z',
  updatedAt: '2026-12-06T00:00:00Z',
};

const SOURCE_GUIDE: VersionGuide = {
  workflowId: 'wf-1',
  versionId: 'v-1',
  contentMarkdown: '# 이전 버전 안내\n\n- 자격 증명을 연결합니다.',
  aiGenerated: true,
  editedByAuthor: true,
  model: 'gpt-6-luna',
  createdAt: '2026-12-05T00:00:00Z',
  updatedAt: '2026-12-05T01:00:00Z',
};

function makeHarness(initial?: Partial<GuidePanelState>) {
  let state: GuidePanelState = { ...initialGuidePanelState(), ...initial };
  const updateState = (
    updater: (current: GuidePanelState) => GuidePanelState,
  ) => {
    state = updater(state);
  };
  const api: GuidePanelApi = {
    getVersionGuide: vi.fn(),
    generateVersionGuide: vi.fn(),
    saveVersionGuide: vi.fn(),
  };
  const refreshGuide = vi.fn(async () => true);
  const onSaved = vi.fn(async () => {});
  const onStale = vi.fn(async () => {});
  return {
    getState: () => state,
    updateState,
    api,
    refreshGuide,
    onSaved,
    onStale,
  };
}

describe('GuidePanel interactions (consent, copy, save)', () => {
  it('does not request AI generation before consent is checked or while blocked', async () => {
    const h = makeHarness({ mode: 'consent', consentChecked: false });

    const beforeConsent = await executeGuideGenerate({
      state: h.getState(),
      blockReason: null,
      workflowId: 'wf-1',
      version: VERSION,
      updateState: h.updateState,
      refreshGuide: h.refreshGuide,
      onStale: h.onStale,
      api: h.api,
    });
    expect(beforeConsent.ran).toBe(false);
    expect(h.api.generateVersionGuide).not.toHaveBeenCalled();

    h.updateState((current) => ({ ...current, consentChecked: true }));
    const whileBlocked = await executeGuideGenerate({
      state: h.getState(),
      blockReason: '보안 검사가 완료되지 않아 적용 안내를 생성할 수 없습니다.',
      workflowId: 'wf-1',
      version: VERSION,
      updateState: h.updateState,
      refreshGuide: h.refreshGuide,
      onStale: h.onStale,
      api: h.api,
    });
    expect(whileBlocked.ran).toBe(false);
    expect(h.api.generateVersionGuide).not.toHaveBeenCalled();
  });

  it('generates once consent is checked and opens the editor with generated Markdown', async () => {
    const h = makeHarness({ mode: 'consent', consentChecked: true });
    vi.mocked(h.api.generateVersionGuide).mockResolvedValueOnce(
      GENERATED_GUIDE,
    );

    const result = await executeGuideGenerate({
      state: h.getState(),
      blockReason: null,
      workflowId: 'wf-1',
      version: VERSION,
      updateState: h.updateState,
      refreshGuide: h.refreshGuide,
      onStale: h.onStale,
      api: h.api,
    });

    expect(result.ran).toBe(true);
    expect(h.api.generateVersionGuide).toHaveBeenCalledWith('wf-1', 'v-2');
    expect(h.getState().mode).toBe('edit');
    expect(h.getState().savedGuide).toEqual(GENERATED_GUIDE);
    expect(h.getState().draft).toBe(GENERATED_GUIDE.contentMarkdown);
  });

  it('refreshes the existing guide and returns to view mode on GUIDE_ALREADY_GENERATED', async () => {
    const h = makeHarness({ mode: 'consent', consentChecked: true });
    vi.mocked(h.api.generateVersionGuide).mockRejectedValueOnce(
      new ApiError(409, 'GUIDE_ALREADY_GENERATED'),
    );

    const result = await executeGuideGenerate({
      state: h.getState(),
      blockReason: null,
      workflowId: 'wf-1',
      version: VERSION,
      updateState: h.updateState,
      refreshGuide: h.refreshGuide,
      onStale: h.onStale,
      api: h.api,
    });

    expect(result.focusTarget).toBe('panel');
    expect(h.refreshGuide).toHaveBeenCalledTimes(1);
    expect(h.getState().mode).toBe('view');
    expect(h.getState().actionError).toMatch(/이미 AI 적용 안내/);
  });

  it('copies another version guide into draft only without auto-saving', async () => {
    const h = makeHarness({ mode: 'view', savedGuide: undefined, draft: '' });
    vi.mocked(h.api.getVersionGuide).mockResolvedValueOnce(SOURCE_GUIDE);

    const result = await executeGuideCopy({
      workflowId: 'wf-1',
      sourceVersionId: 'v-1',
      updateState: h.updateState,
      api: h.api,
    });

    expect(result.ran).toBe(true);
    expect(h.api.getVersionGuide).toHaveBeenCalledWith('wf-1', 'v-1');
    expect(h.api.saveVersionGuide).not.toHaveBeenCalled();
    expect(h.getState().mode).toBe('edit');
    expect(h.getState().draft).toBe(SOURCE_GUIDE.contentMarkdown);
    expect(h.getState().savedGuide).toBeUndefined();
  });

  it('keeps edit mode and preserves draft when saving fails with a server error', async () => {
    const editedDraft =
      '# 수정 중인 초안\n\n중요한 설명이 그대로 남아야 합니다.';
    const h = makeHarness({
      mode: 'edit',
      draft: editedDraft,
      savedGuide: GENERATED_GUIDE,
    });
    vi.mocked(h.api.saveVersionGuide).mockRejectedValueOnce(
      new ApiError(422, 'GUIDE_SECRET_DETECTED'),
    );

    const result = await executeGuideSave({
      state: h.getState(),
      workflowId: 'wf-1',
      version: VERSION,
      updateState: h.updateState,
      onSaved: h.onSaved,
      onStale: h.onStale,
      api: h.api,
    });

    expect(result.ran).toBe(true);
    expect(result.focusTarget).toBe('panel');
    expect(h.getState().mode).toBe('edit');
    expect(h.getState().draft).toBe(editedDraft);
    expect(h.getState().actionError).toMatch(/비밀값/);
    expect(h.onSaved).not.toHaveBeenCalled();
  });

  it('saves valid draft, returns to view mode, and notifies parent', async () => {
    const editedDraft = '# 최종 수정 안내';
    const updatedGuide: VersionGuide = {
      ...GENERATED_GUIDE,
      contentMarkdown: editedDraft,
      editedByAuthor: true,
    };
    const h = makeHarness({
      mode: 'edit',
      draft: editedDraft,
      savedGuide: GENERATED_GUIDE,
    });
    vi.mocked(h.api.saveVersionGuide).mockResolvedValueOnce(updatedGuide);

    await executeGuideSave({
      state: h.getState(),
      workflowId: 'wf-1',
      version: VERSION,
      updateState: h.updateState,
      onSaved: h.onSaved,
      onStale: h.onStale,
      api: h.api,
    });

    expect(h.api.saveVersionGuide).toHaveBeenCalledWith(
      'wf-1',
      'v-2',
      editedDraft,
    );
    expect(h.getState().mode).toBe('view');
    expect(h.getState().savedGuide).toEqual(updatedGuide);
    expect(h.onSaved).toHaveBeenCalledWith('v2의 적용 안내를 저장했습니다.');
  });

  it('delegates stale version errors during save to onStale with the original error', async () => {
    const staleErr = new ApiError(404, 'WORKFLOW_VERSION_NOT_FOUND');
    const h = makeHarness({ mode: 'edit', draft: '# 안내' });
    vi.mocked(h.api.saveVersionGuide).mockRejectedValueOnce(staleErr);

    await executeGuideSave({
      state: h.getState(),
      workflowId: 'wf-1',
      version: VERSION,
      updateState: h.updateState,
      onSaved: h.onSaved,
      onStale: h.onStale,
      api: h.api,
    });

    expect(h.onStale).toHaveBeenCalledWith(staleErr);
    expect(h.onSaved).not.toHaveBeenCalled();
  });
});
