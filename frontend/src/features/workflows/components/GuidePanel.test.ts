import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../../shared/api/client';
import type { VersionGuide } from '../api/types';
import { GUIDE_OVERWRITE_WARNING } from '../lib/guide';
import {
  executeGuideCopy,
  executeGuideGenerate,
  executeGuideSave,
  initialGuidePanelState,
} from './guidePanelActions';
import type { GuidePanelApi, GuidePanelState } from './guidePanelActions';
import { GuideConsentSection, GuideViewerSection } from './GuidePanelSections';

const VERSION = { versionId: 'v-2', versionLabel: 'v2' };

const GENERATED_GUIDE: VersionGuide = {
  content: '# AI 생성 안내\n\n1. 워크플로를 가져옵니다.',
  model: 'gpt-6-luna',
  generatedAt: '2026-12-06T00:00:00Z',
  updatedAt: '2026-12-06T00:00:00Z',
  authorEdited: false,
  generationUsed: true,
};

const COPIED_GUIDE: VersionGuide = {
  content: '# 이전 버전 안내\n\n- 자격 증명을 연결합니다.',
  model: 'gpt-6-luna',
  generatedAt: '2026-12-05T00:00:00Z',
  updatedAt: '2026-12-06T00:30:00Z',
  authorEdited: true,
  generationUsed: false,
};

function makeHarness(initial?: Partial<GuidePanelState>) {
  let state: GuidePanelState = { ...initialGuidePanelState(), ...initial };
  const updateState = (
    updater: (current: GuidePanelState) => GuidePanelState,
  ) => {
    state = updater(state);
  };
  const api: GuidePanelApi = {
    generateVersionGuide: vi.fn(),
    saveVersionGuide: vi.fn(),
    copyVersionGuide: vi.fn(),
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
    expect(h.getState().draft).toBe(GENERATED_GUIDE.content);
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

  it('copies an earlier version guide via POST /copy into edit mode without calling save', async () => {
    const h = makeHarness({ mode: 'view', savedGuide: undefined, draft: '' });
    vi.mocked(h.api.copyVersionGuide).mockResolvedValueOnce(COPIED_GUIDE);

    const result = await executeGuideCopy({
      workflowId: 'wf-1',
      version: VERSION,
      sourceVersionId: 'v-1',
      updateState: h.updateState,
      refreshGuide: h.refreshGuide,
      onStale: h.onStale,
      api: h.api,
    });

    expect(result.ran).toBe(true);
    expect(h.api.copyVersionGuide).toHaveBeenCalledWith('wf-1', 'v-2', 'v-1');
    expect(h.api.saveVersionGuide).not.toHaveBeenCalled();
    expect(h.getState().mode).toBe('edit');
    expect(h.getState().draft).toBe(COPIED_GUIDE.content);
    expect(h.getState().savedGuide).toEqual(COPIED_GUIDE);
  });

  it('refreshes target guide on non-stale copy errors so an already-copied guide can appear', async () => {
    const h = makeHarness({ mode: 'view', savedGuide: null });
    vi.mocked(h.api.copyVersionGuide).mockRejectedValueOnce(
      new ApiError(409, 'GUIDE_COPY_UNAVAILABLE'),
    );

    const result = await executeGuideCopy({
      workflowId: 'wf-1',
      version: VERSION,
      sourceVersionId: 'v-1',
      updateState: h.updateState,
      refreshGuide: h.refreshGuide,
      onStale: h.onStale,
      api: h.api,
    });

    expect(result.focusTarget).toBe('panel');
    expect(h.onStale).not.toHaveBeenCalled();
    expect(h.refreshGuide).toHaveBeenCalledTimes(1);
    expect(h.getState().savedGuide).toBeUndefined();
    expect(h.getState().actionError).toMatch(/복사할 수 없습니다/);
  });

  it('delegates stale version errors during copy to onStale without calling refreshGuide', async () => {
    const staleErr = new ApiError(404, 'WORKFLOW_VERSION_NOT_FOUND');
    const h = makeHarness({ mode: 'view' });
    vi.mocked(h.api.copyVersionGuide).mockRejectedValueOnce(staleErr);

    await executeGuideCopy({
      workflowId: 'wf-1',
      version: VERSION,
      sourceVersionId: 'v-1',
      updateState: h.updateState,
      refreshGuide: h.refreshGuide,
      onStale: h.onStale,
      api: h.api,
    });

    expect(h.onStale).toHaveBeenCalledWith(staleErr);
    expect(h.refreshGuide).not.toHaveBeenCalled();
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
      refreshGuide: h.refreshGuide,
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

  it('refreshes server guide while preserving draft and edit mode on GUIDE_CHANGED', async () => {
    const editedDraft = '# 충돌 전 내 수정 초안';
    const h = makeHarness({
      mode: 'edit',
      draft: editedDraft,
      savedGuide: GENERATED_GUIDE,
    });
    vi.mocked(h.api.saveVersionGuide).mockRejectedValueOnce(
      new ApiError(409, 'GUIDE_CHANGED'),
    );

    const result = await executeGuideSave({
      state: h.getState(),
      workflowId: 'wf-1',
      version: VERSION,
      updateState: h.updateState,
      refreshGuide: h.refreshGuide,
      onSaved: h.onSaved,
      onStale: h.onStale,
      api: h.api,
    });

    expect(result.focusTarget).toBe('panel');
    expect(h.refreshGuide).toHaveBeenCalledTimes(1);
    expect(h.getState().mode).toBe('edit');
    expect(h.getState().draft).toBe(editedDraft);
    expect(h.getState().savedGuide).toBeUndefined();
    expect(h.getState().actionError).toMatch(/변경되어/);
  });

  it('saves valid draft, returns to view mode, and notifies parent', async () => {
    const editedDraft = '# 최종 수정 안내';
    const updatedGuide: VersionGuide = {
      ...GENERATED_GUIDE,
      content: editedDraft,
      authorEdited: true,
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
      refreshGuide: h.refreshGuide,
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

  it('preserves draft and refreshes guide instead of calling onStale on 404 GUIDE_NOT_FOUND', async () => {
    const editedDraft = '# 삭제된 안내의 로컬 초안';
    const h = makeHarness({
      mode: 'edit',
      draft: editedDraft,
      savedGuide: GENERATED_GUIDE,
    });
    vi.mocked(h.api.saveVersionGuide).mockRejectedValueOnce(
      new ApiError(404, 'GUIDE_NOT_FOUND'),
    );

    const result = await executeGuideSave({
      state: h.getState(),
      workflowId: 'wf-1',
      version: VERSION,
      updateState: h.updateState,
      refreshGuide: h.refreshGuide,
      onSaved: h.onSaved,
      onStale: h.onStale,
      api: h.api,
    });

    expect(result.focusTarget).toBe('panel');
    expect(h.onStale).not.toHaveBeenCalled();
    expect(h.refreshGuide).toHaveBeenCalledTimes(1);
    expect(h.getState().mode).toBe('edit');
    expect(h.getState().draft).toBe(editedDraft);
    expect(h.getState().savedGuide).toBeUndefined();
    expect(h.getState().actionError).toMatch(/적용 안내를 찾을 수 없습니다/);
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
      refreshGuide: h.refreshGuide,
      onSaved: h.onSaved,
      onStale: h.onStale,
      api: h.api,
    });

    expect(h.onStale).toHaveBeenCalledWith(staleErr);
    expect(h.onSaved).not.toHaveBeenCalled();
  });
});

describe('GuidePanel presentation sections (overwrite warning & generationUsed)', () => {
  const noop = () => {};

  it('shows GUIDE_OVERWRITE_WARNING in consent view only when an existing guide will be overwritten', () => {
    const overwriteHtml = renderToStaticMarkup(
      createElement(GuideConsentSection, {
        existingGuide: true,
        blockReason: null,
        consentChecked: false,
        locked: false,
        generating: false,
        onConsentChange: noop,
        onGenerate: noop,
        onCancel: noop,
      }),
    );
    expect(overwriteHtml).toContain(GUIDE_OVERWRITE_WARNING);

    const freshHtml = renderToStaticMarkup(
      createElement(GuideConsentSection, {
        existingGuide: false,
        blockReason: null,
        consentChecked: false,
        locked: false,
        generating: false,
        onConsentChange: noop,
        onGenerate: noop,
        onCancel: noop,
      }),
    );
    expect(freshHtml).not.toContain(GUIDE_OVERWRITE_WARNING);
  });

  it('shows AI regeneration and scan-refresh controls when generationUsed is false, and hides them when true', () => {
    const copiedHtml = renderToStaticMarkup(
      createElement(GuideViewerSection, {
        guide: COPIED_GUIDE,
        blockReason: '보안 검사가 진행 중입니다.',
        blockReasonId: 'block-v2',
        canRefreshScan: true,
        locked: false,
        onEdit: noop,
        onOpenConsent: noop,
        onRefreshScan: noop,
      }),
    );
    expect(copiedHtml).toContain('적용 안내 편집');
    expect(copiedHtml).toContain('AI로 새로 생성');
    expect(copiedHtml).toContain('검사 상태 다시 확인');
    expect(copiedHtml).toContain('보안 검사가 진행 중입니다.');

    const generatedHtml = renderToStaticMarkup(
      createElement(GuideViewerSection, {
        guide: GENERATED_GUIDE,
        blockReason: '보안 검사가 진행 중입니다.',
        blockReasonId: 'block-v2',
        canRefreshScan: true,
        locked: false,
        onEdit: noop,
        onOpenConsent: noop,
        onRefreshScan: noop,
      }),
    );
    expect(generatedHtml).toContain('적용 안내 편집');
    expect(generatedHtml).not.toContain('AI로 새로 생성');
    expect(generatedHtml).not.toContain('검사 상태 다시 확인');
    expect(generatedHtml).not.toContain('보안 검사가 진행 중입니다.');
  });
});
