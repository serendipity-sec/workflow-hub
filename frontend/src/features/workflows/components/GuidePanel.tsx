import { useCallback, useEffect, useId, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { useRequest } from '../../../shared/api/useRequest';
import { formatDateTime } from '../../../shared/format';
import { Button } from '../../../shared/ui/Button';
import { Tag } from '../../../shared/ui/Tag';
import { scanApi } from '../../security/api/scanApi';
import { getVersionGuide } from '../api/guideApi';
import type { VersionMetadata } from '../api/types';
import { canRetryLoad } from '../lib/errorMessages';
import {
  GUIDE_CONSENT_ITEMS,
  GUIDE_OVERWRITE_WARNING,
  describeGuideError,
  guideGenerationBlockReason,
  guideProvenanceTags,
  guidePublicWarning,
  isOwnerGuideAiGenerated,
} from '../lib/guide';
import {
  executeGuideCopy,
  executeGuideGenerate,
  executeGuideSave,
  initialGuidePanelState,
} from './guidePanelActions';
import type { GuideFocusTarget, GuidePanelState } from './guidePanelActions';
import { SafeMarkdown } from './SafeMarkdown';
import '../workflows.css';

/**
 * Owner panel for generating (once per version via AI after consent), copying
 * from an earlier version, and editing a version's Markdown application guide.
 */
export function GuidePanel({
  workflowId,
  version,
  earlierVersions,
  disabled,
  onBusyChange,
  onSaved,
  onStale,
  onClose,
}: {
  workflowId: string;
  version: VersionMetadata;
  /** Non-deleted versions created strictly earlier (`s.created_at < t.created_at`). */
  earlierVersions: VersionMetadata[];
  disabled: boolean;
  onBusyChange: (busy: boolean) => void;
  onSaved: (notice: string) => Promise<void>;
  onStale: (error: unknown) => Promise<void>;
  onClose: () => void;
}) {
  const fetchScan = useCallback(
    () => scanApi.getLatestScan(workflowId, version.versionId),
    [workflowId, version.versionId],
  );
  const fetchGuide = useCallback(
    () => getVersionGuide(workflowId, version.versionId),
    [workflowId, version.versionId],
  );
  const scanReq = useRequest(fetchScan);
  const guideReq = useRequest(fetchGuide);

  const [flow, setFlow] = useState<GuidePanelState>(initialGuidePanelState);
  const [copySourceId, setCopySourceId] = useState(
    earlierVersions[0]?.versionId ?? '',
  );
  const [busyAction, setBusyAction] = useState<
    'generate' | 'save' | 'copy' | null
  >(null);
  const errorId = useId();
  const blockReasonId = useId();
  const panelRef = useRef<HTMLDivElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const mountedRef = useRef(true);
  const busyRef = useRef<'generate' | 'save' | 'copy' | null>(null);
  const onBusyChangeRef = useRef(onBusyChange);

  useEffect(() => {
    onBusyChangeRef.current = onBusyChange;
  }, [onBusyChange]);

  useEffect(() => {
    mountedRef.current = true;
    panelRef.current?.focus();
    return () => {
      mountedRef.current = false;
      if (busyRef.current !== null) {
        busyRef.current = null;
        onBusyChangeRef.current(false);
      }
    };
  }, []);

  const selectedCopySourceId = earlierVersions.some(
    (item) => item.versionId === copySourceId,
  )
    ? copySourceId
    : (earlierVersions[0]?.versionId ?? '');

  const {
    mode,
    editorTab,
    consentChecked,
    draft,
    savedGuide,
    actionError,
    statusNotice,
  } = flow;

  const guide =
    savedGuide !== undefined
      ? savedGuide
      : guideReq.state.status === 'ready'
        ? guideReq.state.data
        : null;
  const locked = disabled || busyAction !== null;

  const blockReason = guideGenerationBlockReason(
    version,
    scanReq.state.status === 'ready' ? scanReq.state.data : null,
    {
      scanLoading: scanReq.state.status === 'loading',
      scanError: scanReq.state.status === 'error',
    },
  );

  function updateFlow(updater: (current: GuidePanelState) => GuidePanelState) {
    if (!mountedRef.current) return;
    setFlow(updater);
  }

  function applyFocus(target: GuideFocusTarget) {
    if (!mountedRef.current) return;
    if (target === 'textarea') textareaRef.current?.focus();
    else if (target === 'panel') panelRef.current?.focus();
  }

  function setBusy(next: 'generate' | 'save' | 'copy' | null) {
    if (!mountedRef.current) return;
    busyRef.current = next;
    setBusyAction(next);
    onBusyChangeRef.current(next !== null);
  }

  function openConsent() {
    updateFlow((current) => ({
      ...current,
      actionError: '',
      statusNotice: '',
      consentChecked: false,
      mode: 'consent',
    }));
  }

  function openEditor(initialContent: string) {
    updateFlow((current) => ({
      ...current,
      actionError: '',
      statusNotice: '',
      draft: initialContent,
      editorTab: 'write',
      mode: 'edit',
    }));
  }

  async function handleGenerate() {
    if (
      busyRef.current !== null ||
      disabled ||
      !consentChecked ||
      blockReason !== null
    ) {
      return;
    }
    setBusy('generate');
    try {
      const result = await executeGuideGenerate({
        state: flow,
        blockReason,
        workflowId,
        version,
        updateState: updateFlow,
        refreshGuide: guideReq.refresh,
        onStale,
      });
      applyFocus(result.focusTarget);
    } finally {
      setBusy(null);
    }
  }

  async function handleCopyFromVersion() {
    if (busyRef.current !== null || disabled || !selectedCopySourceId) return;
    setBusy('copy');
    try {
      const result = await executeGuideCopy({
        workflowId,
        version,
        sourceVersionId: selectedCopySourceId,
        updateState: updateFlow,
        onStale,
      });
      applyFocus(result.focusTarget);
    } finally {
      setBusy(null);
    }
  }

  async function handleSave(event: FormEvent) {
    event.preventDefault();
    if (busyRef.current !== null || disabled) return;
    setBusy('save');
    try {
      const result = await executeGuideSave({
        state: flow,
        workflowId,
        version,
        updateState: updateFlow,
        refreshGuide: guideReq.refresh,
        onSaved,
        onStale,
      });
      applyFocus(result.focusTarget);
    } finally {
      setBusy(null);
    }
  }

  const canRefreshScan =
    version.downloadEnabled &&
    (scanReq.state.status === 'error' ||
      (scanReq.state.status === 'ready' && blockReason !== null));

  return (
    <div
      ref={panelRef}
      tabIndex={-1}
      className="confirm-box guide-panel"
      role="region"
      aria-label={`${version.versionLabel} 적용 안내`}
    >
      <div className="guide-panel-header">
        <strong>{version.versionLabel} 적용 안내</strong>
        <Button variant="ghost" size="sm" disabled={locked} onClick={onClose}>
          닫기
        </Button>
      </div>

      {guideReq.state.status === 'loading' && (
        <p className="muted" role="status">
          적용 안내를 불러오는 중…
        </p>
      )}

      {guideReq.state.status === 'error' && (
        <div role="alert">
          <p>{describeGuideError(guideReq.state.error)}</p>
          {canRetryLoad(guideReq.state.error) && (
            <Button
              variant="secondary"
              size="sm"
              disabled={locked}
              onClick={guideReq.retry}
            >
              다시 불러오기
            </Button>
          )}
        </div>
      )}

      {guideReq.state.status === 'ready' && (
        <>
          {statusNotice && (
            <p className="muted" role="status">
              {statusNotice}
            </p>
          )}
          {actionError && (
            <p id={errorId} className="confirm-warning" role="alert">
              {actionError}
            </p>
          )}

          {mode === 'view' && guide === null && (
            <div className="guide-empty">
              <p className="muted">
                아직 이 버전의 적용 안내가 없습니다. 보안 검사가 완료된 버전에서
                AI로 1회 생성하거나 이전 버전 안내를 복사해 작성할 수 있습니다.
              </p>
              <div className="confirm-actions">
                <Button
                  size="sm"
                  disabled={locked || blockReason !== null}
                  aria-describedby={blockReason ? blockReasonId : undefined}
                  onClick={openConsent}
                >
                  적용 안내 생성
                </Button>
                {canRefreshScan && (
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={locked}
                    onClick={scanReq.retry}
                  >
                    검사 상태 다시 확인
                  </Button>
                )}
              </div>
              {blockReason && (
                <p id={blockReasonId} className="field-hint" role="note">
                  {blockReason}
                </p>
              )}
              {earlierVersions.length > 0 && (
                <div className="guide-copy-row">
                  <label>
                    <span className="muted">이전 버전 안내 복사</span>
                    <select
                      value={selectedCopySourceId}
                      disabled={locked}
                      onChange={(event) => setCopySourceId(event.target.value)}
                    >
                      {earlierVersions.map((item) => (
                        <option key={item.versionId} value={item.versionId}>
                          {item.versionLabel}
                        </option>
                      ))}
                    </select>
                  </label>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={locked || !selectedCopySourceId}
                    onClick={() => void handleCopyFromVersion()}
                  >
                    {busyAction === 'copy' ? '복사하는 중…' : '복사해 편집'}
                  </Button>
                </div>
              )}
            </div>
          )}

          {mode === 'consent' && (guide === null || !guide.generationUsed) && (
            <div
              className="guide-consent"
              role="group"
              aria-label="적용 안내 생성 전 동의"
            >
              <p className="confirm-warning">
                생성하기 전에 아래 내용을 확인하고 동의해 주세요.
              </p>
              <ul className="guide-consent-list">
                {GUIDE_CONSENT_ITEMS.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
              {guide !== null && (
                <p className="confirm-warning" role="note">
                  {GUIDE_OVERWRITE_WARNING}
                </p>
              )}
              {blockReason && (
                <p className="confirm-warning" role="alert">
                  {blockReason}
                </p>
              )}
              <label className="guide-consent-check">
                <input
                  type="checkbox"
                  checked={consentChecked}
                  disabled={locked}
                  onChange={(event) =>
                    updateFlow((current) => ({
                      ...current,
                      consentChecked: event.target.checked,
                    }))
                  }
                />
                외부 AI 전송, AI 안내의 오류 가능성, 검사 결과 우선 원칙을 모두
                확인했으며 적용 안내 생성에 동의합니다.
              </label>
              <div className="confirm-actions">
                <Button
                  size="sm"
                  disabled={locked || !consentChecked || blockReason !== null}
                  onClick={() => void handleGenerate()}
                >
                  {busyAction === 'generate'
                    ? '적용 안내 생성 중…'
                    : '동의하고 적용 안내 생성'}
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={locked}
                  onClick={() =>
                    updateFlow((current) => ({
                      ...current,
                      actionError: '',
                      statusNotice: '',
                      mode: 'view',
                    }))
                  }
                >
                  취소
                </Button>
              </div>
            </div>
          )}

          {mode === 'view' && guide !== null && (
            <div className="guide-viewer">
              <div className="guide-meta">
                {guideProvenanceTags({
                  aiGenerated: isOwnerGuideAiGenerated(guide),
                  authorEdited: guide.authorEdited,
                }).map((label) => (
                  <Tag key={label} tone="outline">
                    {label}
                  </Tag>
                ))}
                <span className="muted">
                  최종 수정 {formatDateTime(guide.updatedAt)}
                </span>
              </div>
              <p className="public-caution" role="note">
                {guidePublicWarning({
                  aiGenerated: isOwnerGuideAiGenerated(guide),
                })}
              </p>
              <SafeMarkdown content={guide.content} />
              <div className="confirm-actions">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={locked}
                  onClick={() => openEditor(guide.content)}
                >
                  적용 안내 편집
                </Button>
                {!guide.generationUsed && (
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={locked || blockReason !== null}
                    aria-describedby={blockReason ? blockReasonId : undefined}
                    onClick={openConsent}
                  >
                    AI로 새로 생성
                  </Button>
                )}
                {!guide.generationUsed && canRefreshScan && (
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={locked}
                    onClick={scanReq.retry}
                  >
                    검사 상태 다시 확인
                  </Button>
                )}
              </div>
              {!guide.generationUsed && blockReason && (
                <p id={blockReasonId} className="field-hint" role="note">
                  {blockReason}
                </p>
              )}
            </div>
          )}

          {mode === 'edit' && (
            <form
              className="guide-editor"
              noValidate
              onSubmit={(event) => void handleSave(event)}
            >
              <div
                className="guide-editor-tabs"
                role="group"
                aria-label="편집 모드"
              >
                <Button
                  type="button"
                  variant={editorTab === 'write' ? 'primary' : 'ghost'}
                  size="sm"
                  aria-pressed={editorTab === 'write'}
                  disabled={locked}
                  onClick={() =>
                    updateFlow((current) => ({
                      ...current,
                      editorTab: 'write',
                    }))
                  }
                >
                  마크다운 작성
                </Button>
                <Button
                  type="button"
                  variant={editorTab === 'preview' ? 'primary' : 'ghost'}
                  size="sm"
                  aria-pressed={editorTab === 'preview'}
                  disabled={locked}
                  onClick={() =>
                    updateFlow((current) => ({
                      ...current,
                      editorTab: 'preview',
                    }))
                  }
                >
                  미리보기
                </Button>
              </div>

              {editorTab === 'write' ? (
                <label className="field">
                  적용 안내 본문 (마크다운)
                  <textarea
                    ref={textareaRef}
                    rows={12}
                    value={draft}
                    disabled={locked}
                    aria-invalid={Boolean(actionError)}
                    aria-describedby={actionError ? errorId : undefined}
                    onChange={(event) =>
                      updateFlow((current) => ({
                        ...current,
                        draft: event.target.value,
                      }))
                    }
                    placeholder="# 로컬 n8n / n8n Cloud 적용 안내"
                  />
                  <span className="field-hint">
                    공개 페이지에 표시할 적용 안내를 마크다운으로 편집합니다.
                    비밀값(API 키·토큰 등)이 포함되면 저장이 거절됩니다.
                  </span>
                </label>
              ) : (
                <div
                  className="guide-preview-box"
                  aria-label="마크다운 미리보기"
                >
                  {draft.trim() ? (
                    <SafeMarkdown content={draft} />
                  ) : (
                    <p className="muted">미리 볼 내용이 없습니다.</p>
                  )}
                </div>
              )}

              <div className="confirm-actions">
                <Button type="submit" size="sm" disabled={locked}>
                  {busyAction === 'save' ? '저장하는 중…' : '적용 안내 저장'}
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={locked}
                  onClick={() =>
                    updateFlow((current) => ({
                      ...current,
                      actionError: '',
                      statusNotice: '',
                      mode: 'view',
                    }))
                  }
                >
                  취소
                </Button>
              </div>
            </form>
          )}
        </>
      )}
    </div>
  );
}
