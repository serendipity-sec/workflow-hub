import { useCallback, useEffect, useRef, useState } from 'react';
import { usePagedList } from '../../../shared/api/usePagedList';
import { formatDateTime } from '../../../shared/format';
import { Button } from '../../../shared/ui/Button';
import { Card } from '../../../shared/ui/Card';
import { Icon } from '../../../shared/ui/Icon';
import {
  EmptyState,
  ErrorState,
  LoadingState,
} from '../../../shared/ui/PageStates';
import { Switch } from '../../../shared/ui/Switch';
import { Tag } from '../../../shared/ui/Tag';
import {
  deleteVersion,
  downloadVersion,
  listVersions,
  publishVersion,
  restoreVersion,
  setDownloadAvailability,
  withdrawVersion,
} from '../api/api';
import {
  allowsWorkflowDelete,
  asksAboutWorkflowAgain,
  deletionNotice,
  isDeleted,
  isLastVersionRemaining,
  isStaleError,
  LAST_VERSION_DROPPED,
  LAST_VERSION_PROMPT,
  lastVersionRisk,
  restoreDeadline,
  restoreNotice,
} from '../lib/deletion';
import type { LastVersionRisk } from '../lib/deletion';
import { canRetryLoad, describeWorkflowError } from '../lib/errorMessages';
import { formatBytes } from '../lib/fileIdentityView';
import { publicationLabel, publicationNotice } from '../lib/publication';
import { HashCopyButton } from './FileIdentity';
import { GuidePanel } from './GuidePanel';
import { MoreMenu } from './MoreMenu';
import { PublishPanel } from './PublishPanel';
import type {
  DeletionResult,
  PublishInput,
  VersionMetadata,
} from '../api/types';
import '../workflows.css';

type Action =
  | 'download'
  | 'availability'
  | 'delete'
  | 'restore'
  | 'publish'
  | 'withdraw'
  | 'guide'
  | 'guide-stale';
type Busy = { versionId: string; action: Action; target?: boolean };

/**
 * The publish form, withdraw question, or application guide panel open under
 * one version. `signal` is the list reload it was opened in: the rows are
 * rebuilt on every reload, so a panel from an earlier one must not come back
 * empty.
 */
type Panel = {
  versionId: string;
  kind: 'publish' | 'withdraw' | 'guide';
  signal: number;
};

type Actions = {
  download: (version: VersionMetadata) => void;
  toggleDownload: (version: VersionMetadata) => void;
  /** `allowWorkflowDelete` is true only when the user confirmed that outcome. */
  remove: (version: VersionMetadata, allowWorkflowDelete: boolean) => void;
  restore: (version: VersionMetadata) => void;
  /** Rejects with the error the publish form shows; a stale version is shown above the list. */
  publish: (version: VersionMetadata, input: PublishInput) => Promise<void>;
  withdraw: (version: VersionMetadata) => void;
  setGuideBusy: (version: VersionMetadata, busy: boolean) => void;
  guideSaved: (notice: string) => Promise<void>;
  guideStale: (version: VersionMetadata, error: unknown) => Promise<void>;
};

/**
 * Version history of one workflow: download, allow or block downloads, publish
 * or withdraw, delete, and restore deleted versions until their deadline. One
 * action runs at a time.
 */
export function VersionList({
  workflowId,
  reloadSignal,
  locked,
  onBusyChange,
  onChanged,
  onStale,
  onWorkflowDeleted,
}: {
  workflowId: string;
  /** Changes when the page knows the list is out of date, e.g. after a registration. */
  reloadSignal: number;
  /** Set while another part of the page runs an action. */
  locked: boolean;
  onBusyChange: (busy: boolean) => void;
  /**
   * A version changed; the page shows `notice` and reloads the latest version.
   * The action stays busy until the returned reload has finished.
   */
  onChanged: (notice: string) => Promise<void>;
  /** The server no longer has what the page shows, e.g. deleted in another tab. */
  onStale: () => Promise<unknown>;
  /** The last version was deleted, so the whole workflow is deleted too. */
  onWorkflowDeleted: (notice: string) => void;
}) {
  const [includeDeleted, setIncludeDeleted] = useState(false);
  // Bumped after every change so the list shows what the server now has.
  const [reloadKey, setReloadKey] = useState(0);
  // Kept here, not in the rows, so a reload or toggle cannot drop the lock.
  const [busy, setBusy] = useState<Busy | null>(null);
  const busyRef = useRef<Busy | null>(null);
  const [confirmingId, setConfirmingId] = useState<string | null>(null);
  const [panel, setPanel] = useState<Panel | null>(null);
  // The version the server reported as the last one after a version-only delete.
  // Kept whole, not by ID, because its row may be on a page that is not loaded.
  const [lastVersion, setLastVersion] = useState<VersionMetadata | null>(null);
  const [actionError, setActionError] = useState('');
  const headingRef = useRef<HTMLHeadingElement>(null);
  // Stable so the rows' effect does not rerun on every render.
  const forgetLastVersion = useCallback(() => {
    setLastVersion(null);
    setActionError(LAST_VERSION_DROPPED);
  }, []);

  function updateBusy(next: Busy | null) {
    busyRef.current = next;
    setBusy(next);
    onBusyChange(next !== null);
  }

  function closeConfirm() {
    setConfirmingId(null);
    setPanel(null);
    setLastVersion(null);
  }

  function reload() {
    closeConfirm();
    setReloadKey((key) => key + 1);
  }

  async function run(
    version: VersionMetadata,
    action: Action,
    task: () => Promise<void>,
    target?: boolean,
  ) {
    updateBusy({ versionId: version.versionId, action, target });
    setActionError('');
    try {
      await task();
    } catch (error) {
      setActionError(describeWorkflowError(error));
      // Deleted, restored or cleaned up elsewhere: show the server's state.
      if (isStaleError(error)) {
        reload();
        await onStale();
      }
    } finally {
      updateBusy(null);
    }
  }

  const actions: Actions = {
    download: (version) =>
      void run(version, 'download', () => downloadVersion(workflowId, version)),
    toggleDownload: (version) => {
      // Kept in the busy state: the reload below replaces `version`, but the
      // switch must keep showing this value until the action is over.
      const target = !version.downloadEnabled;
      void run(
        version,
        'availability',
        async () => {
          await setDownloadAvailability(workflowId, version.versionId, target);
          reload();
          // The switch shows the new state, so there is no message to read;
          // only the latest version is read again.
          await onChanged('');
        },
        target,
      );
    },
    remove: (version, allowWorkflowDelete) =>
      void run(version, 'delete', async () => {
        let result: DeletionResult;
        try {
          result = await deleteVersion(workflowId, version.versionId, {
            allowWorkflowDelete,
          });
        } catch (error) {
          if (!isLastVersionRemaining(error)) throw error;
          // Nothing was deleted: the other versions went away elsewhere. Reload
          // the list and ask about the workflow above it instead of in the row,
          // whose page may not be loaded after the reload.
          setReloadKey((key) => key + 1);
          setConfirmingId(null);
          setLastVersion(version);
          setActionError(describeWorkflowError(error));
          await onStale();
          return;
        }
        const notice = deletionNotice(result, version.versionLabel);
        if (result.workflowDeleted) {
          onWorkflowDeleted(notice);
          return;
        }
        reload();
        await onChanged(notice);
      }),
    restore: (version) =>
      void run(version, 'restore', async () => {
        const result = await restoreVersion(workflowId, version.versionId);
        reload();
        await onChanged(restoreNotice(result, version.versionLabel));
      }),
    publish: async (version, input) => {
      updateBusy({ versionId: version.versionId, action: 'publish' });
      setActionError('');
      try {
        const result = await publishVersion(
          workflowId,
          version.versionId,
          input,
        );
        reload();
        await onChanged(publicationNotice(result, version.versionLabel));
      } catch (error) {
        // The form shows what the server refused; only a version that is gone
        // is reported above the list, where the reload leaves no form behind.
        if (!isStaleError(error)) throw error;
        setActionError(describeWorkflowError(error));
        reload();
        await onStale();
      } finally {
        updateBusy(null);
      }
    },
    withdraw: (version) =>
      void run(version, 'withdraw', async () => {
        const result = await withdrawVersion(workflowId, version.versionId);
        reload();
        await onChanged(publicationNotice(result, version.versionLabel));
      }),
    setGuideBusy: (version, active) => {
      if (active) {
        updateBusy({ versionId: version.versionId, action: 'guide' });
      } else if (
        busyRef.current?.versionId === version.versionId &&
        busyRef.current.action === 'guide'
      ) {
        updateBusy(null);
      }
    },
    guideSaved: (notice) => onChanged(notice),
    guideStale: async (version, error) => {
      // Hold a dedicated stale-refresh lock before `reload()` unmounts
      // `GuidePanel`, so its unmount cleanup cannot release `versionBusy`
      // while `onStale()` is still refreshing the page.
      updateBusy({ versionId: version.versionId, action: 'guide-stale' });
      setActionError(describeWorkflowError(error));
      reload();
      try {
        await onStale();
      } finally {
        if (
          busyRef.current?.versionId === version.versionId &&
          busyRef.current.action === 'guide-stale'
        ) {
          updateBusy(null);
        }
      }
    },
  };

  const idle = busy === null && !locked;

  return (
    <Card aria-labelledby="versions-heading" className="version-card">
      <div className="card-heading">
        <h2 id="versions-heading" ref={headingRef} tabIndex={-1}>
          버전 이력
        </h2>
        <label className="toggle">
          <input
            type="checkbox"
            checked={includeDeleted}
            disabled={!idle}
            onChange={(event) => {
              closeConfirm();
              setIncludeDeleted(event.target.checked);
            }}
          />
          삭제된 버전 보기
        </label>
      </div>
      <p className="muted">버전마다 원본 파일을 그대로 내려받을 수 있습니다.</p>
      <VersionRows
        key={`${includeDeleted}-${reloadKey}-${reloadSignal}`}
        workflowId={workflowId}
        includeDeleted={includeDeleted}
        busy={busy}
        idle={idle}
        confirmingId={confirmingId}
        panel={panel?.signal === reloadSignal ? panel : null}
        lastVersion={lastVersion}
        onConfirmToggle={(versionId) => {
          setLastVersion(null);
          setPanel(null);
          setConfirmingId((current) =>
            current === versionId ? null : versionId,
          );
        }}
        onPanelToggle={(versionId, kind) => {
          setLastVersion(null);
          setConfirmingId(null);
          setPanel((current) =>
            current?.versionId === versionId &&
            current.kind === kind &&
            current.signal === reloadSignal
              ? null
              : { versionId, kind, signal: reloadSignal },
          );
        }}
        onLastVersionCancel={() => {
          closeConfirm();
          setActionError('');
          // The prompt had focus; keep keyboard users near the list.
          headingRef.current?.focus();
        }}
        onLastVersionStale={forgetLastVersion}
        actions={actions}
      />
      {actionError && <p role="alert">{actionError}</p>}
    </Card>
  );
}

function VersionRows({
  workflowId,
  includeDeleted,
  busy,
  idle,
  confirmingId,
  panel,
  lastVersion,
  onConfirmToggle,
  onPanelToggle,
  onLastVersionCancel,
  onLastVersionStale,
  actions,
}: {
  workflowId: string;
  includeDeleted: boolean;
  busy: Busy | null;
  idle: boolean;
  confirmingId: string | null;
  panel: Panel | null;
  lastVersion: VersionMetadata | null;
  onConfirmToggle: (versionId: string) => void;
  onPanelToggle: (versionId: string, kind: Panel['kind']) => void;
  onLastVersionCancel: () => void;
  /** The list could not be reloaded or no longer supports asking again. */
  onLastVersionStale: () => void;
  actions: Actions;
}) {
  const fetchPage = useCallback(
    (cursor: string | null) => listVersions(workflowId, cursor, includeDeleted),
    [workflowId, includeDeleted],
  );
  const { state, retry, loadMore } = usePagedList(fetchPage);

  const working = (version: VersionMetadata, action: Action) =>
    busy?.versionId === version.versionId && busy.action === action;

  const askAgain =
    lastVersion !== null &&
    state.status === 'ready' &&
    asksAboutWorkflowAgain(
      lastVersion,
      state.items,
      state.nextCursor !== null,
      includeDeleted,
    );
  // Forget the refusal as soon as the reload settles without supporting the
  // question, so an old refusal cannot come back on a later reload or retry.
  // Never while its confirmed delete is running: the outcome decides then.
  const dropRefusal =
    lastVersion !== null &&
    !working(lastVersion, 'delete') &&
    (state.status === 'error' || (state.status === 'ready' && !askAgain));
  useEffect(() => {
    if (dropRefusal) onLastVersionStale();
  }, [dropRefusal, onLastVersionStale]);

  return (
    <>
      {/* Mounted before the fetch starts so screen readers announce the result. */}
      <div aria-live="polite">
        {state.status === 'loading' && <LoadingState />}
        {state.status === 'ready' && state.items.length === 0 && (
          <EmptyState title="등록된 버전이 없습니다." />
        )}
      </div>
      {state.status === 'error' && (
        <ErrorState
          message={describeWorkflowError(state.error)}
          onRetry={canRetryLoad(state.error) ? retry : undefined}
        />
      )}
      {state.status === 'ready' && state.items.length > 0 && (
        <>
          {lastVersion !== null && askAgain && (
            <LastVersionPrompt
              versionLabel={lastVersion.versionLabel}
              deleting={working(lastVersion, 'delete')}
              // Not while more versions load: they could change the answer.
              disabled={!idle || state.loadingMore}
              onConfirm={() => actions.remove(lastVersion, true)}
              onCancel={onLastVersionCancel}
            />
          )}
          <div className="version-table-wrap">
            <table className="version-table">
              <thead>
                <tr>
                  <th scope="col">버전</th>
                  <th scope="col">등록일</th>
                  <th scope="col">크기</th>
                  <th scope="col">공개</th>
                  <th scope="col">다운로드 허용</th>
                </tr>
              </thead>
              {state.items.map((version) => {
                const deleted = isDeleted(version);
                const confirming =
                  !deleted && confirmingId === version.versionId;
                const open = !deleted && panel?.versionId === version.versionId;
                const published = version.publicationStatus === 'published';
                const deadline =
                  deleted && version.restoreUntil
                    ? restoreDeadline(version.restoreUntil)
                    : null;
                return (
                  <tbody
                    key={version.versionId}
                    className={deleted ? 'is-deleted' : undefined}
                  >
                    <tr>
                      <th
                        scope="row"
                        id={`version-${version.versionId}`}
                        className="version-label"
                      >
                        {version.versionLabel}
                        {deleted && <Tag tone="outline">삭제됨</Tag>}
                      </th>
                      <td data-label="등록일" className="muted version-nowrap">
                        {formatDateTime(version.createdAt)}
                      </td>
                      <td
                        data-label="크기"
                        className="version-nowrap"
                        title={
                          version.sizeBytes === null
                            ? '파일 크기가 기록되기 전에 등록된 버전'
                            : undefined
                        }
                      >
                        {version.sizeBytes === null
                          ? '—'
                          : formatBytes(version.sizeBytes)}
                      </td>
                      <td data-label="공개">
                        {deleted ? (
                          <span className="muted">—</span>
                        ) : (
                          <Tag tone={published ? 'dark' : 'outline'}>
                            {publicationLabel(version.publicationStatus)}
                          </Tag>
                        )}
                      </td>
                      <td data-label="다운로드 허용">
                        {deleted ? (
                          <span className="muted">—</span>
                        ) : (
                          <Switch
                            label="다운로드 허용"
                            // The visible text is the same in every row; the name read
                            // aloud says which version the switch belongs to.
                            ariaLabel={`${version.versionLabel} 다운로드 허용`}
                            // While the change is on its way the switch already shows
                            // the new position; a failure puts it back.
                            checked={
                              working(version, 'availability')
                                ? (busy?.target ?? version.downloadEnabled)
                                : version.downloadEnabled
                            }
                            disabled={!idle}
                            onChange={() => actions.toggleDownload(version)}
                          />
                        )}
                      </td>
                    </tr>
                    <tr className="version-action-row">
                      <td colSpan={5} headers={`version-${version.versionId}`}>
                        <div className="version-actions">
                          {deleted ? (
                            <Button
                              aria-describedby={`version-${version.versionId}`}
                              variant="secondary"
                              size="sm"
                              disabled={!idle}
                              onClick={() => actions.restore(version)}
                            >
                              <Icon name="refresh" size={16} />
                              {working(version, 'restore')
                                ? '복구하는 중…'
                                : '복구'}
                            </Button>
                          ) : (
                            <>
                              <Button
                                aria-describedby={`version-${version.versionId}`}
                                variant="secondary"
                                size="sm"
                                disabled={!idle || !version.downloadEnabled}
                                onClick={() => actions.download(version)}
                              >
                                <Icon name="download" size={16} />
                                {working(version, 'download')
                                  ? '내려받는 중…'
                                  : 'JSON 다운로드'}
                              </Button>
                              <Button
                                aria-describedby={`version-${version.versionId}`}
                                variant="secondary"
                                size="sm"
                                disabled={!idle}
                                aria-expanded={open && panel?.kind === 'guide'}
                                onClick={() =>
                                  onPanelToggle(version.versionId, 'guide')
                                }
                              >
                                적용 안내
                              </Button>
                              {published ? (
                                <Button
                                  aria-describedby={`version-${version.versionId}`}
                                  variant="ghost"
                                  size="sm"
                                  disabled={!idle}
                                  aria-expanded={
                                    open && panel?.kind === 'withdraw'
                                  }
                                  onClick={() =>
                                    onPanelToggle(version.versionId, 'withdraw')
                                  }
                                >
                                  공개 철회
                                </Button>
                              ) : (
                                <Button
                                  aria-describedby={`version-${version.versionId}`}
                                  variant="secondary"
                                  size="sm"
                                  disabled={!idle}
                                  aria-expanded={
                                    open && panel?.kind === 'publish'
                                  }
                                  onClick={() =>
                                    onPanelToggle(version.versionId, 'publish')
                                  }
                                >
                                  공개하기
                                </Button>
                              )}
                              <MoreMenu
                                label={`${version.versionLabel} 더보기`}
                              >
                                <HashCopyButton
                                  name={version.versionLabel}
                                  sha256={version.sha256}
                                />
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  disabled={!idle}
                                  aria-expanded={
                                    confirmingId === version.versionId
                                  }
                                  onClick={(event) => {
                                    // The confirmation below takes the focus.
                                    const menu =
                                      event.currentTarget.closest('details');
                                    if (menu) menu.open = false;
                                    onConfirmToggle(version.versionId);
                                  }}
                                >
                                  삭제
                                </Button>
                              </MoreMenu>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                    {(deadline || confirming || open) && (
                      <tr className="version-detail">
                        <td colSpan={5}>
                          {deadline && (
                            <p className="muted version-note">{deadline}</p>
                          )}
                          {confirming && (
                            <DeleteConfirm
                              versionLabel={version.versionLabel}
                              risk={lastVersionRisk(
                                version,
                                state.items,
                                state.nextCursor !== null,
                                includeDeleted,
                              )}
                              deleting={working(version, 'delete')}
                              disabled={!idle}
                              onConfirm={(allowWorkflowDelete) =>
                                actions.remove(version, allowWorkflowDelete)
                              }
                              onCancel={() =>
                                onConfirmToggle(version.versionId)
                              }
                            />
                          )}
                          {open && panel?.kind === 'publish' && (
                            <PublishPanel
                              workflowId={workflowId}
                              version={version}
                              disabled={!idle}
                              onSubmit={(input) =>
                                actions.publish(version, input)
                              }
                              onCancel={() =>
                                onPanelToggle(version.versionId, 'publish')
                              }
                            />
                          )}
                          {open && panel?.kind === 'withdraw' && (
                            <WithdrawConfirm
                              versionLabel={version.versionLabel}
                              withdrawing={working(version, 'withdraw')}
                              disabled={!idle}
                              onConfirm={() => actions.withdraw(version)}
                              onCancel={() =>
                                onPanelToggle(version.versionId, 'withdraw')
                              }
                            />
                          )}
                          {open && panel?.kind === 'guide' && (
                            <GuidePanel
                              workflowId={workflowId}
                              version={version}
                              earlierVersions={state.items.filter(
                                (item) =>
                                  item.versionId !== version.versionId &&
                                  !isDeleted(item) &&
                                  Date.parse(item.createdAt) <
                                    Date.parse(version.createdAt),
                              )}
                              disabled={!idle}
                              onBusyChange={(active) =>
                                actions.setGuideBusy(version, active)
                              }
                              onSaved={(notice) => actions.guideSaved(notice)}
                              onStale={(error) =>
                                actions.guideStale(version, error)
                              }
                              onClose={() =>
                                onPanelToggle(version.versionId, 'guide')
                              }
                            />
                          )}
                        </td>
                      </tr>
                    )}
                  </tbody>
                );
              })}
            </table>
          </div>
          {state.error != null && (
            <p role="alert">{describeWorkflowError(state.error)}</p>
          )}
          {state.nextCursor && (
            <Button
              variant="secondary"
              size="sm"
              disabled={state.loadingMore || !idle}
              onClick={loadMore}
            >
              {state.loadingMore ? '불러오는 중…' : '이전 버전 더 보기'}
            </Button>
          )}
        </>
      )}
    </>
  );
}

const RISK_WARNINGS: Record<LastVersionRisk, string> = {
  last: '이 버전이 마지막으로 남은 버전입니다. 삭제하면 워크플로 전체가 삭제됩니다.',
  'maybe-last': '남은 버전이 이 버전뿐이면 워크플로 전체가 삭제됩니다.',
  'not-last': '',
};

function WithdrawConfirm({
  versionLabel,
  withdrawing,
  disabled,
  onConfirm,
  onCancel,
}: {
  versionLabel: string;
  withdrawing: boolean;
  disabled: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  return (
    <div
      className="confirm-box"
      role="group"
      aria-label={`${versionLabel} 공개 철회 확인`}
    >
      <p>
        철회하면 이 버전이 공개 목록과 상세에서 바로 사라지고 새 다운로드도
        막힙니다. 이미 내려받은 파일, 이 버전의 원본과 이력은 그대로 남습니다.
        다시 공개하려면 확인 항목과 재배포 조건을 다시 입력해야 합니다.
      </p>
      <div className="confirm-actions">
        <Button size="sm" disabled={disabled} onClick={onConfirm}>
          {withdrawing ? '철회하는 중…' : `${versionLabel} 공개 철회`}
        </Button>
        <Button
          variant="ghost"
          size="sm"
          disabled={disabled}
          onClick={onCancel}
        >
          취소
        </Button>
      </div>
    </div>
  );
}

function DeleteConfirm({
  versionLabel,
  risk,
  deleting,
  disabled,
  onConfirm,
  onCancel,
}: {
  versionLabel: string;
  risk: LastVersionRisk;
  deleting: boolean;
  disabled: boolean;
  onConfirm: (allowWorkflowDelete: boolean) => void;
  onCancel: () => void;
}) {
  const allowWorkflowDelete = allowsWorkflowDelete(risk);
  const warning = RISK_WARNINGS[risk];
  // Choosing delete closes the menu that had focus, so the question takes it.
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    box.current?.focus();
  }, []);

  function cancel() {
    box.current
      ?.closest('tbody')
      ?.querySelector<HTMLElement>('.more-menu > summary')
      ?.focus();
    onCancel();
  }

  return (
    <div
      ref={box}
      tabIndex={-1}
      className="confirm-box"
      role="group"
      aria-label={`${versionLabel} 삭제 확인`}
    >
      {warning && <p className="confirm-warning">{warning}</p>}
      <p>
        삭제하면 바로 조회·다운로드·비교에서 빠집니다. 복구 기한 안에는 되살릴
        수 있고, 같은 버전 번호는 다시 쓰지 않습니다.
      </p>
      <div className="confirm-actions">
        <Button
          size="sm"
          disabled={disabled}
          onClick={() => onConfirm(allowWorkflowDelete)}
        >
          {deleting ? '삭제하는 중…' : `${versionLabel} 삭제`}
        </Button>
        <Button variant="ghost" size="sm" disabled={disabled} onClick={cancel}>
          취소
        </Button>
      </div>
    </div>
  );
}

/**
 * Asked above the list after the server refused a version-only delete because
 * the version became the last one. Names the version, whose row may not be
 * loaded, and deletes it with the workflow only on this second confirmation.
 * Takes focus when it appears, because the row the user acted on was reloaded.
 */
function LastVersionPrompt({
  versionLabel,
  deleting,
  disabled,
  onConfirm,
  onCancel,
}: {
  versionLabel: string;
  deleting: boolean;
  disabled: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    // The box, not the delete button, so Enter cannot delete by accident.
    box.current?.focus();
  }, []);
  return (
    <div
      ref={box}
      tabIndex={-1}
      className="confirm-box page-confirm"
      role="group"
      aria-label={`${versionLabel} 삭제 다시 확인`}
    >
      <p className="confirm-warning">{LAST_VERSION_PROMPT}</p>
      <p>
        서버가 {versionLabel}을(를) 남은 마지막 버전으로 확인했습니다. 그사이
        다른 버전이 생기지 않았다면 워크플로 전체가 삭제되며, 복구 기한 안에는
        '삭제된 항목 보기'에서 되살릴 수 있습니다.
      </p>
      <div className="confirm-actions">
        <Button size="sm" disabled={disabled} onClick={onConfirm}>
          {deleting ? '삭제하는 중…' : '워크플로 전체 삭제'}
        </Button>
        <Button
          variant="ghost"
          size="sm"
          disabled={disabled}
          onClick={onCancel}
        >
          취소
        </Button>
      </div>
    </div>
  );
}
