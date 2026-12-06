import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { useRequest } from '../../../shared/api/useRequest';
import { Button } from '../../../shared/ui/Button';
import { scanApi } from '../../security/api/scanApi';
import type {
  PublishInput,
  RedistributionType,
  VersionMetadata,
} from '../api/types';
import {
  PUBLICATION_LIMITS,
  REDISTRIBUTION_OPTIONS,
  REVIEW_ITEMS,
  buildPublishInput,
  countCodePoints,
  describePublishError,
  emptyPublishForm,
  validatePublishForm,
} from '../lib/publication';
import type { PublishField, PublishFormErrors } from '../lib/publication';
import '../workflows.css';

/**
 * What the latest scan of this version says before it is published. These are
 * hints only: the server decides and the form never blocks on them.
 */
function ScanHint({
  workflowId,
  version,
}: {
  workflowId: string;
  version: VersionMetadata;
}) {
  const fetchScan = useCallback(
    () => scanApi.getLatestScan(workflowId, version.versionId),
    [workflowId, version.versionId],
  );
  const { state } = useRequest(fetchScan);

  if (state.status === 'loading') {
    return <p className="muted">검사 결과를 확인하는 중…</p>;
  }
  if (state.status === 'error') {
    return (
      <p className="muted">
        이 버전의 검사 결과를 불러오지 못했습니다. 원본 JSON을 직접 확인해
        주세요.
      </p>
    );
  }
  const run = state.data;
  if (run === null) {
    return (
      <p className="muted">
        이 버전은 아직 검사하지 않았습니다. 공개하려면 검사가 완료되어야 합니다.
      </p>
    );
  }
  if (run.summary === null) {
    return (
      <p className="muted">
        이 버전의 최신 검사가 완료되지 않았습니다. 공개하려면 검사가 완료되어야
        합니다.
      </p>
    );
  }
  const { personalDataWarning } = run.summary;
  return (
    <>
      {run.freshness === 'outdated' && (
        <p className="muted">
          검사 결과가 현재 검사 규칙보다 오래되어 공개가 거절될 수 있습니다.
          다시 검사해 주세요.
        </p>
      )}
      {personalDataWarning === true && (
        <p className="confirm-warning" role="note">
          개인정보가 포함됐을 수 있습니다. 원본 JSON을 직접 검토해 개인정보가
          없는지 확인하세요.
        </p>
      )}
      {personalDataWarning === null && (
        <p className="muted">
          검사로 개인정보 포함 여부를 판단하지 못했습니다. 원본 JSON을 직접
          확인해 주세요.
        </p>
      )}
    </>
  );
}

function FieldError({ id, message }: { id: string; message?: string }) {
  return message ? (
    <p id={id} className="field-error" role="alert">
      {message}
    </p>
  ) : null;
}

/**
 * Publishes one version: the owner confirms the five sensitive data items and
 * chooses the metadata. `onSubmit` rejects with the error to show in the form;
 * the panel is closed by its owner when it succeeds.
 */
export function PublishPanel({
  workflowId,
  version,
  disabled,
  onSubmit,
  onCancel,
}: {
  workflowId: string;
  version: VersionMetadata;
  /** Set while another action of the page runs. */
  disabled: boolean;
  onSubmit: (input: PublishInput) => Promise<void>;
  onCancel: () => void;
}) {
  const [form, setForm] = useState(emptyPublishForm);
  const [errors, setErrors] = useState<PublishFormErrors>({});
  const [generalError, setGeneralError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const locked = submitting || disabled;

  // Focus moves into the form when it opens, so a keyboard user does not have to
  // find it again after pressing "공개하기" in the table.
  useEffect(() => {
    formRef.current?.focus();
  }, []);
  const id = (field: PublishField) => `publish-${version.versionId}-${field}`;

  async function submit(event: FormEvent) {
    event.preventDefault();
    const found = validatePublishForm(form);
    setErrors(found);
    setGeneralError('');
    if (Object.keys(found).length > 0) return;
    setSubmitting(true);
    try {
      await onSubmit(buildPublishInput(form));
    } catch (error) {
      const view = describePublishError(error);
      if (view.field) setErrors({ [view.field]: view.message });
      else setGeneralError(view.message);
      // The button that had focus was disabled while the request ran, so focus
      // went to the page. Bring it back next to the error that was just shown.
      formRef.current?.focus();
    } finally {
      setSubmitting(false);
    }
  }

  const count = (
    field: 'authorDisplayName' | 'sourceUrl' | 'redistributionNote',
  ) => `${countCodePoints(form[field])}/${PUBLICATION_LIMITS[field]}`;

  return (
    <form
      ref={formRef}
      tabIndex={-1}
      className="confirm-box publish-panel"
      aria-label={`${version.versionLabel} 공개 설정`}
      noValidate
      onSubmit={(event) => void submit(event)}
    >
      <fieldset className="publish-fields" disabled={locked}>
        <p>
          공개하면 이 버전이 공개 목록과 상세에 표시되고, 로그인한 사용자가 원본
          JSON을 내려받을 수 있습니다. 공개하기 전에 이 목록의 &quot;JSON
          다운로드&quot;로 원본을 내려받아 직접 확인해 주세요.
        </p>
        {!version.downloadEnabled && (
          <p className="confirm-warning" role="note">
            이 버전은 다운로드가 차단되어 있어 원본을 내려받을 수 없습니다.
            원본을 직접 확인하려면 먼저 이 목록의 &quot;다운로드 허용&quot;
            스위치를 켜 주세요.
          </p>
        )}
        <ScanHint workflowId={workflowId} version={version} />

        <fieldset
          className="publish-checks"
          aria-describedby={errors.review ? id('review') : undefined}
        >
          <legend>공개 전 확인</legend>
          {REVIEW_ITEMS.map((item) => (
            <label key={item.key}>
              <input
                type="checkbox"
                checked={form.review[item.key]}
                onChange={(event) =>
                  setForm((current) => ({
                    ...current,
                    review: {
                      ...current.review,
                      [item.key]: event.target.checked,
                    },
                  }))
                }
              />
              {item.label}
            </label>
          ))}
        </fieldset>
        <FieldError id={id('review')} message={errors.review} />

        <label className="field">
          작성자 표시명 (선택)
          <input
            type="text"
            value={form.authorDisplayName}
            aria-invalid={errors.authorDisplayName ? true : undefined}
            aria-describedby={
              errors.authorDisplayName ? id('authorDisplayName') : undefined
            }
            onChange={(event) =>
              setForm({ ...form, authorDisplayName: event.target.value })
            }
          />
          <span className="field-hint">
            비워 두면 자동으로 만든 닉네임을 사용합니다. Google 프로필 이름은
            직접 입력해야 표시됩니다. ({count('authorDisplayName')})
          </span>
        </label>
        <FieldError
          id={id('authorDisplayName')}
          message={errors.authorDisplayName}
        />

        <label className="field">
          출처 URL (선택)
          <input
            type="text"
            inputMode="url"
            value={form.sourceUrl}
            aria-invalid={errors.sourceUrl ? true : undefined}
            aria-describedby={errors.sourceUrl ? id('sourceUrl') : undefined}
            onChange={(event) =>
              setForm({ ...form, sourceUrl: event.target.value })
            }
          />
          <span className="field-hint">
            http 또는 https 주소. ({count('sourceUrl')})
          </span>
        </label>
        <FieldError id={id('sourceUrl')} message={errors.sourceUrl} />

        <label className="field">
          재배포 조건
          <select
            value={form.redistributionType}
            aria-invalid={errors.redistributionType ? true : undefined}
            aria-describedby={
              errors.redistributionType ? id('redistributionType') : undefined
            }
            onChange={(event) =>
              setForm({
                ...form,
                redistributionType: event.target.value as
                  RedistributionType | '',
              })
            }
          >
            <option value="">선택해 주세요</option>
            {REDISTRIBUTION_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </label>
        <FieldError
          id={id('redistributionType')}
          message={errors.redistributionType}
        />

        <label className="field">
          조건 설명
          {form.redistributionType === 'CUSTOM' ? ' (필수)' : ' (선택)'}
          <textarea
            rows={3}
            value={form.redistributionNote}
            aria-invalid={errors.redistributionNote ? true : undefined}
            aria-describedby={
              errors.redistributionNote ? id('redistributionNote') : undefined
            }
            onChange={(event) =>
              setForm({ ...form, redistributionNote: event.target.value })
            }
          />
          <span className="field-hint">({count('redistributionNote')})</span>
        </label>
        <FieldError
          id={id('redistributionNote')}
          message={errors.redistributionNote}
        />

        <p className="muted">
          공개된 버전을 방문자가 내려받는 것은 이 목록의 &quot;다운로드
          허용&quot; 스위치와 별개입니다. 스위치는 내 화면의 다운로드만
          정합니다. 공개 정보를 바꾸려면 철회한 뒤 다시 공개해야 합니다.
        </p>

        {generalError && (
          <p className="confirm-warning" role="alert">
            {generalError}
          </p>
        )}
        <div className="confirm-actions">
          <Button type="submit" size="sm">
            {submitting ? '공개하는 중…' : `${version.versionLabel} 공개하기`}
          </Button>
          <Button variant="ghost" size="sm" onClick={onCancel}>
            취소
          </Button>
        </div>
      </fieldset>
    </form>
  );
}
