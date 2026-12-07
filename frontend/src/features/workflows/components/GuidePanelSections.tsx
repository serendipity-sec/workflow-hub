import { formatDateTime } from '../../../shared/format';
import { Button } from '../../../shared/ui/Button';
import { Tag } from '../../../shared/ui/Tag';
import type { VersionGuide } from '../api/types';
import {
  GUIDE_CONSENT_ITEMS,
  GUIDE_OVERWRITE_WARNING,
  guideProvenanceTags,
  guidePublicWarning,
  isOwnerGuideAiGenerated,
} from '../lib/guide';
import { SafeMarkdown } from './SafeMarkdown';

/**
 * Presentational pre-generation consent view. Shows the overwrite warning only
 * when the version already has a saved (copied/edited) guide.
 */
export function GuideConsentSection({
  existingGuide,
  blockReason,
  consentChecked,
  locked,
  generating,
  onConsentChange,
  onGenerate,
  onCancel,
}: {
  existingGuide: boolean;
  blockReason: string | null;
  consentChecked: boolean;
  locked: boolean;
  generating: boolean;
  onConsentChange: (checked: boolean) => void;
  onGenerate: () => void;
  onCancel: () => void;
}) {
  return (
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
      {existingGuide && (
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
          onChange={(event) => onConsentChange(event.target.checked)}
        />
        외부 AI 전송, AI 안내의 오류 가능성, 검사 결과 우선 원칙을 모두
        확인했으며 적용 안내 생성에 동의합니다.
      </label>
      <div className="confirm-actions">
        <Button
          size="sm"
          disabled={locked || !consentChecked || blockReason !== null}
          onClick={onGenerate}
        >
          {generating ? '적용 안내 생성 중…' : '동의하고 적용 안내 생성'}
        </Button>
        <Button variant="ghost" size="sm" disabled={locked} onClick={onCancel}>
          취소
        </Button>
      </div>
    </div>
  );
}

/**
 * Presentational owner guide viewer. Shows AI regeneration and scan-refresh
 * controls only while `guide.generationUsed` is false (e.g. a copied guide).
 */
export function GuideViewerSection({
  guide,
  blockReason,
  blockReasonId,
  canRefreshScan,
  locked,
  onEdit,
  onOpenConsent,
  onRefreshScan,
}: {
  guide: VersionGuide;
  blockReason: string | null;
  blockReasonId: string;
  canRefreshScan: boolean;
  locked: boolean;
  onEdit: () => void;
  onOpenConsent: () => void;
  onRefreshScan: () => void;
}) {
  const aiGenerated = isOwnerGuideAiGenerated(guide);
  const canRegenerate = !guide.generationUsed;
  return (
    <div className="guide-viewer">
      <div className="guide-meta">
        {guideProvenanceTags({
          aiGenerated,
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
        {guidePublicWarning({ aiGenerated })}
      </p>
      <SafeMarkdown content={guide.content} />
      <div className="confirm-actions">
        <Button
          variant="secondary"
          size="sm"
          disabled={locked}
          onClick={onEdit}
        >
          적용 안내 편집
        </Button>
        {canRegenerate && (
          <Button
            variant="ghost"
            size="sm"
            disabled={locked || blockReason !== null}
            aria-describedby={blockReason ? blockReasonId : undefined}
            onClick={onOpenConsent}
          >
            AI로 새로 생성
          </Button>
        )}
        {canRegenerate && canRefreshScan && (
          <Button
            variant="ghost"
            size="sm"
            disabled={locked}
            onClick={onRefreshScan}
          >
            검사 상태 다시 확인
          </Button>
        )}
      </div>
      {canRegenerate && blockReason && (
        <p id={blockReasonId} className="field-hint" role="note">
          {blockReason}
        </p>
      )}
    </div>
  );
}
