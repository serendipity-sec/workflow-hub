import { useCallback, useState } from 'react';
import { Link, useParams } from 'react-router';
import { ApiError } from '../../../shared/api/client';
import { useRequest } from '../../../shared/api/useRequest';
import { formatDateTime } from '../../../shared/format';
import { Button, ButtonLink } from '../../../shared/ui/Button';
import { Card } from '../../../shared/ui/Card';
import { Icon } from '../../../shared/ui/Icon';
import { PageHeader } from '../../../shared/ui/PageHeader';
import { ErrorState, LoadingState } from '../../../shared/ui/PageStates';
import { Tag } from '../../../shared/ui/Tag';
import { useAuth } from '../../auth/authContext';
import { downloadPublicVersion, getPublicWorkflow } from '../api/publicApi';
import type {
  PublicScanSummary,
  PublicVersionDetail,
  PublicWorkflowDetail,
  PublicWorkflowGuide,
} from '../api/types';
import { FileIdentity } from '../components/FileIdentity';
import { SafeMarkdown } from '../components/SafeMarkdown';
import { describeWorkflowError } from '../lib/errorMessages';
import { guideProvenanceTags, guidePublicWarning } from '../lib/guide';
import {
  coverageLabel,
  freshnessLabel,
  hasScanCaution,
  policyLabel,
  publicVersionPath,
  publicWorkflowPath,
  redistributionLabel,
  safeSourceUrl,
  sourceHost,
} from '../lib/publicWorkflow';
import '../workflows.css';

/**
 * Route entry for `/workflows/:workflowId` (the representative published
 * version) and `/workflows/:workflowId/versions/:versionId` (a chosen one). The
 * key remounts the content for another workflow or version, so the old one
 * never stays on screen while the new one loads.
 */
export function PublicWorkflowDetailPage() {
  const { workflowId, versionId } = useParams();
  if (!workflowId) return null;
  return (
    <PublicWorkflowDetail
      key={`${workflowId}/${versionId ?? ''}`}
      workflowId={workflowId}
      versionId={versionId}
    />
  );
}

function BackLink() {
  return (
    <ButtonLink to="/workflows" variant="ghost" size="sm" className="back-link">
      <Icon name="arrow-left" size={16} />
      전체 공개 목록
    </ButtonLink>
  );
}

function isNotFound(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    (error.status === 404 || error.code === 'PUBLIC_WORKFLOW_VERSION_NOT_FOUND')
  );
}

function PublicWorkflowDetail({
  workflowId,
  versionId,
}: {
  workflowId: string;
  versionId?: string;
}) {
  const fetchDetail = useCallback(
    () => getPublicWorkflow(workflowId, versionId),
    [workflowId, versionId],
  );
  const { state, retry } = useRequest(fetchDetail);

  if (state.status === 'loading') {
    return (
      <>
        <BackLink />
        <LoadingState />
      </>
    );
  }
  if (state.status === 'error') {
    const gone = isNotFound(state.error);
    return (
      <>
        <BackLink />
        <ErrorState
          message={describeWorkflowError(state.error)}
          onRetry={gone ? undefined : retry}
        />
        {gone && versionId && (
          <p className="muted">
            이 버전은 볼 수 없습니다.{' '}
            <Link to={publicWorkflowPath(workflowId)}>다른 공개 버전 보기</Link>
          </p>
        )}
      </>
    );
  }
  return <PublicDetailContent detail={state.data} />;
}

function PublicDetailContent({ detail }: { detail: PublicWorkflowDetail }) {
  const { version } = detail;
  return (
    <>
      <BackLink />
      <PageHeader
        eyebrow="공개 워크플로"
        title={detail.title}
        clampTitle
        description={`${version.versionLabel} · ${formatDateTime(version.publishedAt)} 공개`}
        actions={
          <DownloadAction workflowId={detail.workflowId} version={version} />
        }
      />
      <div className="stack">
        <VersionCard detail={detail} />
        <ScanCard summary={version.scanSummary} notice={version.notice} />
        {version.guide && <GuideCard guide={version.guide} />}
        <TechnicalDetails version={version} />
      </div>
    </>
  );
}

function VersionCard({ detail }: { detail: PublicWorkflowDetail }) {
  const { version } = detail;
  const source = safeSourceUrl(version.sourceUrl);
  return (
    <Card aria-labelledby="public-version-heading">
      <h2 id="public-version-heading">공개 버전</h2>
      <nav aria-label="공개 버전 전환" className="version-switch">
        {detail.publishedVersions.map((item) => (
          <Link
            key={item.versionId}
            to={publicVersionPath(detail.workflowId, item.versionId)}
            aria-current={
              item.versionId === version.versionId ? 'page' : undefined
            }
          >
            {item.versionLabel}
          </Link>
        ))}
      </nav>
      <dl className="public-facts">
        <div>
          <dt>작성자</dt>
          <dd>{version.authorDisplayName}</dd>
        </div>
        <div>
          <dt>공개일</dt>
          <dd>{formatDateTime(version.publishedAt)}</dd>
        </div>
        <div>
          <dt>등록일</dt>
          <dd>{formatDateTime(version.createdAt)}</dd>
        </div>
        <div>
          <dt>재배포 조건</dt>
          <dd>
            {redistributionLabel(version.redistribution.type)}
            <span className="muted"> {version.redistribution.summary}</span>
            {version.redistribution.note && (
              <span className="public-note">{version.redistribution.note}</span>
            )}
          </dd>
        </div>
        <div>
          <dt>출처</dt>
          <dd>
            {source ? (
              <a
                href={source}
                target="_blank"
                rel="noopener noreferrer nofollow"
              >
                {sourceHost(source)}
              </a>
            ) : (
              <span className="muted">입력되지 않음</span>
            )}
          </dd>
        </div>
      </dl>
    </Card>
  );
}

function ScanCard({
  summary,
  notice,
}: {
  summary: PublicScanSummary;
  notice: string;
}) {
  return (
    <Card aria-labelledby="public-scan-heading">
      <h2 id="public-scan-heading">공개용 검사 요약</h2>
      <p>
        <strong>{summary.headline}</strong>
      </p>
      {hasScanCaution(summary) && (
        <p className="public-caution" role="note">
          검사에서 확인한 한계가 있습니다. 위험 후보나 분석하지 못한 부분이 있을
          수 있으니, 사용하기 전에 워크플로를 직접 검토하세요.
        </p>
      )}
      <dl className="public-counts">
        <div>
          <dt>위험 후보</dt>
          <dd>{summary.findingCount}</dd>
        </div>
        <div>
          <dt>고위험 후보</dt>
          <dd>{summary.highRiskFindingCount}</dd>
        </div>
        <div>
          <dt>분석하지 못한 곳</dt>
          <dd>{summary.analysisGapCount}</dd>
        </div>
      </dl>
      <dl className="public-facts">
        <div>
          <dt>분석 범위</dt>
          <dd>{coverageLabel(summary.analysisCoverage)}</dd>
        </div>
        <div>
          <dt>검사 시각</dt>
          <dd>{formatDateTime(summary.finishedAt)}</dd>
        </div>
        <div>
          <dt>최신성</dt>
          <dd>{freshnessLabel(summary.freshnessAtPublication)}</dd>
        </div>
        <div>
          <dt>공개 판정</dt>
          <dd>
            {policyLabel(summary.policy.decision)}
            <span className="muted">
              {' '}
              (정책 버전 {summary.policy.policyVersion})
            </span>
          </dd>
        </div>
      </dl>
      <p className="muted public-notice">{notice}</p>
    </Card>
  );
}

/** Values for checking the file and the scan setup, folded away by default. */
function TechnicalDetails({ version }: { version: PublicVersionDetail }) {
  const { versions } = version.scanSummary;
  return (
    <details className="tech-details">
      <summary>기술 정보 (파일 해시, 검사 도구 버전)</summary>
      <dl className="public-facts">
        <div>
          <dt>파일</dt>
          <dd>
            <FileIdentity
              // A new version gets a fresh copy state, so "copied" never names
              // a version whose hash is not on the clipboard.
              key={version.versionId}
              name={`공개 ${version.versionLabel}`}
              sha256={version.sha256}
              sizeBytes={version.sizeBytes}
            />
          </dd>
        </div>
        <div>
          <dt>검사 도구</dt>
          <dd>
            엔진 {versions.engineVersion} · 규칙 {versions.rulesVersion} ·
            어댑터 {versions.adapterVersion}
          </dd>
        </div>
      </dl>
    </details>
  );
}

/**
 * Visitor-only application guide section. Never displays generate or edit
 * buttons; always shows provenance tags and the AI/scan-priority warning.
 */
export function GuideCard({ guide }: { guide: PublicWorkflowGuide }) {
  return (
    <Card aria-labelledby="public-guide-heading" className="guide-card">
      <div className="card-heading">
        <h2 id="public-guide-heading">적용 안내</h2>
        <div className="guide-meta">
          {guideProvenanceTags(guide).map((label) => (
            <Tag key={label} tone="outline">
              {label}
            </Tag>
          ))}
        </div>
      </div>
      <details className="guide-disclosure" open>
        <summary className="guide-disclosure-summary">
          <span>적용 안내 본문 펼치기 / 접기</span>
          <span className="guide-disclosure-chevron" aria-hidden="true" />
        </summary>
        <div className="guide-disclosure-body">
          <p className="public-caution" role="note">
            {guidePublicWarning(guide)}
          </p>
          <p className="muted">최종 수정 {formatDateTime(guide.updatedAt)}</p>
          <SafeMarkdown content={guide.contentMarkdown} />
        </div>
      </details>
    </Card>
  );
}

/**
 * Downloads exactly the version on screen. Reading the page needs no login but
 * the file does: a visitor who is not signed in gets a prompt instead.
 */
function DownloadAction({
  workflowId,
  version,
}: {
  workflowId: string;
  version: PublicVersionDetail;
}) {
  const { configured, loading, session, signIn } = useAuth();
  const [needSignIn, setNeedSignIn] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [done, setDone] = useState(false);

  async function download() {
    setError('');
    setDone(false);
    if (!session) {
      setNeedSignIn(true);
      return;
    }
    setNeedSignIn(false);
    setBusy(true);
    try {
      await downloadPublicVersion(
        workflowId,
        version.versionId,
        `workflow-${version.versionLabel}.json`,
      );
      setDone(true);
    } catch (downloadError) {
      setError(describeWorkflowError(downloadError));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="public-download">
      <Button disabled={busy || loading} onClick={() => void download()}>
        <Icon name="download" size={16} />
        {busy ? '내려받는 중…' : `${version.versionLabel} JSON 다운로드`}
      </Button>
      <p className="muted">
        {version.versionLabel} 원본 파일 · 내려받으려면 로그인이 필요합니다.
      </p>
      {needSignIn && (
        <div className="confirm-box" role="alert">
          {configured ? (
            <>
              <p>
                다운로드하려면 로그인이 필요합니다. 로그인하면 홈으로 이동하니,
                이 화면으로 다시 와서 다운로드해 주세요.
              </p>
              <Button size="sm" onClick={() => void signIn()}>
                <Icon name="login" size={16} />
                Google로 로그인
              </Button>
            </>
          ) : (
            <p>로그인 연결이 준비되지 않아 지금은 내려받을 수 없습니다.</p>
          )}
        </div>
      )}
      {error && <p role="alert">{error}</p>}
      {done && (
        <p className="muted" role="status">
          내려받았습니다. 그대로 또는 수정해서{' '}
          <Link to="/my/new">내 워크플로로 등록</Link>할 수 있습니다.
        </p>
      )}
    </div>
  );
}
