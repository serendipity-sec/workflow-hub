import { useCallback } from 'react';
import type { ChangeEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { usePagedList } from '../../../shared/api/usePagedList';
import { formatDateTime } from '../../../shared/format';
import { Button } from '../../../shared/ui/Button';
import { Icon } from '../../../shared/ui/Icon';
import { PageHeader } from '../../../shared/ui/PageHeader';
import {
  EmptyState,
  ErrorState,
  LoadingState,
} from '../../../shared/ui/PageStates';
import { Tag } from '../../../shared/ui/Tag';
import { listPublicWorkflows } from '../api/publicApi';
import type { PublicSort } from '../api/types';
import { WorkflowTabs } from '../components/WorkflowTabs';
import { describeWorkflowError } from '../lib/errorMessages';
import {
  DEFAULT_PUBLIC_SORT,
  PUBLIC_SORT_OPTIONS,
  parsePublicSort,
  publicWorkflowPath,
} from '../lib/publicWorkflow';
import '../workflows.css';

/** Every workflow that has a published version. Anyone may open this screen. */
export function PublicWorkflowListPage() {
  const [params, setParams] = useSearchParams();
  const sort = parsePublicSort(params.get('sort'));

  function changeSort(event: ChangeEvent<HTMLSelectElement>) {
    const next = parsePublicSort(event.target.value);
    // The default stays out of the address; the key below starts a new list.
    setParams(next === DEFAULT_PUBLIC_SORT ? {} : { sort: next });
  }

  return (
    <>
      <PageHeader
        eyebrow="전체 워크플로"
        title="공개 워크플로"
        description="다른 사용자가 공개한 n8n 워크플로입니다. 로그인하지 않아도 볼 수 있고, 내려받으려면 로그인이 필요합니다."
      />
      <WorkflowTabs />
      <div className="list-toolbar">
        <label className="toggle">
          정렬
          <select value={sort} onChange={changeSort}>
            {PUBLIC_SORT_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </label>
      </div>
      <PublicRows key={sort} sort={sort} />
    </>
  );
}

function PublicRows({ sort }: { sort: PublicSort }) {
  const fetchPage = useCallback(
    (cursor: string | null) => listPublicWorkflows(sort, cursor),
    [sort],
  );
  const { state, retry, loadMore } = usePagedList(fetchPage);

  return (
    <>
      {/* Mounted before the fetch starts so screen readers announce the result. */}
      <div aria-live="polite">
        {state.status === 'loading' && <LoadingState />}
        {state.status === 'ready' && state.items.length === 0 && (
          <EmptyState title="아직 공개된 워크플로가 없습니다.">
            <p className="muted">
              버전을 공개하면 이곳에 표시됩니다. 내 워크플로에서 공개할 수
              있습니다.
            </p>
          </EmptyState>
        )}
      </div>
      {state.status === 'error' && (
        <ErrorState
          message={describeWorkflowError(state.error)}
          onRetry={retry}
        />
      )}
      {state.status === 'ready' && state.items.length > 0 && (
        <>
          <ul className="row-list">
            {state.items.map((workflow) => (
              <li key={workflow.workflowId}>
                <Link
                  className="row-card"
                  to={publicWorkflowPath(workflow.workflowId)}
                >
                  <span className="row-icon">
                    <Icon name="file" size={20} />
                  </span>
                  <span className="row-main">
                    <strong>{workflow.title}</strong>
                    <span className="muted">
                      {formatDateTime(
                        workflow.latestPublishedVersion.createdAt,
                      )}{' '}
                      등록
                    </span>
                  </span>
                  <Tag tone="dark">
                    {workflow.latestPublishedVersion.versionLabel}
                  </Tag>
                  <span className="row-arrow">
                    <Icon name="arrow-right" size={18} />
                  </span>
                </Link>
              </li>
            ))}
          </ul>
          {state.error != null && (
            <ErrorState message={describeWorkflowError(state.error)} />
          )}
          {state.nextCursor && (
            <Button
              variant="secondary"
              disabled={state.loadingMore}
              onClick={loadMore}
            >
              {state.loadingMore ? '불러오는 중…' : '더 보기'}
            </Button>
          )}
        </>
      )}
    </>
  );
}
