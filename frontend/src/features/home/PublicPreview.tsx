import { useCallback } from 'react';
import { useRequest } from '../../shared/api/useRequest';
import { ButtonLink } from '../../shared/ui/Button';
import { Icon } from '../../shared/ui/Icon';
import {
  EmptyState,
  ErrorState,
  LoadingState,
} from '../../shared/ui/PageStates';
import { listPublicWorkflows } from '../workflows/api/publicApi';
import { PublicWorkflowCard } from '../workflows/components/PublicWorkflowCard';
import { describeWorkflowError } from '../workflows/lib/errorMessages';
import { Panel } from './Panel';
import { riseOrder } from './riseOrder';

const PREVIEW_COUNT = 3;

/** The most recently updated public workflows. A failure stays in this section. */
export function PublicPreview() {
  const fetcher = useCallback(() => listPublicWorkflows('updatedAt', null), []);
  const { state, retry } = useRequest(fetcher);

  return (
    <Panel headingId="public-heading">
      <h2 id="public-heading" className="section-title rise">
        공개 워크플로
      </h2>
      <div aria-live="polite">
        {state.status === 'loading' && <LoadingState />}
        {state.status === 'ready' && state.data.items.length === 0 && (
          <EmptyState title="아직 공개된 워크플로가 없습니다." />
        )}
        {state.status === 'ready' && state.data.items.length > 0 && (
          <ul className="public-cards">
            {state.data.items.slice(0, PREVIEW_COUNT).map((workflow, index) => (
              <li
                key={workflow.workflowId}
                className="rise"
                style={riseOrder(index + 1)}
              >
                <PublicWorkflowCard workflow={workflow} />
              </li>
            ))}
          </ul>
        )}
      </div>
      {state.status === 'error' && (
        <ErrorState
          message={describeWorkflowError(state.error)}
          onRetry={retry}
        />
      )}
      <div className="preview-more rise" style={riseOrder(PREVIEW_COUNT + 1)}>
        <ButtonLink to="/workflows" variant="secondary">
          더보기
          <Icon name="arrow-right" size={16} />
        </ButtonLink>
      </div>
    </Panel>
  );
}
