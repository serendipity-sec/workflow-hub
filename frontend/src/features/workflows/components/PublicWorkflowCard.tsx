import { Link } from 'react-router';
import { formatDateTime } from '../../../shared/format';
import { Icon } from '../../../shared/ui/Icon';
import { Tag } from '../../../shared/ui/Tag';
import type { PublicWorkflowItem } from '../api/types';
import { publicWorkflowPath } from '../lib/publicWorkflow';
import '../workflows.css';

/** One public workflow as a card; the whole card opens its detail screen. */
export function PublicWorkflowCard({
  workflow,
}: {
  workflow: PublicWorkflowItem;
}) {
  const version = workflow.latestPublishedVersion;
  return (
    <Link className="public-card" to={publicWorkflowPath(workflow.workflowId)}>
      <span className="row-icon">
        <Icon name="file" size={20} />
      </span>
      <strong>{workflow.title}</strong>
      <span className="public-card-meta">
        <Tag tone="dark">{version.versionLabel}</Tag>
        <span className="muted">{formatDateTime(version.createdAt)} 등록</span>
      </span>
    </Link>
  );
}
