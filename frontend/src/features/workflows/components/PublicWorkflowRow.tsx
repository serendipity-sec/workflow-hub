import { Link } from 'react-router';
import { formatDateTime } from '../../../shared/format';
import { Icon } from '../../../shared/ui/Icon';
import { Tag } from '../../../shared/ui/Tag';
import type { PublicWorkflowItem } from '../api/types';
import { publicWorkflowPath } from '../lib/publicWorkflow';
import '../workflows.css';

/** One public workflow as a row; the whole row opens its detail screen. */
export function PublicWorkflowRow({
  workflow,
}: {
  workflow: PublicWorkflowItem;
}) {
  const version = workflow.latestPublishedVersion;
  return (
    <Link className="row-card" to={publicWorkflowPath(workflow.workflowId)}>
      <span className="row-icon">
        <Icon name="file" size={20} />
      </span>
      <span className="row-main">
        <strong>{workflow.title}</strong>
        <span className="muted">{formatDateTime(version.createdAt)} 등록</span>
      </span>
      <Tag tone="dark">{version.versionLabel}</Tag>
      <span className="row-arrow">
        <Icon name="arrow-right" size={18} />
      </span>
    </Link>
  );
}
