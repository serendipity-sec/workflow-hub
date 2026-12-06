import type { ReactNode } from 'react';
import './ui.css';

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
  clampTitle = false,
}: {
  eyebrow?: string;
  title: string;
  description?: string;
  actions?: ReactNode;
  /** For a title the user typed: show two lines at most, the full text on hover. */
  clampTitle?: boolean;
}) {
  return (
    <div className="page-header">
      <div className="page-header-text">
        {eyebrow && <p className="page-eyebrow">{eyebrow}</p>}
        <h1
          className={clampTitle ? 'page-title-clamp' : undefined}
          title={clampTitle ? title : undefined}
        >
          {title}
        </h1>
        {description && <p className="muted">{description}</p>}
      </div>
      {actions && <div className="page-header-actions">{actions}</div>}
    </div>
  );
}
