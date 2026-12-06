import { NavLink } from 'react-router';
import '../workflows.css';

/**
 * Moves between the public list and the user's own list. It is a switch of
 * screens, not a filter: the public list has no way to show only one's own.
 */
export function WorkflowTabs() {
  return (
    <nav aria-label="워크플로 구분" className="workflow-tabs">
      <NavLink to="/workflows" end>
        전체 공개
      </NavLink>
      <NavLink to="/my" end>
        내 워크플로
      </NavLink>
    </nav>
  );
}
