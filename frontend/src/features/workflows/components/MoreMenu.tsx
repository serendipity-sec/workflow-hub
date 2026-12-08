import { useEffect, useRef, useState } from 'react';
import type { FocusEvent, ReactNode } from 'react';
import '../workflows.css';

/**
 * A "⋯" button that opens actions used less often. A native disclosure, so
 * Enter and Space open and close it; Escape, a press elsewhere and moving focus
 * away close it too. The panel is in the flow, so a scrolling table around it
 * cannot cut it off.
 */
export function MoreMenu({
  label,
  children,
}: {
  label: string;
  children: ReactNode;
}) {
  const menu = useRef<HTMLDetailsElement>(null);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (!open) return;
    function closeOutside(event: PointerEvent) {
      const element = menu.current;
      if (element && !element.contains(event.target as Node)) {
        element.open = false;
      }
    }
    // On the document: some browsers do not focus what was clicked.
    function closeOnEscape(event: KeyboardEvent) {
      const element = menu.current;
      if (event.key !== 'Escape' || !element) return;
      element.open = false;
      element.querySelector('summary')?.focus();
    }
    document.addEventListener('pointerdown', closeOutside);
    document.addEventListener('keydown', closeOnEscape);
    return () => {
      document.removeEventListener('pointerdown', closeOutside);
      document.removeEventListener('keydown', closeOnEscape);
    };
  }, [open]);

  // Only when focus really goes somewhere else: a press inside the panel can
  // blur without a new target in some browsers.
  function closeOnLeave(event: FocusEvent<HTMLDetailsElement>) {
    const next = event.relatedTarget;
    if (next && !event.currentTarget.contains(next)) {
      event.currentTarget.open = false;
    }
  }

  return (
    <details
      ref={menu}
      className="more-menu"
      onToggle={(event) => setOpen(event.currentTarget.open)}
      onBlur={closeOnLeave}
    >
      <summary aria-label={label} title="더보기">
        <span aria-hidden="true">⋯</span>
      </summary>
      <div className="more-menu-panel">{children}</div>
    </details>
  );
}
