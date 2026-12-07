import type { ReactNode } from 'react';
import { useReveal } from './useReveal';

/** One screen-high block of the home page that slides over the one above. */
export function Panel({
  headingId,
  tone = 'light',
  children,
}: {
  headingId: string;
  tone?: 'light' | 'dark';
  children: ReactNode;
}) {
  const [ref, reveal] = useReveal<HTMLElement>();
  return (
    <section
      ref={ref}
      className={`panel panel-${tone} ${reveal}`}
      aria-labelledby={headingId}
    >
      <div className="panel-inner">{children}</div>
    </section>
  );
}
