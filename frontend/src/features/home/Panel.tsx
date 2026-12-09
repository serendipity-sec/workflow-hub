import type { ReactNode } from 'react';
import { HeroGraph } from './HeroGraph';
import type { Backdrops } from './HeroGraph';
import { useReveal } from './useReveal';

/** One screen-high block of the home page that slides over the one above. */
export function Panel({
  headingId,
  backdrop,
  children,
}: {
  headingId: string;
  /** Given, the panel is black with this drawing behind the text. */
  backdrop?: Backdrops;
  children: ReactNode;
}) {
  const [ref, reveal] = useReveal<HTMLElement>();
  return (
    <section
      ref={ref}
      className={`panel ${backdrop ? `panel-dark panel-${backdrop}` : 'panel-light'} ${reveal}`}
      aria-labelledby={headingId}
    >
      {backdrop && <HeroGraph variant={backdrop} />}
      <div className="panel-inner">{children}</div>
    </section>
  );
}
