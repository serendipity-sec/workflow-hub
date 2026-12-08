import { useEffect, useRef } from 'react';

/**
 * Keeps `--topbar-height` on the returned element equal to the real top bar,
 * which wraps to more rows as the screen narrows. The stylesheet value is only
 * what shows until the first measurement.
 */
export function useTopbarHeight<T extends HTMLElement>() {
  const ref = useRef<T>(null);

  useEffect(() => {
    const element = ref.current;
    const bar = document.querySelector<HTMLElement>('.topbar');
    if (!element || !bar || typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(() => {
      element.style.setProperty('--topbar-height', `${bar.offsetHeight}px`);
    });
    observer.observe(bar);
    return () => observer.disconnect();
  }, []);

  return ref;
}
