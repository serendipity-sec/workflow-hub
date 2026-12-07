import { useEffect, useRef, useState } from 'react';

/**
 * Replays an entrance each time a block comes back on screen. It turns visible
 * once its top passes the lower fifth of the viewport and resets only after it
 * has left the screen completely, so nothing vanishes while still in view.
 *
 * The class is empty without IntersectionObserver, which leaves content shown.
 */
export function useReveal<T extends Element>() {
  const ref = useRef<T>(null);
  const [state, setState] = useState<'' | 'is-hidden' | 'is-visible'>('');

  useEffect(() => {
    const element = ref.current;
    if (!element || typeof IntersectionObserver === 'undefined') return;
    const enter = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting) setState('is-visible');
      },
      { rootMargin: '0px 0px -20% 0px' },
    );
    const leave = new IntersectionObserver(([entry]) => {
      if (!entry.isIntersecting) setState('is-hidden');
    });
    enter.observe(element);
    leave.observe(element);
    return () => {
      enter.disconnect();
      leave.disconnect();
    };
  }, []);

  return [ref, state] as const;
}
