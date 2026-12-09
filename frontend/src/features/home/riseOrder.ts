import type { CSSProperties } from 'react';

/** Position of a `.rise` element in its block's staggered entrance. */
export function riseOrder(index: number): CSSProperties {
  return { '--i': index } as CSSProperties;
}
