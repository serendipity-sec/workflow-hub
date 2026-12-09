import { useId } from 'react';

// Decorative backdrop of the dark blocks: a grid with large blocks that sit exactly on
// its lines and run off the edges of the screen, joined by n8n-like links.
// Grid, blocks and links share one drawing so they stay aligned at any size.
// The middle is left empty for the text. Each dark block has its own layout,
// and reads as one flow down the page: a link leaving the bottom of one block
// enters the top of the next at the same x (960, then 240). Links are written
// top to bottom, which is the way the light travels along them.
type Drawing = {
  name: 'wide' | 'narrow';
  width: number;
  height: number;
  cell: number;
  /** x, y, width, height */
  blocks: [number, number, number, number][];
  links: string[];
  /** Where a link meets a block. */
  ports: [number, number][];
};

const WIDE_HERO: Drawing = {
  name: 'wide',
  width: 1440,
  height: 840,
  cell: 120,
  blocks: [
    [-120, -120, 360, 360],
    [-120, 480, 360, 240],
    [240, 720, 240, 240],
    [960, -120, 240, 240],
    [1200, 120, 360, 360],
    [1080, 600, 480, 360],
  ],
  links: [
    'M 120 240 V 480',
    'M 120 720 V 780 H 240',
    'M 1200 60 H 1320 V 120',
    'M 1320 480 V 600',
    'M 1080 720 H 960 V 840',
  ],
  ports: [
    [120, 240],
    [120, 480],
    [120, 720],
    [240, 780],
    [1200, 60],
    [1320, 120],
    [1320, 480],
    [1320, 600],
    [1080, 720],
  ],
};

const WIDE_ABOUT: Drawing = {
  ...WIDE_HERO,
  blocks: [
    [1080, -120, 240, 240],
    [1320, 360, 240, 360],
    [-120, 120, 240, 240],
    [-120, 600, 240, 360],
    [360, 720, 360, 240],
  ],
  links: [
    'M 960 0 V 60 H 1080',
    'M 1200 120 V 240 H 1380 V 360',
    'M 1320 600 H 1260 V 780 H 720',
    'M 60 360 V 600',
    'M 360 780 H 240 V 840',
  ],
  ports: [
    [1080, 60],
    [1200, 120],
    [1380, 360],
    [1320, 600],
    [720, 780],
    [60, 360],
    [60, 600],
    [360, 780],
  ],
};

const WIDE_CTA: Drawing = {
  ...WIDE_HERO,
  blocks: [
    [360, -120, 240, 240],
    [-120, 240, 360, 240],
    [120, 720, 240, 240],
    [1200, -120, 360, 360],
    [1080, 480, 240, 240],
    [720, 720, 360, 240],
  ],
  links: [
    'M 240 0 V 60 H 360',
    'M 480 120 V 180 H 120 V 240',
    'M 120 480 V 600 H 240 V 720',
    'M 1320 240 H 1200 V 480',
    'M 1080 600 H 960 V 720',
  ],
  ports: [
    [360, 60],
    [480, 120],
    [120, 240],
    [120, 480],
    [240, 720],
    [1320, 240],
    [1200, 480],
    [1080, 600],
    [960, 720],
  ],
};

const WIDE = { hero: WIDE_HERO, about: WIDE_ABOUT, cta: WIDE_CTA };

export type Backdrops = keyof typeof WIDE;

const NARROW: Drawing = {
  name: 'narrow',
  width: 360,
  height: 720,
  cell: 90,
  blocks: [
    [-90, -90, 180, 270],
    [270, 90, 180, 90],
    [-90, 540, 180, 270],
    [180, 630, 270, 180],
  ],
  links: ['M 90 90 H 270 V 135', 'M 90 585 H 270 V 630'],
  ports: [
    [90, 90],
    [270, 135],
    [90, 585],
    [270, 630],
  ],
};

function Backdrop({
  name,
  width,
  height,
  cell,
  blocks,
  links,
  ports,
}: Drawing) {
  const gridId = useId();
  return (
    <svg
      className={`hero-graph hero-graph-${name}`}
      viewBox={`0 0 ${width} ${height}`}
      preserveAspectRatio="xMidYMid slice"
      aria-hidden="true"
      focusable="false"
    >
      <defs>
        <pattern
          id={gridId}
          width={cell}
          height={cell}
          patternUnits="userSpaceOnUse"
        >
          <path className="hero-grid" d={`M ${cell} 0 H 0 V ${cell}`} />
        </pattern>
      </defs>
      <rect width={width} height={height} fill={`url(#${gridId})`} />
      {blocks.map(([x, y, w, h]) => (
        <rect
          key={`${x}-${y}`}
          className="hero-block"
          x={x}
          y={y}
          width={w}
          height={h}
        />
      ))}
      {links.map((d) => (
        <path key={d} className="hero-link" d={d} />
      ))}
      {links.map((d, index) => (
        <path
          key={d}
          className="hero-pulse"
          d={d}
          pathLength={100}
          style={{ animationDelay: `${(index % 4) * -0.9}s` }}
        />
      ))}
      {ports.map(([x, y]) => (
        <circle key={`${x}-${y}`} className="hero-port" cx={x} cy={y} r={7} />
      ))}
    </svg>
  );
}

export function HeroGraph({ variant }: { variant: Backdrops }) {
  return (
    <>
      <Backdrop {...WIDE[variant]} />
      <Backdrop {...NARROW} />
    </>
  );
}
