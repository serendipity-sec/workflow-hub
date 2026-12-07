// Decorative n8n-like graph behind the hero. The nodes stay clear of the middle
// so the heading and buttons remain easy to read. Narrow screens get their own
// drawing, with the nodes above and below the text.
type Graph = {
  className: string;
  viewBox: string;
  links: string[];
  nodes: [number, number][];
};

const WIDE: Graph = {
  className: 'hero-graph hero-graph-wide',
  viewBox: '0 0 1440 820',
  links: [
    'M 150 150 C 260 150, 230 330, 280 330',
    'M 110 520 C 230 520, 220 330, 280 330',
    'M 280 330 C 450 330, 330 660, 460 660',
    'M 110 520 C 170 520, 100 700, 210 700',
    'M 1010 120 C 1080 120, 1080 290, 1160 290',
    'M 1160 290 C 1250 290, 1240 160, 1330 160',
    'M 1160 290 C 1270 290, 1210 530, 1300 530',
    'M 980 680 C 1150 680, 1160 530, 1300 530',
  ],
  nodes: [
    [150, 150],
    [110, 520],
    [280, 330],
    [460, 660],
    [210, 700],
    [1010, 120],
    [1160, 290],
    [1330, 160],
    [1300, 530],
    [980, 680],
  ],
};

const NARROW: Graph = {
  className: 'hero-graph hero-graph-narrow',
  viewBox: '0 0 400 700',
  links: [
    'M 70 70 C 140 70, 130 140, 200 140',
    'M 200 140 C 270 140, 260 60, 330 60',
    'M 70 590 C 140 590, 130 640, 200 640',
    'M 200 640 C 270 640, 260 570, 330 570',
  ],
  nodes: [
    [70, 70],
    [200, 140],
    [330, 60],
    [70, 590],
    [200, 640],
    [330, 570],
  ],
};

function Drawing({ className, viewBox, links, nodes }: Graph) {
  return (
    <svg
      className={className}
      viewBox={viewBox}
      preserveAspectRatio="xMidYMid meet"
      aria-hidden="true"
      focusable="false"
    >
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
      {nodes.map(([x, y]) => (
        <g key={`${x}-${y}`} transform={`translate(${x} ${y})`}>
          <rect
            className="hero-node"
            x={-28}
            y={-28}
            width={56}
            height={56}
            rx={15}
          />
          <circle className="hero-dot" r={5} />
        </g>
      ))}
    </svg>
  );
}

export function HeroGraph() {
  return (
    <>
      <Drawing {...WIDE} />
      <Drawing {...NARROW} />
    </>
  );
}
