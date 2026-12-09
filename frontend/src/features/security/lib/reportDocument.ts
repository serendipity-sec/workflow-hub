import { formatDateTime } from '../../../shared/format';
import type { FindingCard, ScanRun, ServiceReport } from '../api/types';
import type { FileMatch } from './scanView';

export const SEVERITY_LABEL: Record<FindingCard['severity'], string> = {
  high: '높음',
  medium: '보통',
  low: '낮음',
  info: '참고',
};

/** One place in the workflow, with what the worker said about it. */
export type ReportEntry = {
  severity: FindingCard['severity'] | null;
  /** Set only when it differs from the group heading. */
  title: string | null;
  /** Pointers into the workflow JSON, e.g. `/nodes/2/parameters/query`. */
  locations: string[];
  /** Evidence sentences that belong to this entry only. */
  details: string[];
  /** Set only when it differs from the group's shared text. */
  explanation: string | null;
  action: string | null;
};

/** Cards of one kind (a finding category or a diagnostic code), shown together. */
export type ReportGroup = {
  key: string;
  heading: string;
  /** The first card's text, shown once for the whole group. */
  explanation: string;
  action: string;
  entries: ReportEntry[];
};

/** `title` is empty when the note before it has the same title. */
export type ReportNote = {
  /** The worker's diagnostic code, unique within the report. */
  key: string;
  title: string;
  explanation: string;
  action: string;
};

export type ReportNodeGapGroup = {
  key: string;
  heading: string;
  totalCount: number;
  items: ReportGroup[];
};

export type ReportDoc = {
  versionLabel: string;
  scannedAt: string | null;
  inputSha256: string;
  headline: string;
  explanation: string;
  /** What this result does and does not say, in plain words. */
  verdict: string;
  capabilities: string[];
  counts: {
    findings: number;
    analysisGaps: number;
    analysisGapNodes: number;
    analysisGapSummary: string;
    environmentChecks: number;
  };
  findings: ReportGroup[];
  analysisGaps: ReportGroup[];
  analysisGapNodes: ReportNodeGapGroup[];
  environmentChecks: ReportGroup[];
  scopeNotes: ReportNote[];
  /** Warnings about which file or rules the result belongs to. */
  notices: string[];
  /** Set when the worker cut the lists for size. */
  omittedNote: string | null;
};

function unique(values: string[]): string[] {
  return [...new Set(values.filter((value) => value !== ''))];
}

type Extra = {
  severity: FindingCard['severity'] | null;
  evidence: FindingCard['evidence'];
};
type Card = Pick<FindingCard, 'title' | 'explanation' | 'action' | 'location'>;

/** Diagnostics with the same words are one kind to the reader, whatever their code. */
function sameText(card: Card): string {
  return [card.title, card.explanation, card.action].join('\n');
}

const noExtra = (): Extra => ({ severity: null, evidence: [] });

function pointerNodeKey(pointer: string): string | null {
  const match = /^(\/nodes\/\d+)(?:\/|$)/.exec(pointer.trim());
  return match?.[1] ?? null;
}

function cardFileKey(card: ServiceReport['analysisGaps'][number]): string {
  return card.reference?.analysisKey?.trim() ?? '';
}

function nodeBucketOf(
  card: ServiceReport['analysisGaps'][number],
  nodeKeyToPointer: Map<string, string>,
  multiFile: boolean,
): {
  key: string;
  heading: string;
  isWorkflow: boolean;
} {
  const fileKey = cardFileKey(card);
  const scopeKey = multiFile ? fileKey : '';
  const keyPrefix = multiFile
    ? fileKey
      ? `${fileKey}:`
      : 'unattributed:'
    : '';
  const headingPrefix = multiFile
    ? fileKey
      ? `파일 ${fileKey.slice(0, 8)} · `
      : '파일 미지정 · '
    : '';
  const ptrNode = pointerNodeKey(card.location.pointer);
  if (ptrNode) {
    return {
      key: `${keyPrefix}${ptrNode}`,
      heading: `${headingPrefix}노드 ${ptrNode}`,
      isWorkflow: false,
    };
  }
  const trimmedKey = card.location.nodeKey?.trim() ?? '';
  if (trimmedKey) {
    const mappedPtr = nodeKeyToPointer.get(`${scopeKey}\0${trimmedKey}`);
    if (mappedPtr) {
      return {
        key: `${keyPrefix}${mappedPtr}`,
        heading: `${headingPrefix}노드 ${mappedPtr}`,
        isWorkflow: false,
      };
    }
    return {
      key: `${keyPrefix}node:${trimmedKey}`,
      heading: `${headingPrefix}노드 (${trimmedKey.slice(0, 8)})`,
      isWorkflow: false,
    };
  }
  return {
    key: `${keyPrefix}workflow`,
    heading: `${headingPrefix}워크플로 전체`,
    isWorkflow: true,
  };
}

function groupGapsByNode(cards: ServiceReport['analysisGaps']): {
  groups: ReportNodeGapGroup[];
  distinctNodeCount: number;
  hasWorkflowGaps: boolean;
} {
  const distinctFileKeys = new Set(cards.map(cardFileKey).filter(Boolean));
  const multiFile = distinctFileKeys.size > 1;
  // Pre-pass: map every (scopeKey, nodeKey) to its `/nodes/N` pointer when
  // observed on any card so the same node in one file is never split across
  // pointer and nodeKey buckets while different files stay separate.
  const nodeKeyToPointer = new Map<string, string>();
  for (const card of cards) {
    const scopeKey = multiFile ? cardFileKey(card) : '';
    const trimmedKey = card.location.nodeKey?.trim() ?? '';
    const ptrNode = pointerNodeKey(card.location.pointer);
    const mapKey = `${scopeKey}\0${trimmedKey}`;
    if (trimmedKey && ptrNode && !nodeKeyToPointer.has(mapKey)) {
      nodeKeyToPointer.set(mapKey, ptrNode);
    }
  }
  const byNode = new Map<
    string,
    {
      heading: string;
      isWorkflow: boolean;
      cards: ServiceReport['analysisGaps'];
    }
  >();
  for (const card of cards) {
    const bucket = nodeBucketOf(card, nodeKeyToPointer, multiFile);
    const existing = byNode.get(bucket.key);
    if (existing) existing.cards.push(card);
    else
      byNode.set(bucket.key, {
        heading: bucket.heading,
        isWorkflow: bucket.isWorkflow,
        cards: [card],
      });
  }
  let distinctNodeCount = 0;
  let hasWorkflowGaps = false;
  const groups = [...byNode].map(
    ([key, { heading, isWorkflow, cards: members }]) => {
      if (isWorkflow) hasWorkflowGaps = true;
      else distinctNodeCount++;
      return {
        key,
        heading,
        totalCount: members.length,
        items: group(members, sameText, noExtra),
      };
    },
  );
  return { groups, distinctNodeCount, hasWorkflowGaps };
}

function describeAnalysisGapSummary(
  totalGaps: number,
  omittedGaps: number,
  distinctNodeCount: number,
  hasWorkflowGaps: boolean,
): string {
  if (totalGaps === 0 || distinctNodeCount === 0) {
    return `${totalGaps}건`;
  }
  if (omittedGaps > 0) {
    return `표시된 노드 ${distinctNodeCount}곳 이상 (전체 세부 항목 ${totalGaps}건)`;
  }
  if (hasWorkflowGaps) {
    return `노드 ${distinctNodeCount}곳 + 워크플로 전체 (세부 항목 ${totalGaps}건)`;
  }
  return `노드 ${distinctNodeCount}곳 (세부 항목 ${totalGaps}건)`;
}

function group<T extends Card>(
  cards: T[],
  keyOf: (card: T) => string,
  extraOf: (card: T) => Extra,
): ReportGroup[] {
  const byKey = new Map<string, T[]>();
  for (const card of cards) {
    const key = keyOf(card);
    byKey.set(key, [...(byKey.get(key) ?? []), card]);
  }
  return [...byKey].map(([key, members]) => {
    const first = members[0]!;
    return {
      key,
      heading: first.title,
      explanation: first.explanation,
      action: first.action,
      entries: members.map((card) => {
        const { severity, evidence } = extraOf(card);
        return {
          severity,
          title: card.title === first.title ? null : card.title,
          locations: unique([
            card.location.pointer,
            ...evidence.map((item) => item.location.pointer),
          ]),
          details: unique(evidence.map((item) => item.explanation)),
          explanation:
            card.explanation === first.explanation ? null : card.explanation,
          action: card.action === first.action ? null : card.action,
        };
      }),
    };
  });
}

function describeVerdict(report: ServiceReport): string {
  const { findings, analysisGaps } = report.counts;
  const notRun = '워크플로는 실행하지 않고 정적으로 검사했습니다.';
  if (report.analysisStatus === 'failed') {
    return `검사를 완료하지 못했습니다. 이 결과를 안전 판정으로 사용하지 마세요. ${notRun}`;
  }
  if (findings > 0) {
    return `위험 후보 ${findings}건을 찾았습니다. 실제로 악용할 수 있는지는 확인하지 않았습니다. ${notRun}`;
  }
  if (analysisGaps > 0) {
    return `지원 범위 안에서 위험 후보를 찾지 못했지만 분석하지 못한 곳이 있어, 문제가 없다는 뜻은 아닙니다. ${notRun}`;
  }
  return `지원 범위 안에서 탐지된 위험 후보가 없습니다. 실제 실행 환경의 안전을 보증하지 않으며, 사용 전 확인할 것을 살펴보세요. ${notRun}`;
}

function describeOmitted(report: ServiceReport): string | null {
  const { omitted } = report;
  const parts = [
    omitted.findings > 0 ? `위험 후보 ${omitted.findings}건` : null,
    omitted.analysisGaps > 0
      ? `분석하지 못한 곳 ${omitted.analysisGaps}건`
      : null,
    omitted.environmentChecks > 0
      ? `사용 전 확인할 것 ${omitted.environmentChecks}건`
      : null,
  ].filter((part): part is string => part !== null);
  if (parts.length === 0) {
    return report.truncated ? '결과가 커서 일부를 생략했습니다.' : null;
  }
  return `결과가 커서 일부를 생략했습니다: ${parts.join(', ')}.`;
}

function describeNotices(
  freshness: ScanRun['freshness'],
  fileMatch: FileMatch,
): string[] {
  return [
    fileMatch === 'different'
      ? '검사한 파일이 이 버전의 현재 파일과 다릅니다. 결과를 이 버전에 적용하지 마세요.'
      : null,
    freshness === 'outdated'
      ? '이전 검사 규칙으로 만든 결과입니다. 다시 검사하면 새 규칙으로 확인합니다.'
      : null,
  ].filter((notice): notice is string => notice !== null);
}

/**
 * Turns the worker's report into the document the person reads or downloads.
 * `fileMatch` says whether the scanned file is still the version's file.
 */
export function buildReportDocument(
  report: ServiceReport,
  run: Pick<
    ScanRun,
    'versionLabel' | 'inputSha256' | 'finishedAt' | 'freshness'
  >,
  fileMatch: FileMatch = 'unknown',
): ReportDoc {
  const seenNotes = new Set<string>();
  const scopeNotes = report.scopeNotes.filter((note) => {
    const text = sameText(note);
    if (seenNotes.has(text)) return false;
    seenNotes.add(text);
    return true;
  });
  const {
    groups: analysisGapNodes,
    distinctNodeCount,
    hasWorkflowGaps,
  } = groupGapsByNode(report.analysisGaps);
  const analysisGapSummary = describeAnalysisGapSummary(
    report.counts.analysisGaps,
    report.omitted.analysisGaps,
    distinctNodeCount,
    hasWorkflowGaps,
  );
  return {
    versionLabel: run.versionLabel,
    scannedAt: run.finishedAt ? formatDateTime(run.finishedAt) : null,
    inputSha256: run.inputSha256,
    headline: report.headline,
    explanation: report.explanation,
    verdict: describeVerdict(report),
    notices: describeNotices(run.freshness, fileMatch),
    // Reports made by older engine versions may lack `functions` and `category`.
    capabilities: unique(
      (report.functions ?? []).flatMap((item) => item.declaredCapabilities),
    ),
    counts: {
      findings: report.counts.findings,
      analysisGaps: report.counts.analysisGaps,
      analysisGapNodes: distinctNodeCount,
      analysisGapSummary,
      environmentChecks: report.counts.environmentChecks,
    },
    findings: group(
      report.findings,
      (card) => card.category ?? '',
      ({ severity, evidence }) => ({ severity, evidence }),
    ),
    analysisGaps: group(report.analysisGaps, sameText, noExtra),
    analysisGapNodes,
    environmentChecks: group(report.environmentChecks, sameText, noExtra),
    // Notes of one kind share a title: say it once, not on every line.
    scopeNotes: scopeNotes.map(
      ({ code, title, explanation, action }, index) => ({
        key: code,
        title: scopeNotes[index - 1]?.title === title ? '' : title,
        explanation,
        action,
      }),
    ),
    omittedNote: describeOmitted(report),
  };
}

/** Inline code that survives a backtick or a line break inside the text. */
function codeSpan(text: string): string {
  const flat = text.replace(/\s+/g, ' ');
  return flat.includes('`') ? `\`\` ${flat} \`\`` : `\`${flat}\``;
}

function entryLines(entry: ReportEntry, group: ReportGroup): string[] {
  const severity = entry.severity ? `[${SEVERITY_LABEL[entry.severity]}] ` : '';
  const title = entry.title ? `${entry.title} — ` : '';
  const where =
    entry.locations.length > 0
      ? `위치 ${entry.locations.map(codeSpan).join(', ')}`
      : '위치 정보 없음';
  const lines = [`- ${severity}${title}${where}`];
  if (entry.explanation && entry.explanation !== group.explanation) {
    lines.push(`  - ${entry.explanation}`);
  }
  for (const detail of entry.details) lines.push(`  - 근거: ${detail}`);
  if (entry.action && entry.action !== group.action) {
    lines.push(`  - 조치: ${entry.action}`);
  }
  return lines;
}

function groupLines(heading: string, groups: ReportGroup[]): string[] {
  if (groups.length === 0) return [];
  const lines = [`## ${heading}`, ''];
  for (const item of groups) {
    lines.push(`### ${item.heading} (${item.entries.length}건)`, '');
    lines.push(item.explanation, '', `조치: ${item.action}`, '');
    for (const entry of item.entries) lines.push(...entryLines(entry, item));
    lines.push('');
  }
  return lines;
}

function nodeGapLines(groups: ReportNodeGapGroup[]): string[] {
  if (groups.length === 0) return [];
  const lines = ['## 분석하지 못한 곳', ''];
  for (const node of groups) {
    lines.push(`### ${node.heading} (세부 항목 ${node.totalCount}건)`, '');
    for (const item of node.items) {
      const locations = unique(
        item.entries.flatMap((entry) => entry.locations),
      );
      const where =
        locations.length > 0
          ? ` — 위치 ${locations.map(codeSpan).join(', ')}`
          : '';
      lines.push(`- **${item.heading}** (${item.entries.length}건)${where}`);
      lines.push(`  - ${item.explanation}`);
      lines.push(`  - 조치: ${item.action}`);
    }
    lines.push('');
  }
  return lines;
}

/** The same document as Markdown text, for copying and saving. */
export function toMarkdown(doc: ReportDoc): string {
  const lines = [
    '# 보안 검사 상세 보고서',
    '',
    `- 버전: ${doc.versionLabel}`,
    ...(doc.scannedAt ? [`- 검사 시각: ${doc.scannedAt}`] : []),
    `- 파일 SHA-256: ${doc.inputSha256}`,
    '',
    `> ${doc.verdict}`,
    ...doc.notices.map((notice) => `> ${notice}`),
    '',
    ...(doc.omittedNote ? [doc.omittedNote, ''] : []),
    '## 요약',
    '',
    doc.headline,
    '',
    doc.explanation,
    '',
    `- 위험 후보: ${doc.counts.findings}건`,
    `- 분석하지 못한 곳: ${doc.counts.analysisGapSummary}`,
    `- 사용 전 확인할 것: ${doc.counts.environmentChecks}건`,
    '',
  ];
  if (doc.capabilities.length > 0) {
    lines.push('## 이 워크플로가 하는 일', '');
    for (const capability of doc.capabilities) lines.push(`- ${capability}`);
    lines.push('');
  }
  lines.push(...groupLines('위험 후보', doc.findings));
  lines.push(...nodeGapLines(doc.analysisGapNodes));
  lines.push(...groupLines('사용 전 확인할 것', doc.environmentChecks));
  if (doc.scopeNotes.length > 0) {
    lines.push('## 검사 범위 안내', '');
    for (const note of doc.scopeNotes) {
      const title = note.title ? `${note.title}: ` : '';
      lines.push(`- ${title}${note.explanation} ${note.action}`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

/** A file name that is safe on every system, from the version label. */
export function reportFileName(versionLabel: string): string {
  const safe = versionLabel
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return `scan-report-${safe || 'version'}.md`;
}
