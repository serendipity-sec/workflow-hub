import { describe, expect, it } from 'vitest';
import type { FindingCard, ServiceReport } from '../api/types';
// The worker's real `inspect` output for its synthetic sample workflow
// (worker/fixtures/workflows/interpolated.json), not a hand-written response.
// Only its 64-digit hex ids are replaced by placeholders, so that the secrets
// scan does not take them for keys. Texts, structure and counts are unchanged.
import workerReport from '../testing/workerReport.json';
import {
  buildReportDocument,
  reportFileName,
  toMarkdown,
} from './reportDocument';

const report = workerReport as unknown as ServiceReport;
const run = {
  versionLabel: 'v1.2',
  inputSha256: workerReport.inputSha256,
  finishedAt: null,
  freshness: 'current' as const,
};

describe('buildReportDocument', () => {
  it('groups findings by category and keeps every location', () => {
    const doc = buildReportDocument(report, run);
    const sizes = Object.fromEntries(
      doc.findings.map((item) => [item.key, item.entries.length]),
    );
    expect(sizes).toEqual({ request_auth: 1, sql: 2, output: 3 });
    expect(doc.counts.findings).toBe(report.counts.findings);
  });

  it('shows diagnostics with the same wording once, with every location', () => {
    const doc = buildReportDocument(report, run);
    // Two gaps and two of the three environment checks say the same thing.
    expect(doc.analysisGaps.map((item) => item.entries.length)).toEqual([2]);
    expect(doc.environmentChecks.map((item) => item.entries.length)).toEqual([
      2, 1,
    ]);
    // The three scope notes of this report say exactly the same: one is left.
    expect(doc.scopeNotes).toHaveLength(1);
  });

  it('groups analysis gaps by node and counts distinct affected nodes', () => {
    const sampleGap = report.analysisGaps[0]!;
    const multiNode: ServiceReport = {
      ...report,
      analysisGaps: [
        {
          ...sampleGap,
          id: 'g1',
          code: 'code_a',
          title: '코드 흐름 미지원',
          location: { nodeKey: 'n5', pointer: '/nodes/5/parameters' },
        },
        {
          ...sampleGap,
          id: 'g2',
          code: 'code_b',
          title: '코드 흐름 미지원',
          location: { nodeKey: 'n5', pointer: '/nodes/5/parameters/jsCode' },
        },
        {
          ...sampleGap,
          id: 'g3',
          code: 'http_a',
          title: '요청 목적지 미확인',
          location: { nodeKey: 'n6', pointer: '/nodes/6/parameters/url' },
        },
        {
          ...sampleGap,
          id: 'g4',
          code: 'wf_a',
          title: '전체 공백',
          location: { nodeKey: null, pointer: '' },
        },
      ],
      counts: { ...report.counts, analysisGaps: 4 },
    };
    const doc = buildReportDocument(multiNode, run);
    expect(doc.counts.analysisGaps).toBe(4);
    expect(doc.counts.analysisGapNodes).toBe(2);
    expect(
      doc.analysisGapNodes.map((node) => ({
        key: node.key,
        totalCount: node.totalCount,
      })),
    ).toEqual([
      { key: '/nodes/5', totalCount: 2 },
      { key: '/nodes/6', totalCount: 1 },
      { key: 'workflow', totalCount: 1 },
    ]);
    const md = toMarkdown(doc);
    expect(md).toContain(
      '- 분석하지 못한 곳: 노드 2곳 + 워크플로 전체 (세부 항목 4건)',
    );
    expect(md).toContain('### 노드 /nodes/5 (세부 항목 2건)');
  });

  it('merges same nodeKey with missing pointer and reflects truncated gap counts accurately', () => {
    const sampleGap = report.analysisGaps[0]!;
    const mergedAndTruncated: ServiceReport = {
      ...report,
      analysisGaps: [
        {
          ...sampleGap,
          id: 'g1',
          code: 'code_a',
          location: { nodeKey: 'node-5-key', pointer: '/nodes/5/parameters' },
        },
        {
          ...sampleGap,
          id: 'g2',
          code: 'code_b',
          location: { nodeKey: ' node-5-key ', pointer: '' },
        },
      ],
      counts: { ...report.counts, analysisGaps: 12 },
      omitted: { ...report.omitted, analysisGaps: 10 },
      truncated: true,
    };
    const doc = buildReportDocument(mergedAndTruncated, run);
    expect(doc.counts.analysisGapNodes).toBe(1);
    expect(doc.analysisGapNodes).toHaveLength(1);
    expect(doc.analysisGapNodes[0]?.key).toBe('/nodes/5');
    expect(doc.analysisGapNodes[0]?.totalCount).toBe(2);
    expect(doc.counts.analysisGapSummary).toBe(
      '표시된 노드 1곳 이상 (전체 세부 항목 12건)',
    );
  });

  it('keeps identical node pointers from different workflow files separate', () => {
    const sampleGap = report.analysisGaps[0]!;
    const multiFile: ServiceReport = {
      ...report,
      analysisGaps: [
        {
          ...sampleGap,
          id: 'p1',
          code: 'code_a',
          reference: { analysisKey: 'parent11aaaa', inputSha256: 'sha-p' },
          location: { nodeKey: 'n0', pointer: '/nodes/0/parameters' },
        },
        {
          ...sampleGap,
          id: 'p2',
          code: 'code_b',
          reference: { analysisKey: 'parent11aaaa', inputSha256: 'sha-p' },
          location: { nodeKey: 'n0', pointer: '/nodes/0/parameters/jsCode' },
        },
        {
          ...sampleGap,
          id: 'c1',
          code: 'code_c',
          reference: { analysisKey: 'child222bbbb', inputSha256: 'sha-c' },
          location: { nodeKey: 'n0', pointer: '/nodes/0/parameters' },
        },
        {
          ...sampleGap,
          id: 'c2',
          code: 'wf_c',
          reference: { analysisKey: 'child222bbbb', inputSha256: 'sha-c' },
          location: { nodeKey: null, pointer: '' },
        },
      ],
      counts: { ...report.counts, analysisGaps: 4 },
    };
    const doc = buildReportDocument(multiFile, run);
    expect(doc.counts.analysisGapNodes).toBe(2);
    expect(doc.counts.analysisGapSummary).toBe(
      '노드 2곳 + 워크플로 전체 (세부 항목 4건)',
    );
    expect(
      doc.analysisGapNodes.map((node) => ({
        key: node.key,
        heading: node.heading,
        totalCount: node.totalCount,
      })),
    ).toEqual([
      {
        key: 'parent11aaaa:/nodes/0',
        heading: '파일 parent11 · 노드 /nodes/0',
        totalCount: 2,
      },
      {
        key: 'child222bbbb:/nodes/0',
        heading: '파일 child222 · 노드 /nodes/0',
        totalCount: 1,
      },
      {
        key: 'child222bbbb:workflow',
        heading: '파일 child222 · 워크플로 전체',
        totalCount: 1,
      },
    ]);
    const md = toMarkdown(doc);
    expect(md).toContain('### 파일 parent11 · 노드 /nodes/0 (세부 항목 2건)');
    expect(md).toContain('### 파일 child222 · 노드 /nodes/0 (세부 항목 1건)');
  });

  it('handles cards missing reference consistently in single-file and multi-file reports', () => {
    const sampleGap = report.analysisGaps[0]!;
    const singleMixed: ServiceReport = {
      ...report,
      analysisGaps: [
        {
          ...sampleGap,
          id: 's1',
          reference: { analysisKey: 'onlyfile1111', inputSha256: 'sha-1' },
          location: { nodeKey: 'n0', pointer: '/nodes/0/parameters' },
        },
        {
          ...sampleGap,
          id: 's2',
          reference: undefined,
          location: { nodeKey: 'n0', pointer: '' },
        },
      ],
      counts: { ...report.counts, analysisGaps: 2 },
    };
    const singleDoc = buildReportDocument(singleMixed, run);
    expect(singleDoc.counts.analysisGapNodes).toBe(1);
    expect(singleDoc.analysisGapNodes).toHaveLength(1);
    expect(singleDoc.analysisGapNodes[0]?.key).toBe('/nodes/0');
    expect(singleDoc.analysisGapNodes[0]?.totalCount).toBe(2);

    const multiMixed: ServiceReport = {
      ...report,
      analysisGaps: [
        {
          ...sampleGap,
          id: 'm1',
          reference: { analysisKey: 'parent11aaaa', inputSha256: 'sha-p' },
          location: { nodeKey: 'n0', pointer: '/nodes/0/parameters' },
        },
        {
          ...sampleGap,
          id: 'm2',
          reference: { analysisKey: 'child222bbbb', inputSha256: 'sha-c' },
          location: { nodeKey: 'n0', pointer: '/nodes/0/parameters' },
        },
        {
          ...sampleGap,
          id: 'm3',
          reference: undefined,
          location: { nodeKey: 'n0', pointer: '/nodes/0/parameters' },
        },
      ],
      counts: { ...report.counts, analysisGaps: 3 },
    };
    const multiDoc = buildReportDocument(multiMixed, run);
    expect(multiDoc.counts.analysisGapNodes).toBe(3);
    expect(multiDoc.analysisGapNodes.map((n) => n.heading)).toEqual([
      '파일 parent11 · 노드 /nodes/0',
      '파일 child222 · 노드 /nodes/0',
      '파일 미지정 · 노드 /nodes/0',
    ]);
  });

  it('lists what the workflow does', () => {
    expect(buildReportDocument(report, run).capabilities).toEqual([
      '웹 요청으로 시작',
      'DB 조회·변경 기능',
    ]);
  });

  it('never calls a result with gaps free of problems', () => {
    const noFindings: ServiceReport = {
      ...report,
      findings: [],
      counts: { ...report.counts, findings: 0 },
    };
    const doc = buildReportDocument(noFindings, run);
    expect(doc.verdict).toContain('문제가 없다는 뜻은 아닙니다');
    expect(doc.verdict).not.toMatch(/안전합니다|문제 없습니다|이상 없음/);
  });

  it('says zero findings only within the supported range, without a safety promise', () => {
    const clean: ServiceReport = {
      ...report,
      findings: [],
      analysisGaps: [],
      counts: { ...report.counts, findings: 0, analysisGaps: 0 },
    };
    const doc = buildReportDocument(clean, run);
    expect(doc.verdict).toContain(
      '지원 범위 안에서 탐지된 위험 후보가 없습니다',
    );
    expect(doc.verdict).toContain('보증하지 않으며');
  });
});

describe('reports that differ from the usual shape', () => {
  it('keeps the title of a finding that differs from its group', () => {
    const [first, second] = report.findings.filter(
      (card) => card.category === 'sql',
    );
    const different: ServiceReport = {
      ...report,
      findings: [first!, { ...second!, title: '다른 SQL 항목' }],
    };
    const group = buildReportDocument(different, run).findings[0]!;
    expect(group.entries.map((entry) => entry.title)).toEqual([
      null,
      '다른 SQL 항목',
    ]);
    expect(toMarkdown(buildReportDocument(different, run))).toContain(
      '다른 SQL 항목 — 위치',
    );
  });

  it('builds a report made before `functions` and `category` existed', () => {
    const old = { ...report } as Partial<ServiceReport>;
    delete old.functions;
    const noCategory = {
      ...old,
      findings: report.findings.map((card) => {
        const copy: Partial<FindingCard> = { ...card };
        delete copy.category;
        return copy;
      }),
    } as ServiceReport;
    const doc = buildReportDocument(noCategory, run);
    expect(doc.capabilities).toEqual([]);
    expect(doc.findings).toHaveLength(1);
  });

  it('says so in the document when the file or the rules are not current', () => {
    const doc = buildReportDocument(
      report,
      { ...run, freshness: 'outdated' },
      'different',
    );
    expect(doc.notices).toHaveLength(2);
    expect(toMarkdown(doc)).toContain(
      '> 검사한 파일이 이 버전의 현재 파일과 다릅니다',
    );
    expect(buildReportDocument(report, run).notices).toEqual([]);
  });

  it('keeps a backtick in a location from breaking the Markdown', () => {
    const odd: ServiceReport = {
      ...report,
      findings: [
        {
          ...report.findings[0]!,
          location: { nodeKey: null, pointer: '/nodes/0/a`b\nc' },
        },
      ],
    };
    expect(toMarkdown(buildReportDocument(odd, run))).toContain(
      '`` /nodes/0/a`b c ``',
    );
  });
});

describe('toMarkdown', () => {
  it('writes the version, the file hash and every section', () => {
    const text = toMarkdown(buildReportDocument(report, run));
    expect(text).toContain('- 버전: v1.2');
    expect(text).toContain(`- 파일 SHA-256: ${run.inputSha256}`);
    for (const heading of [
      '## 이 워크플로가 하는 일',
      '## 위험 후보',
      '## 분석하지 못한 곳',
      '## 사용 전 확인할 것',
      '## 검사 범위 안내',
    ]) {
      expect(text).toContain(heading);
    }
    expect(text).toContain('`/nodes/');
  });
});

describe('reportFileName', () => {
  it('keeps only characters that are safe in a file name', () => {
    expect(reportFileName('v1.2')).toBe('scan-report-v1.2.md');
    expect(reportFileName('버전/1 2')).toBe('scan-report-1-2.md');
  });
});
