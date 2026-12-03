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
