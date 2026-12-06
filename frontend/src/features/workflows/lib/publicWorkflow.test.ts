import { describe, expect, it } from 'vitest';
import type { PublicScanSummary } from '../api/types';
import {
  DEFAULT_PUBLIC_SORT,
  PUBLIC_SORT_OPTIONS,
  coverageLabel,
  freshnessLabel,
  hasScanCaution,
  parsePublicSort,
  policyLabel,
  publicVersionPath,
  publicWorkflowPath,
  redistributionLabel,
  safeSourceUrl,
  sourceHost,
} from './publicWorkflow';

function summary(
  overrides: Partial<PublicScanSummary> = {},
): PublicScanSummary {
  return {
    analysisCoverage: 'checked',
    freshnessAtPublication: 'current',
    finishedAt: '2026-11-25T09:01:12Z',
    versions: { engineVersion: '1', rulesVersion: '1', adapterVersion: '1' },
    policy: { policyVersion: '1', decision: 'allow', warning: false },
    headline: '확인하세요',
    findingCount: 0,
    highRiskFindingCount: 0,
    analysisGapCount: 0,
    ...overrides,
  };
}

describe('parsePublicSort', () => {
  it('keeps the three sorts the server knows', () => {
    expect(parsePublicSort('name')).toBe('name');
    expect(parsePublicSort('createdAt')).toBe('createdAt');
    expect(parsePublicSort('updatedAt')).toBe('updatedAt');
  });

  it('falls back to the name order for a missing or unknown value', () => {
    expect(DEFAULT_PUBLIC_SORT).toBe('name');
    expect(parsePublicSort(null)).toBe('name');
    expect(parsePublicSort('')).toBe('name');
    expect(parsePublicSort('bogus')).toBe('name');
    expect(parsePublicSort('NAME')).toBe('name');
  });
});

describe('PUBLIC_SORT_OPTIONS', () => {
  it('offers the three sorts and names the registration of the newest published version', () => {
    expect(PUBLIC_SORT_OPTIONS.map((option) => option.value)).toEqual([
      'name',
      'createdAt',
      'updatedAt',
    ]);
    expect(
      PUBLIC_SORT_OPTIONS.find((option) => option.value === 'updatedAt')?.label,
    ).toBe('최신 공개 버전 등록일순');
  });
});

describe('paths', () => {
  it('builds the public addresses and encodes the ids', () => {
    expect(publicWorkflowPath('w 1')).toBe('/workflows/w%201');
    expect(publicVersionPath('w', 'v/1')).toBe('/workflows/w/versions/v%2F1');
  });
});

describe('scan labels', () => {
  it('describes each coverage without saying it is safe', () => {
    expect(coverageLabel('checked')).toMatch(/모두 분석/);
    expect(coverageLabel('partial')).toMatch(/일부만/);
    expect(coverageLabel('unsupported')).toMatch(/지원하지 않는/);
    for (const code of ['checked', 'partial', 'unsupported', 'x']) {
      expect(coverageLabel(code)).not.toMatch(/안전/);
    }
  });

  it('reads an unknown code as not known instead of showing it', () => {
    expect(coverageLabel('new_value')).toBe('분석 범위를 확인할 수 없습니다');
    expect(freshnessLabel('new_value')).toBe(
      '검사 규칙의 최신성을 확인할 수 없습니다',
    );
    expect(policyLabel('new_value')).toBe('판정을 확인할 수 없습니다');
  });

  it('says the freshness is as of the publication', () => {
    expect(freshnessLabel('current')).toMatch(/공개 당시/);
    expect(freshnessLabel('outdated')).toMatch(/공개 당시/);
  });

  it('names the policy decisions', () => {
    expect(policyLabel('allow')).toMatch(/충족/);
    expect(policyLabel('review')).toMatch(/경고/);
    expect(policyLabel('block')).toMatch(/맞지 않/);
  });
});

describe('redistributionLabel', () => {
  it('uses the names of the publish form', () => {
    expect(redistributionLabel('MIT')).toBe('MIT');
    expect(redistributionLabel('CC_BY_4_0')).toBe('CC BY 4.0');
    expect(redistributionLabel('PERSONAL_USE_ONLY')).toBe('개인 사용만 허용');
    expect(redistributionLabel('CUSTOM')).toBe('직접 입력');
  });

  it('shows an unknown type as it came', () => {
    expect(redistributionLabel('NEW_TYPE')).toBe('NEW_TYPE');
  });
});

describe('safeSourceUrl', () => {
  it('links only http and https addresses without credentials', () => {
    expect(safeSourceUrl('https://example.com/t/1')).toBe(
      'https://example.com/t/1',
    );
    expect(safeSourceUrl(' http://example.com ')).toBe('http://example.com');
    expect(safeSourceUrl('javascript:alert(1)')).toBeNull();
    expect(safeSourceUrl('data:text/html,<b>x</b>')).toBeNull();
    expect(safeSourceUrl('https://user:pw@example.com')).toBeNull();
    expect(safeSourceUrl('not a url')).toBeNull();
    expect(safeSourceUrl('')).toBeNull();
    expect(safeSourceUrl(null)).toBeNull();
  });
});

describe('sourceHost', () => {
  it('shows the host and falls back to the text', () => {
    expect(sourceHost('https://example.com/template/123')).toBe('example.com');
    expect(sourceHost('???')).toBe('???');
  });
});

describe('hasScanCaution', () => {
  it('stays quiet only for a full analysis with nothing found and no warning', () => {
    expect(hasScanCaution(summary())).toBe(false);
  });

  it('points out a partial analysis, a warning, a finding or a gap', () => {
    expect(hasScanCaution(summary({ analysisCoverage: 'partial' }))).toBe(true);
    expect(hasScanCaution(summary({ analysisCoverage: 'unsupported' }))).toBe(
      true,
    );
    expect(
      hasScanCaution(
        summary({
          policy: { policyVersion: '1', decision: 'review', warning: true },
        }),
      ),
    ).toBe(true);
    expect(hasScanCaution(summary({ findingCount: 1 }))).toBe(true);
    expect(hasScanCaution(summary({ analysisGapCount: 2 }))).toBe(true);
  });
});
