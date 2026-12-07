import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { ApiError } from '../../../shared/api/client';
import { GuideCard } from '../pages/PublicWorkflowDetailPage';
import {
  GUIDE_AUTHOR_WARNING,
  GUIDE_CONSENT_ITEMS,
  GUIDE_OVERWRITE_WARNING,
  GUIDE_PUBLIC_WARNING,
  describeGuideError,
  guideGenerationBlockReason,
  guideProvenanceTags,
  guidePublicWarning,
  isOwnerGuideAiGenerated,
  validateGuideContent,
} from './guide';

describe('guideGenerationBlockReason', () => {
  it('blocks generation with a clear reason when scan is missing, running, failed, or skipped', () => {
    expect(guideGenerationBlockReason({ downloadEnabled: true }, null)).toMatch(
      /보안 검사가 완료되지 않아/,
    );
    expect(
      guideGenerationBlockReason(
        { downloadEnabled: true },
        { executionStatus: 'queued' },
      ),
    ).toMatch(/진행 중/);
    expect(
      guideGenerationBlockReason(
        { downloadEnabled: true },
        { executionStatus: 'running' },
      ),
    ).toMatch(/진행 중/);
    expect(
      guideGenerationBlockReason(
        { downloadEnabled: true },
        { executionStatus: 'failed' },
      ),
    ).toMatch(/완료되지 않아/);
    expect(
      guideGenerationBlockReason(
        { downloadEnabled: true },
        { executionStatus: 'skipped' },
      ),
    ).toMatch(/완료되지 않아/);
  });

  it('blocks generation when downloadEnabled is false even while scan is loading or completed', () => {
    expect(
      guideGenerationBlockReason(
        { downloadEnabled: false },
        { executionStatus: 'completed' },
      ),
    ).toMatch(/다운로드 허용/);
    expect(
      guideGenerationBlockReason({ downloadEnabled: false }, null, {
        scanLoading: true,
      }),
    ).toMatch(/다운로드 허용/);
  });

  it('blocks generation while scan status is loading or failed to load', () => {
    expect(
      guideGenerationBlockReason({ downloadEnabled: true }, null, {
        scanLoading: true,
      }),
    ).toMatch(/확인하는 중/);
    expect(
      guideGenerationBlockReason({ downloadEnabled: true }, null, {
        scanError: true,
      }),
    ).toMatch(/확인하지 못해/);
  });

  it('allows generation when scan is completed and downloadEnabled is true', () => {
    expect(
      guideGenerationBlockReason(
        { downloadEnabled: true },
        { executionStatus: 'completed' },
      ),
    ).toBeNull();
  });
});

describe('guide notices and provenance', () => {
  it('includes external AI transfer, error possibility, scan-first, and overwrite notices', () => {
    const joined = GUIDE_CONSENT_ITEMS.join(' ');
    expect(joined).toMatch(/외부 AI/);
    expect(joined).toMatch(/오류 가능성|틀리거나/);
    expect(joined).toMatch(/검사 결과.*우선/);
    expect(GUIDE_OVERWRITE_WARNING).toMatch(/덮어쓰/);
    expect(GUIDE_PUBLIC_WARNING).toMatch(/AI가 생성/);
    expect(GUIDE_PUBLIC_WARNING).toMatch(/틀리거나/);
    expect(GUIDE_PUBLIC_WARNING).toMatch(/검사 결과.*우선/);
  });

  it('formats provenance tags and detects owner AI origin from generatedAt', () => {
    expect(
      guideProvenanceTags({ aiGenerated: true, authorEdited: false }),
    ).toEqual(['AI 생성', '작성자 미수정']);
    expect(
      guideProvenanceTags({ aiGenerated: true, authorEdited: true }),
    ).toEqual(['AI 생성', '작성자 수정됨']);
    expect(
      guideProvenanceTags({ aiGenerated: false, authorEdited: true }),
    ).toEqual(['작성자 작성', '작성자 수정됨']);
    expect(
      isOwnerGuideAiGenerated({ generatedAt: '2026-12-06T00:00:00Z' }),
    ).toBe(true);
    expect(isOwnerGuideAiGenerated({ generatedAt: null })).toBe(false);
    expect(guidePublicWarning({ aiGenerated: true })).toBe(
      GUIDE_PUBLIC_WARNING,
    );
    expect(guidePublicWarning({ aiGenerated: false })).toBe(
      GUIDE_AUTHOR_WARNING,
    );
  });
});

describe('Public GuideCard (visitor view)', () => {
  it('renders AI warning, edited status, safe markdown, and zero generate/edit buttons', () => {
    const html = renderToStaticMarkup(
      createElement(GuideCard, {
        guide: {
          content:
            '# 적용 안내\n\n<script>alert(1)</script>\n\n[문서](https://docs.n8n.io/)',
          aiGenerated: true,
          authorEdited: true,
        },
      }),
    );
    expect(html).toContain('AI 생성');
    expect(html).toContain('작성자 수정됨');
    expect(html).toContain(GUIDE_PUBLIC_WARNING);
    expect(html).not.toContain('<script>');
    expect(html).not.toContain('<button');
    expect(html).not.toContain('적용 안내 생성');
    expect(html).not.toContain('적용 안내 편집');
  });

  it('uses author-written warning text when aiGenerated is false', () => {
    const html = renderToStaticMarkup(
      createElement(GuideCard, {
        guide: {
          content: '직접 작성한 안내입니다.',
          aiGenerated: false,
          authorEdited: true,
        },
      }),
    );
    expect(html).toContain('작성자 작성');
    expect(html).toContain(GUIDE_AUTHOR_WARNING);
    expect(html).not.toContain(GUIDE_PUBLIC_WARNING);
  });
});

describe('validateGuideContent', () => {
  it('rejects empty, whitespace-only, or NUL-containing content and allows valid Markdown', () => {
    expect(validateGuideContent('')).toMatch(/입력/);
    expect(validateGuideContent('   \n\t ')).toMatch(/입력/);
    expect(validateGuideContent('# 안내\0숨김')).toMatch(/제어 문자/);
    expect(validateGuideContent('# 안내')).toBeNull();
  });
});

describe('describeGuideError', () => {
  it('maps backend #97 guide error codes to clear Korean messages', () => {
    expect(
      describeGuideError(new ApiError(409, 'COMPLETED_SCAN_REQUIRED')),
    ).toMatch(/보안 검사가 완료된 버전/);
    expect(
      describeGuideError(new ApiError(403, 'VERSION_DOWNLOAD_DISABLED')),
    ).toMatch(/다운로드/);
    expect(
      describeGuideError(new ApiError(409, 'GUIDE_ALREADY_GENERATED')),
    ).toMatch(/이미 AI 적용 안내/);
    expect(
      describeGuideError(new ApiError(422, 'GUIDE_SECRET_DETECTED')),
    ).toMatch(/비밀값/);
    expect(
      describeGuideError(new ApiError(503, 'GUIDE_SECRET_SCAN_UNAVAILABLE')),
    ).toMatch(/비밀값 검사기/);
    expect(
      describeGuideError(new ApiError(503, 'GUIDE_GENERATION_UNAVAILABLE')),
    ).toMatch(/생성 횟수는 소모되지 않았/);
    expect(describeGuideError(new ApiError(409, 'GUIDE_BUSY'))).toMatch(
      /진행 중/,
    );
    expect(describeGuideError(new ApiError(409, 'GUIDE_CHANGED'))).toMatch(
      /변경되어/,
    );
    expect(
      describeGuideError(new ApiError(409, 'GUIDE_COPY_UNAVAILABLE')),
    ).toMatch(/복사할 수 없습니다/);
    expect(
      describeGuideError(new ApiError(413, 'GUIDE_REQUEST_TOO_LARGE')),
    ).toMatch(/1 MiB/);
    expect(describeGuideError(new ApiError(422, 'INVALID_GUIDE'))).toMatch(
      /비어 있거나/,
    );
    expect(
      describeGuideError(new ApiError(409, 'GUIDE_INPUT_HASH_MISMATCH')),
    ).toMatch(/일치하지 않아/);
    expect(
      describeGuideError(new ApiError(409, 'GUIDE_INPUT_CHANGED')),
    ).toMatch(/생성 횟수는 소모되지 않았/);
  });

  it('falls back to general workflow error messages for unknown codes', () => {
    expect(
      describeGuideError(new ApiError(500, 'INTERNAL_ERROR', 'req-93')),
    ).toContain('req-93');
    expect(describeGuideError(new TypeError('Failed to fetch'))).toMatch(
      /연결/,
    );
  });
});
