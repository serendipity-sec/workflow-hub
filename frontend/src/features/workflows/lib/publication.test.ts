import { describe, expect, it } from 'vitest';
import { ApiError } from '../../../shared/api/client';
import {
  PUBLICATION_LIMITS,
  REVIEW_ITEMS,
  buildPublishInput,
  countCodePoints,
  describePublishError,
  emptyPublishForm,
  publicationLabel,
  publicationNotice,
  validatePublishForm,
} from './publication';
import type { PublishForm } from './publication';

function checkedReview() {
  return {
    noSecrets: true,
    noDirectAuthHeaders: true,
    noPinData: true,
    noPersonalData: true,
    noInternalAddresses: true,
  };
}

function validForm(overrides: Partial<PublishForm> = {}): PublishForm {
  return {
    ...emptyPublishForm(),
    review: checkedReview(),
    redistributionType: 'MIT',
    ...overrides,
  };
}

describe('publicationLabel', () => {
  it('shows only a published version as public', () => {
    expect(publicationLabel('published')).toBe('공개');
    expect(publicationLabel('private')).toBe('비공개');
    expect(publicationLabel('withdrawn')).toBe('비공개');
  });
});

describe('countCodePoints', () => {
  it('counts an emoji once, like the server', () => {
    expect('😀'.length).toBe(2);
    expect(countCodePoints('😀')).toBe(1);
    expect(countCodePoints('가나다')).toBe(3);
  });
});

describe('validatePublishForm', () => {
  it('asks only for the confirmations and the condition on an empty form', () => {
    const errors = validatePublishForm(emptyPublishForm());
    expect(Object.keys(errors).sort()).toEqual(
      ['redistributionType', 'review'].sort(),
    );
  });

  it('accepts a complete form with every optional field empty', () => {
    expect(validatePublishForm(validForm())).toEqual({});
  });

  it('needs every one of the five confirmations', () => {
    for (const item of REVIEW_ITEMS) {
      const form = validForm();
      form.review = { ...form.review, [item.key]: false };
      expect(validatePublishForm(form).review).toBeDefined();
    }
  });

  it('counts the display name by code points before trimming', () => {
    const limit = PUBLICATION_LIMITS.authorDisplayName;
    expect(
      validatePublishForm(validForm({ authorDisplayName: '😀'.repeat(limit) })),
    ).toEqual({});
    expect(
      validatePublishForm(
        validForm({ authorDisplayName: '😀'.repeat(limit + 1) }),
      ).authorDisplayName,
    ).toContain(`${limit}자`);
    // Spaces count: the server measures before it trims.
    expect(
      validatePublishForm(
        validForm({ authorDisplayName: ' '.repeat(limit) + 'a' }),
      ).authorDisplayName,
    ).toBeDefined();
  });

  it('accepts only http and https addresses without credentials', () => {
    const check = (sourceUrl: string) =>
      validatePublishForm(validForm({ sourceUrl })).sourceUrl;
    expect(check('https://example.com/flow')).toBeUndefined();
    expect(check('http://example.com')).toBeUndefined();
    expect(check('   ')).toBeUndefined();
    expect(check('javascript:alert(1)')).toBeDefined();
    expect(check('ftp://example.com/a')).toBeDefined();
    expect(check('https://user:secret@example.com')).toBeDefined();
    expect(check('not a url')).toBeDefined();
  });

  it('limits the address to 2,048 code points', () => {
    const limit = PUBLICATION_LIMITS.sourceUrl;
    const url = (length: number) => 'https://a.io/' + 'x'.repeat(length - 13);
    expect(
      validatePublishForm(validForm({ sourceUrl: url(limit) })).sourceUrl,
    ).toBeUndefined();
    expect(
      validatePublishForm(validForm({ sourceUrl: url(limit + 1) })).sourceUrl,
    ).toContain('2048자');
  });

  it('needs a description for a custom condition only', () => {
    const custom = (redistributionNote: string) =>
      validatePublishForm(
        validForm({ redistributionType: 'CUSTOM', redistributionNote }),
      ).redistributionNote;
    expect(custom('')).toBeDefined();
    expect(custom('   ')).toBeDefined();
    expect(custom('내부 교육용으로만 사용')).toBeUndefined();
    expect(
      validatePublishForm(validForm({ redistributionNote: '' }))
        .redistributionNote,
    ).toBeUndefined();
  });

  it('limits the description to 1,000 code points', () => {
    const limit = PUBLICATION_LIMITS.redistributionNote;
    expect(
      validatePublishForm(validForm({ redistributionNote: 'a'.repeat(limit) }))
        .redistributionNote,
    ).toBeUndefined();
    expect(
      validatePublishForm(
        validForm({ redistributionNote: 'a'.repeat(limit + 1) }),
      ).redistributionNote,
    ).toContain('1000자');
  });
});

describe('buildPublishInput', () => {
  it('leaves out empty optional text so the server picks a nickname', () => {
    expect(buildPublishInput(validForm())).toEqual({
      redistributionType: 'MIT',
      sensitiveDataReview: checkedReview(),
    });
  });

  it('trims the text it sends', () => {
    expect(
      buildPublishInput(
        validForm({
          authorDisplayName: '  홍길동  ',
          sourceUrl: ' https://example.com ',
          redistributionType: 'CUSTOM',
          redistributionNote: '  교육용  ',
        }),
      ),
    ).toEqual({
      authorDisplayName: '홍길동',
      sourceUrl: 'https://example.com',
      redistributionType: 'CUSTOM',
      redistributionNote: '교육용',
      sensitiveDataReview: checkedReview(),
    });
  });

  it('does not share the form state with the request', () => {
    const form = validForm();
    const input = buildPublishInput(form);
    form.review.noSecrets = false;
    expect(input.sensitiveDataReview.noSecrets).toBe(true);
  });

  it('refuses a form without a redistribution condition', () => {
    expect(() => buildPublishInput(emptyPublishForm())).toThrow();
  });
});

describe('describePublishError', () => {
  it('explains each refusal of the publish request', () => {
    const cases: [string, number, RegExp][] = [
      ['PUBLISH_SCAN_NOT_COMPLETED', 409, /검사가 완료되지 않아/],
      ['PUBLISH_SCAN_OUTDATED', 409, /다시 검사/],
      ['PUBLISH_VERSION_HASH_MISMATCH', 409, /원본과 일치하지 않습니다/],
      ['PUBLISH_POLICY_BLOCKED', 409, /공개 기준을 충족하지 않아/],
      ['PUBLISH_POLICY_NOT_COMPLETED', 409, /검사 근거가 충분하지 않습니다/],
      ['SENSITIVE_REVIEW_REQUIRED', 422, /다섯 가지 확인 항목/],
      ['INVALID_REDISTRIBUTION_POLICY', 422, /재배포 조건/],
      ['BAD_REQUEST', 400, /http 또는 https/],
    ];
    for (const [code, status, pattern] of cases) {
      expect(describePublishError(new ApiError(status, code)).message).toMatch(
        pattern,
      );
    }
  });

  it('points the confirmations and the condition to their inputs', () => {
    expect(
      describePublishError(new ApiError(422, 'SENSITIVE_REVIEW_REQUIRED'))
        .field,
    ).toBe('review');
    expect(
      describePublishError(new ApiError(422, 'INVALID_REDISTRIBUTION_POLICY'))
        .field,
    ).toBe('redistributionType');
  });

  it('names the field and the limit of a text that is too long', () => {
    const view = describePublishError(
      new ApiError(422, 'PUBLICATION_METADATA_TOO_LONG', undefined, undefined, {
        name: 'sourceUrl',
        maxLength: 2048,
      }),
    );
    expect(view.field).toBe('sourceUrl');
    expect(view.message).toContain('출처 URL');
    expect(view.message).toContain('2048자');
  });

  it('falls back to the limit of the field when the server omits it', () => {
    const view = describePublishError(
      new ApiError(422, 'PUBLICATION_METADATA_TOO_LONG', undefined, undefined, {
        name: 'authorDisplayName',
      }),
    );
    expect(view.field).toBe('authorDisplayName');
    expect(view.message).toContain('80자');
  });

  it('does not point to an input for a field it does not know', () => {
    const view = describePublishError(
      new ApiError(422, 'PUBLICATION_METADATA_TOO_LONG', undefined, undefined, {
        name: 'somethingElse',
        maxLength: 5,
      }),
    );
    expect(view.field).toBeUndefined();
    expect(view.message).toMatch(/너무 깁니다/);
  });

  it('does not take the name of an inherited property for a known field', () => {
    for (const name of ['constructor', 'toString', '__proto__']) {
      const view = describePublishError(
        new ApiError(
          422,
          'PUBLICATION_METADATA_TOO_LONG',
          undefined,
          undefined,
          { name, maxLength: 5 },
        ),
      );
      expect(view.field).toBeUndefined();
      expect(view.message).toMatch(/너무 깁니다/);
      expect(view.message).not.toMatch(/function|native code/);
    }
  });

  it('explains a bad request without blaming only the source address', () => {
    const message = describePublishError(
      new ApiError(400, 'BAD_REQUEST'),
    ).message;
    expect(message).toMatch(/출처 URL/);
    expect(message).toMatch(/표시명과 설명/);
  });

  it('uses the general workflow messages for everything else', () => {
    expect(describePublishError(new ApiError(401)).message).toMatch(/로그인/);
    expect(
      describePublishError(new ApiError(404, 'WORKFLOW_VERSION_NOT_FOUND'))
        .message,
    ).toMatch(/버전을 찾을 수 없습니다/);
    expect(
      describePublishError(new ApiError(500, undefined, 'req-1')).message,
    ).toContain('req-1');
    expect(describePublishError(new TypeError('fetch failed')).message).toMatch(
      /서버에 연결하지 못했습니다/,
    );
  });
});

describe('publicationNotice', () => {
  it('names the version and what happened to it', () => {
    expect(publicationNotice({ publicationStatus: 'published' }, 'v2')).toBe(
      'v2을(를) 공개했습니다.',
    );
    expect(publicationNotice({ publicationStatus: 'withdrawn' }, 'v2')).toBe(
      'v2의 공개를 철회했습니다.',
    );
  });
});
