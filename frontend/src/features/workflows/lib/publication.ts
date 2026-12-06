import { ApiError } from '../../../shared/api/client';
import type {
  PublicationResult,
  PublicationStatus,
  PublishInput,
  RedistributionType,
  SensitiveDataReview,
} from '../api/types';
import { describeWorkflowError } from './errorMessages';

/** Limits of the publish request. The server counts Unicode code points. */
export const PUBLICATION_LIMITS = {
  authorDisplayName: 80,
  sourceUrl: 2048,
  redistributionNote: 1000,
} as const;

export const REDISTRIBUTION_OPTIONS: {
  value: RedistributionType;
  label: string;
}[] = [
  { value: 'MIT', label: 'MIT' },
  { value: 'CC_BY_4_0', label: 'CC BY 4.0' },
  { value: 'PERSONAL_USE_ONLY', label: '개인 사용만 허용' },
  { value: 'CUSTOM', label: '직접 입력' },
];

/** The five things the owner confirms after reading the original JSON. */
export const REVIEW_ITEMS: { key: keyof SensitiveDataReview; label: string }[] =
  [
    { key: 'noSecrets', label: 'API 키 등 비밀정보가 없습니다.' },
    {
      key: 'noDirectAuthHeaders',
      label: '직접 입력한 인증 헤더가 없습니다.',
    },
    {
      key: 'noPinData',
      label: '`pinData`(고정 데이터)에 저장된 데이터가 없습니다.',
    },
    { key: 'noPersonalData', label: '개인정보가 없습니다.' },
    {
      key: 'noInternalAddresses',
      label: '내부 주소(사내 서버·IP 등)가 없습니다.',
    },
  ];

/** `published` is public; `private` and `withdrawn` both read as not public. */
export function publicationLabel(status: PublicationStatus): '공개' | '비공개' {
  return status === 'published' ? '공개' : '비공개';
}

export type PublishField =
  | 'review'
  | 'authorDisplayName'
  | 'sourceUrl'
  | 'redistributionType'
  | 'redistributionNote';

export type PublishForm = {
  review: SensitiveDataReview;
  authorDisplayName: string;
  sourceUrl: string;
  /** Empty until the owner chooses: the condition has legal meaning. */
  redistributionType: RedistributionType | '';
  redistributionNote: string;
};

export type PublishFormErrors = Partial<Record<PublishField, string>>;

export function emptyPublishForm(): PublishForm {
  return {
    review: {
      noSecrets: false,
      noDirectAuthHeaders: false,
      noPinData: false,
      noPersonalData: false,
      noInternalAddresses: false,
    },
    authorDisplayName: '',
    sourceUrl: '',
    redistributionType: '',
    redistributionNote: '',
  };
}

/** Code points, like the server (an emoji counts once), before trimming. */
export function countCodePoints(text: string): number {
  return Array.from(text).length;
}

export function isWebUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return (
      (url.protocol === 'http:' || url.protocol === 'https:') &&
      url.hostname !== '' &&
      url.username === '' &&
      url.password === ''
    );
  } catch {
    return false;
  }
}

const LIMIT_MESSAGES: Record<
  'authorDisplayName' | 'sourceUrl' | 'redistributionNote',
  string
> = {
  authorDisplayName: '표시명',
  sourceUrl: '출처 URL',
  redistributionNote: '조건 설명',
};

function tooLong(
  field: keyof typeof LIMIT_MESSAGES,
  limit: number = PUBLICATION_LIMITS[field],
): string {
  return `${LIMIT_MESSAGES[field]}은(는) ${limit}자 이하로 입력해 주세요.`;
}

/** Early checks for a nicer form. The server remains the source of truth. */
export function validatePublishForm(form: PublishForm): PublishFormErrors {
  const errors: PublishFormErrors = {};
  if (!REVIEW_ITEMS.every((item) => form.review[item.key])) {
    errors.review = '다섯 가지 확인 항목을 모두 체크해 주세요.';
  }
  if (
    countCodePoints(form.authorDisplayName) >
    PUBLICATION_LIMITS.authorDisplayName
  ) {
    errors.authorDisplayName = tooLong('authorDisplayName');
  }
  const sourceUrl = form.sourceUrl.trim();
  if (countCodePoints(form.sourceUrl) > PUBLICATION_LIMITS.sourceUrl) {
    errors.sourceUrl = tooLong('sourceUrl');
  } else if (sourceUrl !== '' && !isWebUrl(sourceUrl)) {
    errors.sourceUrl =
      '출처 URL은 http 또는 https 주소여야 하고 계정 정보를 포함할 수 없습니다.';
  }
  if (form.redistributionType === '') {
    errors.redistributionType = '재배포 조건을 선택해 주세요.';
  }
  if (
    countCodePoints(form.redistributionNote) >
    PUBLICATION_LIMITS.redistributionNote
  ) {
    errors.redistributionNote = tooLong('redistributionNote');
  } else if (
    form.redistributionType === 'CUSTOM' &&
    form.redistributionNote.trim() === ''
  ) {
    errors.redistributionNote = '직접 입력을 선택하면 조건 설명이 필요합니다.';
  }
  return errors;
}

/**
 * The request body for a form that passed `validatePublishForm`. Empty optional
 * text is left out, so an empty display name makes the server pick a nickname.
 */
export function buildPublishInput(form: PublishForm): PublishInput {
  if (form.redistributionType === '') {
    throw new Error('redistributionType is required');
  }
  const input: PublishInput = {
    redistributionType: form.redistributionType,
    sensitiveDataReview: { ...form.review },
  };
  const authorDisplayName = form.authorDisplayName.trim();
  if (authorDisplayName) input.authorDisplayName = authorDisplayName;
  const sourceUrl = form.sourceUrl.trim();
  if (sourceUrl) input.sourceUrl = sourceUrl;
  const redistributionNote = form.redistributionNote.trim();
  if (redistributionNote) input.redistributionNote = redistributionNote;
  return input;
}

export type PublishErrorView = { message: string; field?: PublishField };

const PUBLISH_MESSAGES: Record<string, string> = {
  PUBLISH_SCAN_NOT_COMPLETED:
    '이 버전의 최신 검사가 완료되지 않아 공개할 수 없습니다. 검사가 완료된 뒤 다시 시도해 주세요.',
  PUBLISH_SCAN_OUTDATED:
    '이 버전의 검사 결과가 현재 검사 규칙보다 오래되었습니다. 다시 검사한 뒤 공개해 주세요.',
  PUBLISH_VERSION_HASH_MISMATCH:
    '최신 검사가 이 버전의 원본과 일치하지 않습니다. 다시 검사한 뒤 공개해 주세요.',
  PUBLISH_POLICY_BLOCKED:
    '검사 결과가 공개 기준을 충족하지 않아 공개할 수 없습니다. 검사 결과를 확인하고, 필요하면 원본을 고쳐 새 버전으로 등록해 주세요.',
  PUBLISH_POLICY_NOT_COMPLETED:
    '공개 판단에 필요한 검사 근거가 충분하지 않습니다. 다시 검사한 뒤 공개해 주세요.',
  SENSITIVE_REVIEW_REQUIRED:
    '다섯 가지 확인 항목을 모두 체크해야 공개할 수 있습니다.',
  INVALID_REDISTRIBUTION_POLICY:
    '재배포 조건을 확인해 주세요. 직접 입력을 선택하면 조건 설명이 필요합니다.',
  BAD_REQUEST:
    '입력한 내용을 확인해 주세요. 출처 URL은 http 또는 https 주소여야 하고, 표시명과 설명에 사용할 수 없는 문자가 있어도 거절됩니다.',
};

const FIELD_BY_CODE: Record<string, PublishField> = {
  SENSITIVE_REVIEW_REQUIRED: 'review',
  INVALID_REDISTRIBUTION_POLICY: 'redistributionType',
};

function isLimitedField(name: string): name is keyof typeof LIMIT_MESSAGES {
  return Object.hasOwn(LIMIT_MESSAGES, name);
}

/**
 * Korean text for a publish error, with the input it belongs to when the server
 * named one. Anything unknown falls back to the general workflow messages.
 */
export function describePublishError(error: unknown): PublishErrorView {
  if (error instanceof ApiError && error.code) {
    if (error.code === 'PUBLICATION_METADATA_TOO_LONG') {
      const name = error.field?.name;
      if (name && isLimitedField(name)) {
        return {
          message: tooLong(name, error.field?.maxLength),
          field: name,
        };
      }
      return { message: '입력한 내용이 너무 깁니다. 길이를 줄여 주세요.' };
    }
    const message = PUBLISH_MESSAGES[error.code];
    if (message) return { message, field: FIELD_BY_CODE[error.code] };
  }
  return { message: describeWorkflowError(error) };
}

/** The notice shown above the page after a publish or withdraw succeeded. */
export function publicationNotice(
  result: Pick<PublicationResult, 'publicationStatus'>,
  versionLabel: string,
): string {
  return result.publicationStatus === 'published'
    ? `${versionLabel}을(를) 공개했습니다.`
    : `${versionLabel}의 공개를 철회했습니다.`;
}
