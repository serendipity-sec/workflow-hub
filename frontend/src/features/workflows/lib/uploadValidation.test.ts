import { describe, expect, it } from 'vitest';
import {
  MAX_TITLE_LENGTH,
  MAX_UPLOAD_BYTES,
  defaultTitleFromFileName,
  validateTitle,
  validateUploadFile,
} from './uploadValidation';

describe('validateUploadFile', () => {
  it('asks for a file when none is chosen', () => {
    expect(validateUploadFile(null)).toMatch(/선택/);
  });

  it('accepts a normal JSON file, regardless of extension case', () => {
    expect(validateUploadFile({ name: 'flow.json', size: 1200 })).toBeNull();
    expect(validateUploadFile({ name: 'FLOW.JSON', size: 1200 })).toBeNull();
  });

  it('rejects other extensions', () => {
    expect(validateUploadFile({ name: 'flow.txt', size: 10 })).toMatch(/json/);
    expect(validateUploadFile({ name: 'flow.json.zip', size: 10 })).toMatch(
      /json/,
    );
  });

  it('rejects empty files', () => {
    expect(validateUploadFile({ name: 'flow.json', size: 0 })).toMatch(/비어/);
  });

  it('allows exactly the limit and rejects one byte above it', () => {
    expect(
      validateUploadFile({ name: 'a.json', size: MAX_UPLOAD_BYTES }),
    ).toBeNull();
    expect(
      validateUploadFile({ name: 'a.json', size: MAX_UPLOAD_BYTES + 1 }),
    ).toMatch(/5 MiB/);
  });
});

describe('validateTitle', () => {
  it('allows an empty title because the file name is used instead', () => {
    expect(validateTitle('')).toBeNull();
  });

  it('rejects titles over the maximum length', () => {
    expect(validateTitle('a'.repeat(MAX_TITLE_LENGTH))).toBeNull();
    expect(validateTitle('a'.repeat(MAX_TITLE_LENGTH + 1))).toMatch(/200/);
  });

  it('counts code points like the server, so emoji count once', () => {
    expect(validateTitle('😀'.repeat(MAX_TITLE_LENGTH))).toBeNull();
    expect(validateTitle('😀'.repeat(MAX_TITLE_LENGTH + 1))).toMatch(/200/);
  });
});

describe('defaultTitleFromFileName', () => {
  it('drops the .json extension', () => {
    expect(defaultTitleFromFileName('daily-report.json')).toBe('daily-report');
    expect(defaultTitleFromFileName('Daily Report.JSON')).toBe('Daily Report');
  });

  it('keeps dots that are part of the name', () => {
    expect(defaultTitleFromFileName('report.v2.json')).toBe('report.v2');
  });

  it('cuts a long name to the maximum length by code points', () => {
    const long = defaultTitleFromFileName(`${'😀'.repeat(300)}.json`);
    expect(Array.from(long)).toHaveLength(MAX_TITLE_LENGTH);
    expect(validateTitle(long)).toBeNull();
  });

  it('is empty when only the extension is left', () => {
    expect(defaultTitleFromFileName('.json')).toBe('');
  });
});

describe('defaultTitleFromFileName cut', () => {
  it('does not end on a space left by the cut', () => {
    const name = `${'a'.repeat(MAX_TITLE_LENGTH - 1)} b.json`;
    expect(defaultTitleFromFileName(name)).toBe(
      'a'.repeat(MAX_TITLE_LENGTH - 1),
    );
  });
});
