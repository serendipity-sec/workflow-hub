import { describe, expect, it } from 'vitest';
import { ApiError } from '../../../shared/api/client';
import { createRequestKeyHolder, outcomeUnknown } from './requestKey';

function counter() {
  let n = 0;
  return () => `key-${++n}`;
}

describe('createRequestKeyHolder', () => {
  it('returns the same key for a retry until it is released', () => {
    const holder = createRequestKeyHolder(counter());
    const first = holder.current();
    expect(holder.current()).toBe(first);
    expect(holder.current()).toBe(first);
  });

  it('issues a new key for the next request after release', () => {
    const holder = createRequestKeyHolder(counter());
    const first = holder.current();
    holder.release();
    expect(holder.current()).not.toBe(first);
  });
});

describe('outcomeUnknown', () => {
  it('keeps the key after a network failure or a server error', () => {
    expect(outcomeUnknown(new TypeError('Failed to fetch'))).toBe(true);
    expect(outcomeUnknown(new ApiError(503, 'SCAN_DISPATCH_UNAVAILABLE'))).toBe(
      true,
    );
    expect(outcomeUnknown(new ApiError(500))).toBe(true);
  });

  it('ends the key after a definite answer', () => {
    expect(outcomeUnknown(new ApiError(409, 'SCAN_ALREADY_IN_PROGRESS'))).toBe(
      false,
    );
    expect(outcomeUnknown(new ApiError(422, 'SCAN_FILE_TOO_LARGE'))).toBe(
      false,
    );
    expect(
      outcomeUnknown(new ApiError(404, 'WORKFLOW_VERSION_NOT_FOUND')),
    ).toBe(false);
  });
});
