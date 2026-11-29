import { ApiError } from '../../../shared/api/client';

/**
 * Holds the `Idempotency-Key` of the scan request in flight. A retry after an
 * unknown outcome must reuse the same key so the server returns the same scan
 * instead of starting another; once the server answered, the next request gets a
 * new key.
 */
export function createRequestKeyHolder(generate: () => string) {
  let key: string | null = null;
  return {
    /** The key to send: the one still pending, or a new one. */
    current(): string {
      key ??= generate();
      return key;
    },
    release(): void {
      key = null;
    },
  };
}

/**
 * Whether a failed request may have reached the server without us learning the
 * result: a network failure or a 5xx. Only then the key is kept for the retry.
 * A definite answer (2xx, or a 4xx such as 409) ends that request's key.
 */
export function outcomeUnknown(error: unknown): boolean {
  return !(error instanceof ApiError) || error.status >= 500;
}
