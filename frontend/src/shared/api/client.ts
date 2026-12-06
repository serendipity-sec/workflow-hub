/**
 * Failed API response. Only the status, the machine-readable `code` and the
 * `requestId` are kept; the response body itself is never exposed to the UI.
 */
export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code?: string,
    public readonly requestId?: string,
    /** Only set by `409 LATEST_VERSION_CHANGED`: the version that is newest now. */
    public readonly latestVersion?: LatestVersion,
    /** Only set by `422 PUBLICATION_METADATA_TOO_LONG`: the field and its limit. */
    public readonly field?: { name: string; maxLength?: number },
  ) {
    super(`API request failed (${status})`);
    this.name = 'ApiError';
  }
}

export type LatestVersion = { versionId: string; versionLabel: string };

const FIELD_NAME_PATTERN = /^[A-Za-z][A-Za-z0-9]{0,63}$/;

function readField(
  details: unknown,
): { name: string; maxLength?: number } | undefined {
  if (typeof details !== 'object' || details === null) return undefined;
  const { field, maxLength } = details as Record<string, unknown>;
  if (typeof field !== 'string' || !FIELD_NAME_PATTERN.test(field)) {
    return undefined;
  }
  return Number.isInteger(maxLength) && (maxLength as number) > 0
    ? { name: field, maxLength: maxLength as number }
    : { name: field };
}

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VERSION_LABEL_PATTERN = /^v\d{1,6}(\.\d{1,6})?$/;
const ERROR_CODE_PATTERN = /^[A-Z][A-Z0-9_]{1,63}$/;
const REQUEST_ID_PATTERN = /^[\w-]{1,100}$/;

function readLatestVersion(details: unknown): LatestVersion | undefined {
  if (typeof details !== 'object' || details === null) return undefined;
  const latest = (details as Record<string, unknown>).latestVersion;
  if (typeof latest !== 'object' || latest === null) return undefined;
  const { versionId, versionLabel } = latest as Record<string, unknown>;
  return typeof versionId === 'string' &&
    UUID_PATTERN.test(versionId) &&
    typeof versionLabel === 'string' &&
    VERSION_LABEL_PATTERN.test(versionLabel)
    ? { versionId, versionLabel }
    : undefined;
}

/** Reads `{ code, requestId }` from an error body; malformed bodies yield nothing. */
async function readErrorDetails(response: Response): Promise<{
  code?: string;
  requestId?: string;
  latestVersion?: LatestVersion;
  field?: { name: string; maxLength?: number };
}> {
  try {
    const body: unknown = JSON.parse(await response.text());
    if (typeof body !== 'object' || body === null) return {};
    const { code, requestId, details } = body as Record<string, unknown>;
    return {
      latestVersion: readLatestVersion(details),
      field: readField(details),
      code:
        typeof code === 'string' && ERROR_CODE_PATTERN.test(code)
          ? code
          : undefined,
      requestId:
        typeof requestId === 'string' && REQUEST_ID_PATTERN.test(requestId)
          ? requestId
          : undefined,
    };
  } catch {
    return {};
  }
}

/** Throws the `ApiError` for a response that was not successful. */
async function refuse(response: Response): Promise<never> {
  const { code, requestId, latestVersion, field } =
    await readErrorDetails(response);
  throw new ApiError(response.status, code, requestId, latestVersion, field);
}

/**
 * For the public pages, which anyone may open. It sends no token, so a signed-in
 * user whose token expired still gets the page, and a token never leaves for a
 * call that does not need it. Only same-origin `/api/` paths are allowed.
 */
export function createPublicApiClient(fetcher: typeof fetch = fetch) {
  return async (path: string, init: RequestInit = {}): Promise<Response> => {
    if (!path.startsWith('/api/') || path.includes('\\')) {
      throw new Error('Only same-origin /api/ paths are allowed');
    }
    const headers = new Headers(init.headers);
    headers.delete('Authorization');
    const response = await fetcher(path, {
      ...init,
      headers,
      credentials: 'omit',
      redirect: 'error',
      cache: 'no-store',
    });
    if (!response.ok) return refuse(response);
    return response;
  };
}

export function createApiClient(
  getAccessToken: () => Promise<string | null>,
  fetcher: typeof fetch = fetch,
) {
  return async (path: string, init: RequestInit = {}): Promise<Response> => {
    // Keep bearer tokens on our API origin and prohibit redirect forwarding.
    if (!path.startsWith('/api/') || path.includes('\\')) {
      throw new Error('Only same-origin /api/ paths are allowed');
    }
    const token = await getAccessToken();
    if (!token) throw new ApiError(401);
    const headers = new Headers(init.headers);
    headers.set('Authorization', `Bearer ${token}`);
    const response = await fetcher(path, {
      ...init,
      headers,
      credentials: 'omit',
      redirect: 'error',
      cache: 'no-store',
    });
    // No independent refresh/retry loop: Supabase owns token refresh.
    if (!response.ok) return refuse(response);
    return response;
  };
}
