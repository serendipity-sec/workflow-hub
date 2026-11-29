import { mockScanApi } from './mock/mockScanApi';
import { scanApi as realScanApi } from './scanApi';
import type { ScanApi } from './types';

/**
 * The one place that chooses between the real API and the development mock.
 * The mock is used only by a dev server started with `VITE_SCAN_API_MOCK=true`;
 * `import.meta.env.DEV` is false in a production build, so the mock never runs
 * there. After the real API is connected, remove the mock and this branch.
 */
export const isScanApiMock =
  import.meta.env.DEV && import.meta.env.VITE_SCAN_API_MOCK === 'true';

export const scanApi: ScanApi = isScanApiMock ? mockScanApi : realScanApi;
