/**
 * The page notice while the registration panel works: starting a comparison or
 * registration clears the previous notice, and finishing keeps whatever was set
 * meanwhile (e.g. "v1.1을(를) 새 버전으로 등록했습니다.").
 */
export function noticeOnPanelBusy(notice: string, busy: boolean): string {
  return busy ? '' : notice;
}

/**
 * Shows a notice only once the page reload has been applied, so a message such
 * as "v1.1을(를) 새 버전으로 등록했습니다." never sits next to the old latest version.
 * `reload` must not reject (useRequest's refresh resolves on failure too).
 */
export async function showAfterReload(
  reload: () => Promise<void>,
  show: () => void,
): Promise<void> {
  await reload();
  show();
}
