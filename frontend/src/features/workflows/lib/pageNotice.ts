/**
 * The page notice while the registration panel works: starting a comparison or
 * registration clears the previous notice, and finishing keeps whatever was set
 * meanwhile (e.g. "v2을(를) 새 버전으로 등록했습니다.").
 */
export function noticeOnPanelBusy(notice: string, busy: boolean): string {
  return busy ? '' : notice;
}

/**
 * Shows a notice only once the page reload succeeded and applied fresh data,
 * so a message such as "v2을(를) 새 버전으로 등록했습니다." never sits next to
 * the old latest version or lingers after a failed reload.
 * `reload` must not reject (useRequest's refresh resolves false on failure).
 */
export async function showAfterReload(
  reload: () => Promise<boolean>,
  show: () => void,
): Promise<void> {
  if (await reload()) show();
}
