import { describe, expect, it } from 'vitest';
import { noticeOnPanelBusy, showAfterReload } from './pageNotice';

describe('showAfterReload', () => {
  it('shows the notice only after the reload has been applied', async () => {
    const steps: string[] = [];
    let finishReload: () => void = () => {};
    const reload = () =>
      new Promise<boolean>((resolve) => {
        steps.push('reload started');
        finishReload = () => {
          steps.push('reload applied');
          resolve(true);
        };
      });

    const done = showAfterReload(reload, () => steps.push('notice shown'));
    await Promise.resolve();
    expect(steps).toEqual(['reload started']);

    finishReload();
    await done;
    expect(steps).toEqual(['reload started', 'reload applied', 'notice shown']);
  });

  it('does not show the notice when the reload fails or is dropped', async () => {
    let shown = false;
    await showAfterReload(
      () => Promise.resolve(false),
      () => {
        shown = true;
      },
    );
    expect(shown).toBe(false);
  });
});

describe('noticeOnPanelBusy', () => {
  it('clears the previous notice when a comparison or registration starts', () => {
    expect(noticeOnPanelBusy('v1을(를) 삭제했습니다.', true)).toBe('');
  });

  it('keeps the notice set during a registration once it finishes', () => {
    // The registration sets this while the panel is busy; finishing keeps it.
    const registered = 'v1.2을(를) 새 버전으로 등록했습니다.';
    expect(noticeOnPanelBusy(registered, false)).toBe(registered);
  });
});
