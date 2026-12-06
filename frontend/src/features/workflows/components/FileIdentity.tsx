import { useEffect, useState } from 'react';
import {
  canCopy,
  copyText,
  describeFileIdentity,
} from '../lib/fileIdentityView';
import '../workflows.css';

type Copy = { state: 'idle' | 'copied' | 'failed'; at: number };
const IDLE: Copy = { state: 'idle', at: 0 };

/** Copy state shared by the full identity line and the compact copy button. */
function useHashCopy() {
  const [copy, setCopy] = useState<Copy>(IDLE);
  // Once the browser refused a copy (permission, no focus), the full value stays
  // on screen to select by hand. Unlike `copy`, the timer never resets this.
  const [refused, setRefused] = useState(false);

  // The confirmation is shown briefly. A new copy restarts the timer (`at`).
  useEffect(() => {
    if (copy.state === 'idle') return;
    const timer = window.setTimeout(() => setCopy(IDLE), 2000);
    return () => window.clearTimeout(timer);
  }, [copy]);

  const clipboard =
    typeof navigator === 'undefined' ? undefined : navigator.clipboard;

  async function copyHash(value: string) {
    // Clear first so the live region changes and a repeated copy is announced again.
    setCopy(IDLE);
    const result = await copyText(clipboard, value);
    if (result === 'failed') setRefused(true);
    setCopy({ state: result, at: Date.now() });
  }

  return { copy, clipboard, copyHash, refused };
}

function copyLabel(state: Copy['state']): string {
  return state === 'copied'
    ? '복사함'
    : state === 'failed'
      ? '복사 실패'
      : '복사';
}

function copyStatus(state: Copy['state'], name: string): string {
  return state === 'copied'
    ? `${name}의 SHA-256을 복사했습니다.`
    : state === 'failed'
      ? '복사하지 못했습니다. 브라우저의 클립보드 권한을 확인해 주세요.'
      : '';
}

/**
 * The server-recorded SHA-256 and size of one version's original file, so the
 * owner can check a downloaded file against it. The full hash can be copied.
 * `name` tells the copy buttons apart, e.g. "v2" or "최신 버전 v3".
 */
export function FileIdentity({
  name,
  sha256,
  sizeBytes,
}: {
  name: string;
  sha256: string | null;
  sizeBytes: number | null;
}) {
  const identity = describeFileIdentity({ sha256, sizeBytes });
  const { copy, clipboard, copyHash, refused } = useHashCopy();

  if (!identity.known) {
    return (
      <span className="file-identity muted">
        파일 해시·크기 미확인(기록 전에 등록된 버전)
      </span>
    );
  }

  return (
    <span className="file-identity">
      <span className="muted">SHA-256</span>
      {canCopy(clipboard) ? (
        <>
          <code title={identity.sha256}>{identity.shortHash}</code>
          <span className="muted">· {identity.size}</span>
          <button
            type="button"
            className="file-identity-copy"
            aria-label={`${name} 전체 SHA-256 복사`}
            onClick={() => void copyHash(identity.sha256)}
          >
            {copyLabel(copy.state)}
          </button>
          <span className="file-identity-status" aria-live="polite">
            {copyStatus(copy.state, name)}
          </span>
          {/* The browser refused to copy, so the whole value is shown to select by hand. */}
          {refused && (
            <code className="file-identity-full">{identity.sha256}</code>
          )}
        </>
      ) : (
        <>
          {/* No clipboard here (e.g. plain http), so show the whole value to select by hand. */}
          <code className="file-identity-full">{identity.sha256}</code>
          <span className="muted">· {identity.size}</span>
        </>
      )}
    </span>
  );
}

/**
 * Copies the full SHA-256 of one version, for a table row that has no room for
 * the value. Without a clipboard (e.g. plain http) the full value is shown to
 * select by hand, as in FileIdentity, so the file can still be checked.
 */
export function HashCopyButton({
  name,
  sha256,
}: {
  name: string;
  sha256: string | null;
}) {
  const { copy, clipboard, copyHash, refused } = useHashCopy();
  if (!sha256) {
    return (
      <span
        className="muted hash-unknown"
        title="파일 해시가 기록되기 전에 등록된 버전입니다."
      >
        해시 미확인
      </span>
    );
  }
  if (!canCopy(clipboard)) {
    return <code className="hash-full">{sha256}</code>;
  }
  return (
    <>
      <button
        type="button"
        className="file-identity-copy"
        aria-label={`${name} 전체 SHA-256 복사`}
        onClick={() => void copyHash(sha256)}
      >
        SHA-256 {copyLabel(copy.state)}
      </button>
      <span className="file-identity-status" aria-live="polite">
        {copyStatus(copy.state, name)}
      </span>
      {/* The browser refused to copy: keep the full value to select by hand. */}
      {refused && <code className="hash-full">{sha256}</code>}
    </>
  );
}
