import './ui.css';

/**
 * An on/off switch for a setting that applies at once. It is a native checkbox
 * with `role="switch"`, so the keyboard (Space) and screen readers work.
 */
export function Switch({
  label,
  ariaLabel,
  checked,
  disabled = false,
  onChange,
}: {
  label: string;
  /** Read aloud instead of `label` when the same label repeats on a page; it must contain `label`. */
  ariaLabel?: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (next: boolean) => void;
}) {
  return (
    <label className="switch">
      <input
        type="checkbox"
        role="switch"
        className="switch-input"
        aria-label={ariaLabel}
        checked={checked}
        disabled={disabled}
        onChange={() => onChange(!checked)}
      />
      <span className="switch-track" aria-hidden="true" />
      <span className="switch-label">{label}</span>
    </label>
  );
}
