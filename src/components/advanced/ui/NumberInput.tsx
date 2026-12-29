import { useEffect, useState } from 'react';
import { Minus, Plus } from 'lucide-react';
import styles from '../../../views/AdvancedView.module.css';

interface NumberInputProps {
  value: number;
  min?: number;
  max?: number;
  onChange: (v: number) => void;
  disabled?: boolean;
  ariaLabel?: string;
}

export function NumberInput({
  value,
  min = 1,
  max = 9999,
  onChange,
  disabled = false,
  ariaLabel,
}: NumberInputProps) {
  const [draft, setDraft] = useState(String(value));

  useEffect(() => {
    setDraft(String(value));
  }, [value]);

  const commit = (raw: string) => {
    const parsed = parseInt(raw, 10);
    if (!Number.isFinite(parsed)) {
      setDraft(String(value));
      return;
    }
    const clamped = Math.min(max, Math.max(min, parsed));
    setDraft(String(clamped));
    if (clamped !== value) {
      onChange(clamped);
    }
  };

  const atMin = value <= min;
  const atMax = value >= max;

  return (
    <div className={styles.numInputContainer} aria-disabled={disabled} style={disabled ? { opacity: 0.45 } : undefined}>
      <button
        type="button"
        disabled={disabled}
        aria-disabled={disabled || atMin}
        className={styles.numBtn}
        aria-label={ariaLabel ? `${ariaLabel} -1` : 'Decrease'}
        onClick={() => {
          if (!disabled && value > min) onChange(Math.max(min, value - 1));
        }}
      >
        <Minus size={14} aria-hidden="true" />
      </button>
      <input
        type="number"
        className={styles.numValue}
        value={draft}
        min={min}
        max={max}
        disabled={disabled}
        aria-label={ariaLabel}
        onChange={(e) => {
          const raw = e.target.value;
          setDraft(raw);
          if (/^-?\d+$/.test(raw.trim())) {
            const parsed = Number(raw.trim());
            if (Number.isInteger(parsed) && parsed >= min && parsed <= max && parsed !== value) {
              onChange(parsed);
            }
          }
        }}
        onBlur={() => commit(draft)}
        onKeyDown={(e) => {
          if (e.key === 'Enter') {
            commit(draft);
          }
        }}
      />
      <button
        type="button"
        disabled={disabled}
        aria-disabled={disabled || atMax}
        className={styles.numBtn}
        aria-label={ariaLabel ? `${ariaLabel} +1` : 'Increase'}
        onClick={() => {
          if (!disabled && value < max) onChange(Math.min(max, value + 1));
        }}
      >
        <Plus size={14} aria-hidden="true" />
      </button>
    </div>
  );
}
