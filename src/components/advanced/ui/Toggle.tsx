import { motion } from 'framer-motion';
import styles from '../../../views/AdvancedView.module.css';

interface ToggleProps {
  checked: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
  ariaLabel?: string;
}

export function Toggle({ checked, onChange, disabled = false, ariaLabel }: ToggleProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled}
      className={`${styles.toggle} ${checked ? styles.toggleActive : ''}`}
      onClick={() => { if (!disabled) onChange(!checked); }}
      style={disabled ? { cursor: 'not-allowed', opacity: 0.45 } : undefined}
    >
      <motion.span
        className={styles.toggleKnob}
        layout
        transition={{ type: 'spring', stiffness: 500, damping: 30 }}
      />
    </button>
  );
}
