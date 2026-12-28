import { AnimatePresence, motion } from 'framer-motion';
import { useEffect, useRef } from 'react';
import { AlertCircle, AlertTriangle, CheckCircle2, X } from 'lucide-react';
import styles from './Toast.module.css';

interface ToastProps {
  message: string | null;
  type?: 'error' | 'success' | 'warning';
  onDismiss: () => void;
  /** Otomatik kapanma süresi (ms). 0 = manuel kapatma */
  duration?: number;
  floating?: boolean;
}

const ICONS = {
  error: AlertTriangle,
  success: CheckCircle2,
  warning: AlertCircle,
};

/** Hata ve bilgi bildirimi bileşeni. */
export function Toast({
  message,
  type = 'error',
  onDismiss,
  duration = 5000,
  floating = false,
}: ToastProps) {
  const onDismissRef = useRef(onDismiss);
  onDismissRef.current = onDismiss;

  useEffect(() => {
    if (!message || duration === 0) return;

    const timer = setTimeout(() => {
      onDismissRef.current();
    }, duration);
    return () => clearTimeout(timer);
  }, [message, duration]);

  const Icon = ICONS[type];

  const content = (
    <AnimatePresence>
      {message && (
        <motion.div
          className={`${styles.toast} ${styles[`toast--${type}`]}`}
          role="alert"
          aria-live="assertive"
          id="toast-notification"
          initial={{ opacity: 0, y: 16, scale: 0.95 }}
          animate={{ opacity: 1, y: 0, scale: 1 }}
          exit={{ opacity: 0, y: 8, scale: 0.95 }}
          transition={{ duration: 0.2, ease: 'easeOut' }}
        >
          <span className={styles.icon} aria-hidden="true">
            <Icon size={16} />
          </span>
          <span className={styles.message}>{message}</span>
          <button
            type="button"
            className={styles.closeBtn}
            onClick={onDismiss}
            aria-label="Close notification"
          >
            <X size={14} />
          </button>
        </motion.div>
      )}
    </AnimatePresence>
  );

  if (floating) {
    return <div className={styles.floatingOverlay}>{content}</div>;
  }
  return content;
}
