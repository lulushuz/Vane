import { useState, useEffect, useRef } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { invoke } from '@tauri-apps/api/core';
import { ArrowUpCircle, X, Loader2 } from 'lucide-react';
import { useEngineStore } from '../store/engineStore';
import { translations } from '../utils/translations';
import styles from './UpdateBanner.module.css';

interface UpdateInfo {
  version: string;
  body: string | null;
  downloadUrl: string;
}

/// Checks for updates 5 seconds after mount to avoid blocking initial render.
/// Shows a dismissible banner if a new version is available.
/// Uses session-level dismissal — reappears on next app launch.
export function UpdateBanner() {
  const language = useEngineStore((s) => s.language);
  const t = translations[language];
  const [update, setUpdate] = useState<UpdateInfo | null>(null);
  const [dismissed, setDismissed] = useState(false);
  const [isInstalling, setIsInstalling] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const mountedRef = useRef(true);
  const installingRef = useRef(false);

  useEffect(() => {
    mountedRef.current = true;
    const timer = setTimeout(async () => {
      try {
        const result = await invoke<UpdateInfo | null>('check_for_updates');
        if (mountedRef.current && result) {
          setUpdate(result);
        }
      } catch (e) {
        // Update check failure is non-fatal — silently ignored.
        console.debug('Update check skipped:', e);
      }
    }, 5000);

    return () => {
      mountedRef.current = false;
      clearTimeout(timer);
    };
  }, []);

  const handleInstall = async () => {
    if (!update || installingRef.current) return;
    installingRef.current = true;
    setIsInstalling(true);
    setError(null);

    try {
      await invoke('install_update');
      // install_update triggers app.restart() — this line won't be reached.
    } catch (e) {
      if (mountedRef.current) {
        setError(String(e));
        setIsInstalling(false);
      }
    } finally {
      installingRef.current = false;
    }
  };

  return (
    <AnimatePresence>
      {!dismissed && update && (
        <motion.div
          key="update-banner"
          className={styles.banner}
          initial={{ opacity: 0, y: -10 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -10 }}
          transition={{ duration: 0.25 }}
        >
          <div className={styles.left}>
            <ArrowUpCircle size={15} className={styles.icon} />
            <span className={styles.text}>
              <strong>v{update.version}</strong> {t.updateReady}
            </span>
          </div>

          <div className={styles.actions}>
            {error && <span className={styles.error}>{error}</span>}

            <button
              type="button"
              className={styles.installBtn}
              onClick={() => void handleInstall()}
              disabled={isInstalling}
            >
              {isInstalling ? (
                <Loader2 size={12} className={styles.spinner} />
              ) : (
                t.update
              )}
            </button>

            <button
              type="button"
              className={styles.dismissBtn}
              onClick={() => setDismissed(true)}
              disabled={isInstalling}
              title={t.close}
              aria-label={t.close}
            >
              <X size={12} />
            </button>
          </div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
