import { useCallback, useState, useEffect, useRef } from 'react';
import { motion, Variants } from 'framer-motion';
import { invoke } from '@tauri-apps/api/core';
import { getCurrentWebviewWindow } from '@tauri-apps/api/webviewWindow';
import { Settings, AlertCircle, GitBranch, X } from 'lucide-react';
import { getVersion } from '@tauri-apps/api/app';
import { useShallow } from 'zustand/react/shallow';
import { useEngineStore } from '../store/engineStore';
import { UpdateBanner } from '../components/UpdateBanner';
import { EngineHealthBadge } from '../components/EngineHealthBadge';
import { Toast } from '../components/Toast/Toast';
import type { ArtifactIntegrityStatusDto } from '../types/ipc';
import { translations } from '../utils/translations';
import styles from './WidgetView.module.css';
import logoUrl from '../assets/logo.png';

export function WidgetView() {
  const {
    status,
    startEngine,
    stopEngine,
    language,
  } = useEngineStore(
    useShallow((s) => ({
      status: s.status,
      startEngine: s.startEngine,
      stopEngine: s.stopEngine,
      language: s.language,
    })),
  );
  const t = translations[language];

  const [isActionLoading, setIsActionLoading] = useState(false);
  const isRunning = status.variant === 'ready' || status.variant === 'running';
  const isRecovering = status.variant === 'recovering';
  const isStarting = status.variant === 'starting' || status.variant === 'waitingForReadiness' || isRecovering;
  const isError = status.variant === 'error';

  const [isStopping, setIsStopping] = useState(false);
  const isConnecting = isStarting || (isActionLoading && !isRunning && !isStopping);
  const [authError, setAuthError] = useState<string | null>(null);
  const [integrityState, setIntegrityState] = useState<'loading' | 'verified' | 'failed'>('loading');
  const [version, setVersion] = useState<string>('');
  const suppressBlurRef = useRef(false);
  const integrityError = integrityState === 'failed' ? t.integrityFailedError : null;

  useEffect(() => {
    suppressBlurRef.current = isActionLoading || isConnecting || authError !== null;
  }, [isActionLoading, isConnecting, authError]);

  useEffect(() => {
    let active = true;
    getVersion()
      .then((v) => { if (active) setVersion(v); })
      .catch(() => { if (active) setVersion('0.4.0'); });
    invoke<ArtifactIntegrityStatusDto>('get_artifact_integrity_status')
      .then((res) => {
        if (!active) return;
        setIntegrityState(res && res.status === 'verified' ? 'verified' : 'failed');
      })
      .catch((err) => {
        console.warn('Artifact integrity check failed:', err);
        if (active) setIntegrityState('failed');
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (status.variant === 'error' && status.code === 'AUTHORIZATION_FAILED') {
      setAuthError(t.authFailedError);
    } else {
      setAuthError(null);
    }
  }, [status, t.authFailedError]);

  const handleToggle = useCallback(async () => {
    if (isStopping || integrityState !== 'verified') return;
    if (isStarting) {
      setIsStopping(true);
      try {
        await stopEngine();
      } finally {
        setIsStopping(false);
      }
      return;
    }
    if (isActionLoading) return;
    setIsActionLoading(true);
    try {
      if (isRunning) {
        setIsStopping(true);
        await stopEngine();
      } else {
        await startEngine();
      }
    } finally {
      setIsStopping(false);
      setIsActionLoading(false);
    }
  }, [isRunning, isStarting, isStopping, isActionLoading, integrityState, startEngine, stopEngine]);

  const openSettings = async () => {
    try {
      await invoke('open_settings_window');
    } catch (e) {
      console.error('Failed to open settings', e);
    }
  };

  const closeWindow = async () => {
    const windowObj = getCurrentWebviewWindow();
    try {
      await windowObj.close();
    } catch {
      try {
        await windowObj.hide();
      } catch (e) {
        console.error('Failed to close or hide window', e);
      }
    }
  };

  useEffect(() => {
    let hasGainedFocus = false;
    let isGracePeriod = true;
    let disposed = false;

    const timer = setTimeout(() => {
      isGracePeriod = false;
    }, 2000);

    const setupFocusListener = async () => {
      try {
        const windowObj = getCurrentWebviewWindow();
        hasGainedFocus = await windowObj.isFocused().catch(() => false);
        const unlisten = await windowObj.onFocusChanged(({ payload: focused }) => {
          if (focused) {
            hasGainedFocus = true;
          } else if (!isGracePeriod && hasGainedFocus && !suppressBlurRef.current) {
            windowObj.close().catch(() => {
              windowObj.hide().catch((err) => console.error('Failed to close or hide window on blur:', err));
            });
          }
        });
        if (disposed) {
          unlisten();
          return null;
        }
        return unlisten;
      } catch (err) {
        console.error('Failed to register focus listener:', err);
        return null;
      }
    };

    const unlistenPromise = setupFocusListener();

    return () => {
      disposed = true;
      clearTimeout(timer);
      unlistenPromise
        .then((unlisten) => {
          if (unlisten) unlisten();
        })
        .catch(() => {});
    };
  }, []);

  const openGithub = () => {
    invoke('open_url', { url: 'https://github.com/lulushuz/Vane' }).catch((err) => {
      console.error('Failed to open GitHub URL:', err);
    });
  };

  const pathVariants: Variants = {
    off: { opacity: 1, pathLength: 1, scale: 1 },
    starting: { opacity: [1, 1, 1], transition: { repeat: Infinity, duration: 1.5 } },
    on: { opacity: 1, scale: 1, transition: { duration: 0.5 } }
  };
  const wave1Variants: Variants = {
    off: { opacity: 0.6, scale: 1 },
    starting: { opacity: [0, 0.5, 0], scale: [0.8, 1, 0.8], transition: { repeat: Infinity, duration: 1.2 } },
    on: { opacity: 0.7, scale: 1, transition: { duration: 0.5 } }
  };
  const wave2Variants: Variants = {
    off: { opacity: 0.3, scale: 1 },
    starting: { opacity: [0, 0.3, 0], scale: [0.9, 1, 0.9], transition: { repeat: Infinity, duration: 1.2, delay: 0.2 } },
    on: { opacity: 0.3, scale: 1, transition: { duration: 0.5 } }
  };

  const animState = isRunning ? 'on' : isConnecting ? 'starting' : 'off';
  const iconColor = isRunning ? '#5c7cfa' : isConnecting ? '#f59e0b' : '#ef4444';

  return (
    <div className={styles.container}>
      {/* ─── Header ─── */}
      <header className={styles.header}>
        <div className={styles.headerLeft}>
          <img src={logoUrl} alt="Vane Logo" className={styles.brandIcon} width={30} height={30} />
          <div className={styles.brandTexts}>
            <span className={styles.brandName}>Vane</span>
            <span className={styles.alphaBadge}>v{version}</span>
          </div>
        </div>

        <div className={styles.headerRight}>
          <button
            type="button"
            className={styles.iconBtn}
            onClick={openGithub}
            title="GitHub"
            aria-label="GitHub"
          >
            <GitBranch size={14} />
          </button>
          <button
            type="button"
            className={styles.iconBtn}
            onClick={() => void openSettings()}
            title={t.advancedSettings}
            aria-label={t.advancedSettings}
          >
            <Settings size={14} />
          </button>
          <button
            type="button"
            className={`${styles.iconBtn} ${styles.closeBtn}`}
            onClick={() => void closeWindow()}
            title={t.close}
            aria-label={t.close}
          >
            <X size={14} />
          </button>
        </div>
      </header>

      {/* ─── Update Banner ─── */}
      <UpdateBanner />

      {/* ─── Body ─── */}
      <div className={styles.content}>
        <button
          type="button"
          className={`${styles.mainToggleBtn} ${isRunning ? styles.on : isConnecting ? styles.starting : styles.off}`}
          onClick={() => void handleToggle()}
          disabled={isStopping || (isActionLoading && !isStarting) || integrityState !== 'verified'}
          aria-label={t.toggleEngineAriaLabel}
          aria-pressed={isRunning}
          data-tauri-drag-region="false"
        >
          <motion.svg
            width="100"
            height="100"
            viewBox="0 0 24 24"
            fill="none"
            stroke={iconColor}
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
            className={styles.centerIcon}
            animate={animState}
          >
            <motion.path d="M12 11a1 1 0 1 0 0-2 1 1 0 0 0 0 2z" variants={pathVariants} />
            <motion.path d="M12 11v8" variants={pathVariants} />
            <motion.path d="M9 19h6" variants={pathVariants} />
            <motion.path d="M15.5 6.5a5 5 0 0 1 0 7" variants={wave1Variants} />
            <motion.path d="M8.5 13.5a5 5 0 0 1 0-7" variants={wave1Variants} />
            <motion.path d="M18.5 3.5a9 9 0 0 1 0 13" variants={wave2Variants} />
            <motion.path d="M5.5 16.5a9 9 0 0 1 0-13" variants={wave2Variants} />
          </motion.svg>
        </button>

        {integrityError ? (
          <div className={styles.errorBox}>
            <AlertCircle size={14} />
            <span title={integrityError}>{integrityError}</span>
          </div>
        ) : isError && status.variant === 'error' && (
          <div className={styles.errorBox}>
            <AlertCircle size={14} />
            <span title={status.message}>
              {status.message.length > 52
                ? `${status.message.slice(0, 52)}…`
                : status.message}
            </span>
          </div>
        )}

        <div className={`${styles.statusText} ${isRunning ? styles.textOn : isError ? styles.textError : styles.textOff}`}>
          {isRecovering && status.variant === 'recovering'
            ? t.statusRecovering
                .replace('{attempt}', String(status.attempt))
                .replace('{max}', String(status.maxAttempts))
            : isConnecting
              ? t.statusConnecting
              : isRunning
                ? t.statusConnected
                : isError
                  ? t.statusError
                  : t.statusDisconnected}
        </div>

        <EngineHealthBadge />
      </div>

      {/* ─── Toast Container (Toast always mounted so AnimatePresence exit runs) ─── */}
      <div className={styles.toastContainer}>
        <Toast message={authError} type="warning" onDismiss={() => setAuthError(null)} />
      </div>
    </div>
  );
}
