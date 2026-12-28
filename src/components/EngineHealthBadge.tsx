import { useState, useEffect, useRef } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { AlertTriangle, XCircle } from 'lucide-react';
import { useShallow } from 'zustand/react/shallow';
import { useEngineStore } from '../store/engineStore';
import { translations } from '../utils/translations';
import styles from './EngineHealthBadge.module.css';

interface HealthStatus {
  healthy: boolean;
  latencyMs: number;
  checkedAt: string;
  target: string;
}

/** How often to ping the health check (ms). 60s to avoid suspicious traffic patterns. */
const HEALTH_CHECK_INTERVAL_MS = 60_000;
/** Cooldown between manual checks (ms) to prevent spamming the backend. */
const MANUAL_CHECK_COOLDOWN_MS = 5_000;

/**
 * Displays a live connectivity status badge when the engine is running.
 *
 * Design decisions:
 * - Only polls while engine status is 'running' — zero overhead when stopped.
 * - Uses `setInterval` rather than Rust events to keep backend clean.
 * - Checks user-defined targets (max 3).
 */
export function EngineHealthBadge() {
  const {
    status,
    presets,
    activePresetId,
    healthCheckTargets,
    bypassMode,
    whitelistDomains,
    language,
  } = useEngineStore(
    useShallow((s) => ({
      status: s.status,
      presets: s.presets,
      activePresetId: s.activePresetId,
      healthCheckTargets: s.healthCheckTargets,
      bypassMode: s.bypassMode,
      whitelistDomains: s.whitelistDomains,
      language: s.language,
    })),
  );
  const t = translations[language];
  const isRunning = status.variant === 'ready' || status.variant === 'running';
  const activePreset = presets.find((p) => p.id === activePresetId);
  const presetLabel = activePreset?.label ?? activePresetId ?? (language === 'tr' ? 'Varsayılan' : 'Default');
  const whitelistKey = whitelistDomains.join(',');

  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [isChecking, setIsChecking] = useState(false);
  const intervalRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const retryTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const hasRetriedRef = useRef(false);
  const isCheckingRef = useRef(false);
  const mountedRef = useRef(true);
  const requestIdRef = useRef(0);
  const runCheckRef = useRef<(isManual?: boolean) => Promise<void>>(async () => {});

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      requestIdRef.current += 1;
      isCheckingRef.current = false;
      if (retryTimerRef.current) clearTimeout(retryTimerRef.current);
      if (intervalRef.current) clearInterval(intervalRef.current);
    };
  }, []);

  const lastManualCheckTime = useRef<number>(0);

  const runCheck = async (isManual = false) => {
    if (isCheckingRef.current) return;

    const now = Date.now();
    if (isManual && now - lastManualCheckTime.current < MANUAL_CHECK_COOLDOWN_MS) {
      return;
    }

    if (isManual && retryTimerRef.current) {
      clearTimeout(retryTimerRef.current);
      retryTimerRef.current = null;
    }

    const currentId = ++requestIdRef.current;
    isCheckingRef.current = true;
    setIsChecking(true);
    if (isManual) {
      lastManualCheckTime.current = now;
    }

    let targetsToCheck = healthCheckTargets;
    const isDefaultTarget =
      healthCheckTargets.length === 0 ||
      (healthCheckTargets.length === 1 && healthCheckTargets[0] === 'example.com');
    if (bypassMode === 'whitelist' && whitelistDomains.length > 0 && isDefaultTarget) {
      targetsToCheck = whitelistDomains.slice(0, 3);
    }

    try {
      const result = await invoke<HealthStatus>('get_engine_health', {
        targets: targetsToCheck,
      });
      if (!mountedRef.current || requestIdRef.current !== currentId) return;
      setHealth(result);
      if (result.healthy) {
        hasRetriedRef.current = false;
      } else if (!hasRetriedRef.current && !isManual) {
        hasRetriedRef.current = true;
        retryTimerRef.current = setTimeout(() => {
          retryTimerRef.current = null;
          void runCheckRef.current(false);
        }, 3000);
      }
    } catch {
      if (!mountedRef.current || requestIdRef.current !== currentId) return;
      setHealth({
        healthy: false,
        latencyMs: 0,
        checkedAt: '--:--:--',
        target: targetsToCheck.length > 0 ? targetsToCheck.join(', ') : (language === 'tr' ? 'Bilinmiyor' : 'Unknown'),
      });
      if (!hasRetriedRef.current && !isManual) {
        hasRetriedRef.current = true;
        retryTimerRef.current = setTimeout(() => {
          retryTimerRef.current = null;
          void runCheckRef.current(false);
        }, 3000);
      }
    } finally {
      if (requestIdRef.current === currentId) {
        isCheckingRef.current = false;
        if (mountedRef.current) {
          setIsChecking(false);
        }
      }
    }
  };

  runCheckRef.current = runCheck;

  useEffect(() => {
    hasRetriedRef.current = false;
    isCheckingRef.current = false;
    if (retryTimerRef.current) {
      clearTimeout(retryTimerRef.current);
      retryTimerRef.current = null;
    }

    if (!isRunning) {
      requestIdRef.current += 1;
      setHealth(null);
      setIsChecking(false);
      if (intervalRef.current) clearInterval(intervalRef.current);
      return;
    }

    const startTimer = setTimeout(() => {
      void runCheckRef.current(false);
    }, 500);

    intervalRef.current = setInterval(() => {
      void runCheckRef.current(false);
    }, HEALTH_CHECK_INTERVAL_MS);

    return () => {
      requestIdRef.current += 1;
      isCheckingRef.current = false;
      clearTimeout(startTimer);
      if (retryTimerRef.current) {
        clearTimeout(retryTimerRef.current);
        retryTimerRef.current = null;
      }
      if (intervalRef.current) clearInterval(intervalRef.current);
    };
  }, [isRunning, healthCheckTargets, bypassMode, whitelistKey]);

  if (!isRunning) {
    return (
      <div className={`${styles.badge} ${styles.disconnected}`}>
        {presetLabel}
      </div>
    );
  }

  if (!health) {
    return (
      <div className={`${styles.badge} ${styles.disconnected}`}>
        {isChecking ? (
          <>
            {presetLabel} | <span className={styles.spinner} />
          </>
        ) : (
          presetLabel
        )}
      </div>
    );
  }

  const isHighLatency = health.latencyMs > 3000;

  const cls = health.healthy
    ? isHighLatency
      ? `${styles.badge} ${styles.warn}`
      : `${styles.badge} ${styles.healthy}`
    : `${styles.badge} ${styles.error}`;

  return (
    <button
      type="button"
      className={cls}
      title={`${health.target} — ${health.checkedAt}`}
      onClick={() => void runCheck(true)}
      aria-label={t.healthCheckAriaLabel}
    >
      {isChecking ? (
        <>
          {presetLabel} | <span className={styles.spinner} />
        </>
      ) : health.healthy ? (
        isHighLatency ? (
          <>
            {presetLabel} | <AlertTriangle size={11} aria-hidden="true" /> {health.latencyMs}ms
          </>
        ) : (
          `${presetLabel} | ${health.latencyMs}ms`
        )
      ) : (
        <>
          {presetLabel} | <XCircle size={11} aria-hidden="true" /> {t.healthUnreachable}
        </>
      )}
    </button>
  );
}
