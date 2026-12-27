import { useState, useEffect, useRef } from 'react';
import { invoke } from '@tauri-apps/api/core';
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
  const isRunning = status.variant === 'ready';
  const activePreset = presets.find((p) => p.id === activePresetId);
  const presetLabel = activePreset?.label ?? activePresetId ?? 'Default';
  const whitelistKey = whitelistDomains.join(',');

  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [isChecking, setIsChecking] = useState(false);
  const intervalRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const lastCheckTime = useRef<number>(0);
  const mountedRef = useRef(true);
  const requestIdRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      requestIdRef.current += 1;
    };
  }, []);

  const runCheck = async (isManual = false) => {
    if (isChecking) return;

    const now = Date.now();
    if (isManual && now - lastCheckTime.current < MANUAL_CHECK_COOLDOWN_MS) {
      return;
    }

    const currentId = ++requestIdRef.current;
    setIsChecking(true);
    lastCheckTime.current = now;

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
    } catch {
      if (!mountedRef.current || requestIdRef.current !== currentId) return;
      setHealth({
        healthy: false,
        latencyMs: 0,
        checkedAt: '--:--:--',
        target: targetsToCheck.length > 0 ? targetsToCheck.join(', ') : 'Unknown',
      });
    } finally {
      if (mountedRef.current && requestIdRef.current === currentId) {
        setIsChecking(false);
      }
    }
  };

  useEffect(() => {
    if (!isRunning) {
      requestIdRef.current += 1;
      setHealth(null);
      setIsChecking(false);
      if (intervalRef.current) clearInterval(intervalRef.current);
      return;
    }

    const startTimer = setTimeout(() => {
      void runCheck();
    }, 500);

    intervalRef.current = setInterval(() => {
      void runCheck(false);
    }, HEALTH_CHECK_INTERVAL_MS);

    return () => {
      requestIdRef.current += 1;
      clearTimeout(startTimer);
      if (intervalRef.current) clearInterval(intervalRef.current);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isRunning, healthCheckTargets, bypassMode, whitelistKey]);

  if (!isRunning || !health) {
    return (
      <div className={`${styles.badge} ${styles.disconnected}`}>
        {presetLabel}
      </div>
    );
  }

  const isHighLatency = health.latencyMs > 3000;
  const label = health.healthy
    ? isHighLatency
      ? `${presetLabel} | ⚠ ${health.latencyMs}ms`
      : `${presetLabel} | ${health.latencyMs}ms`
    : `${presetLabel} | ✕ ${t.healthUnreachable}`;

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
      ) : (
        label
      )}
    </button>
  );
}
