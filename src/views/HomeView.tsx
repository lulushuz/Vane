import { motion } from 'framer-motion';
import { useState, useEffect, useRef } from 'react';
import { useShallow } from 'zustand/react/shallow';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { useEngineStore } from '../store/engineStore';
import { Shield, RefreshCw, Wifi, Plus, X, Download, Globe } from 'lucide-react';
import { translations } from '../utils/translations';
import { CustomSelect } from '../components/CustomSelect/CustomSelect';
import { Toggle } from '../components/Toggle/Toggle';
import styles from './HomeView.module.css';
import { DEFAULT_HEALTH_CHECK_TARGET } from '../types/ipc';
import { isValidDomain, sanitizeDomainInput } from '../utils/domainValidation';

type UnlistenFn = () => void;

export function canManageAutostartFor(os: string, isElevated: boolean): boolean {
  return os !== '' && (os !== 'windows' || isElevated);
}

export function shouldShowAutostartAdminWarning(os: string, isElevated: boolean): boolean {
  return os === 'windows' && !isElevated;
}

export function HomeView() {
  const {
    status,
    refreshPresets,
    presets,
    activePresetId,
    dnsProviders,
    selectedDnsId,
    healthCheckTargets,
    setHealthCheckTargets,
    language,
    setLanguage,
  } = useEngineStore(
    useShallow((s) => ({
      status: s.status,
      refreshPresets: s.refreshPresets,
      presets: s.presets,
      activePresetId: s.activePresetId,
      dnsProviders: s.dnsProviders,
      selectedDnsId: s.selectedDnsId,
      healthCheckTargets: s.healthCheckTargets,
      setHealthCheckTargets: s.setHealthCheckTargets,
      language: s.language,
      setLanguage: s.setLanguage,
    })),
  );

  const isRunning = status.variant === 'ready' || status.variant === 'running';
  const t = translations[language];
  const isTr = language === 'tr';
  const activePreset = presets.find((p) => p.id === activePresetId);
  const presetLabel = activePreset?.label ?? activePresetId ?? (isTr ? 'Varsayılan' : 'Default');

  const activeDns = selectedDnsId === 'custom'
    ? t.customDnsEntry
    : (dnsProviders.find(d => d.id === selectedDnsId)?.name || (isTr ? 'Varsayılan' : 'Default'));
  const notAvailableLabel = isTr ? 'Yok' : 'N/A';

  const [geoStatus, setGeoStatus] = useState<'idle' | 'loading' | 'loaded' | 'error'>('idle');
  const [geoErrorKey, setGeoErrorKey] = useState<'refreshFailed' | null>(null);
  const [geoData, setGeoData] = useState<{
    query: string | null;
    isp: string | null;
    org: string | null;
    city: string | null;
    country: string | null;
  }>({
    query: null,
    isp: null,
    org: null,
    city: null,
    country: null,
  });

  // Update notification state
  const [updateInfo, setUpdateInfo] = useState<{ version: string; body: string | null } | null>(null);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [updateError, setUpdateError] = useState<string | null>(null);
  const [sysInfo, setSysInfo] = useState({ device_model: '', os: '' });
  const [showIp, setShowIp] = useState(false);

  // Auto-Start state
  const [isElevated, setIsElevated] = useState(false);
  const [autostartEnabled, setAutostartEnabled] = useState(false);
  const [autostartLoading, setAutostartLoading] = useState(false);
  const [autostartError, setAutostartError] = useState<string | null>(null);

  // Remote presets state
  const [remoteStatus, setRemoteStatus] = useState<'idle' | 'syncing' | 'offline' | 'updated' | 'error'>('idle');
  const [remoteError, setRemoteError] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const remoteResetTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const installingUpdateRef = useRef(false);
  const geoLoadingRef = useRef(false);
  const autostartLoadingRef = useRef(false);

  // Health check targets state
  const [newTarget, setNewTarget] = useState('');
  const [targetError, setTargetError] = useState<{ kind: 'invalid' | 'duplicate'; value: string } | null>(null);

  const handleAddTarget = () => {
    const target = sanitizeDomainInput(newTarget);
    if (!target) return;

    if (healthCheckTargets.length >= 5) {
      return;
    }

    if (!isValidDomain(target)) {
      setTargetError({ kind: 'invalid', value: target });
      return;
    }

    if (healthCheckTargets.includes(target)) {
      setTargetError({ kind: 'duplicate', value: target });
      return;
    }

    setTargetError(null);
    setHealthCheckTargets([...healthCheckTargets, target]);
    setNewTarget('');
  };

  const handleFetchGeoIp = async () => {
    if (geoLoadingRef.current) return;
    geoLoadingRef.current = true;
    setGeoStatus('loading');
    setGeoErrorKey(null);
    try {
      const data = await invoke<{
        ip?: string;
        success: boolean;
        city?: string;
        country?: string;
        connection?: { isp?: string; org?: string };
      }>('get_geoip_data');
      if (!mountedRef.current) return;
      if (!data.success) {
        setGeoStatus((prev) => (prev === 'loading' && geoData.query ? 'loaded' : 'error'));
        setGeoErrorKey('refreshFailed');
      } else {
        setGeoStatus('loaded');
        setGeoData({
          query: data.ip ?? null,
          isp: data.connection?.isp || null,
          org: data.connection?.org || null,
          city: data.city || null,
          country: data.country || null,
        });
      }
    } catch {
      if (!mountedRef.current) return;
      setGeoStatus(geoData.query ? 'loaded' : 'error');
      setGeoErrorKey('refreshFailed');
    } finally {
      geoLoadingRef.current = false;
    }
  };

  useEffect(() => {
    mountedRef.current = true;
    let active = true;
    refreshPresets();

    invoke<{ device_model: string; os: string }>('get_system_info')
      .then((info) => {
        if (active) setSysInfo(info);
      })
      .catch(() => { });

    invoke<{ version: string; body: string | null } | null>('check_for_updates')
      .then((info) => {
        if (active && info) setUpdateInfo(info);
      })
      .catch(() => { });

    invoke<boolean>('check_is_elevated')
      .then((val) => {
        if (mountedRef.current) setIsElevated(val);
      })
      .catch(() => { });
    invoke<boolean>('get_autostart_status')
      .then((val) => {
        if (mountedRef.current) setAutostartEnabled(val);
      })
      .catch(() => { });
    invoke<{
      ip?: string;
      success: boolean;
      city?: string;
      country?: string;
      connection?: { isp?: string; org?: string };
    } | null>('get_cached_geoip')
      .then((data) => {
        if (!mountedRef.current || !data || !data.success) return;
        setGeoStatus('loaded');
        setGeoData({
          query: data.ip ?? null,
          isp: data.connection?.isp || null,
          org: data.connection?.org || null,
          city: data.city || null,
          country: data.country || null,
        });
      })
      .catch(() => { });

    const cleanupFns: UnlistenFn[] = [];

    const addListener = async <T,>(event: string, handler: (payload: T) => void) => {
      try {
        const unlisten = await listen<T>(event, (e) => handler(e.payload));
        if (!active) {
          unlisten();
        } else {
          cleanupFns.push(unlisten);
        }
      } catch {
        // Ignore listener registration errors in non-Tauri test environments
      }
    };

    void addListener('remote_presets_updated', () => {
      if (!mountedRef.current) return;
      setRemoteStatus('updated');
      if (remoteResetTimerRef.current) clearTimeout(remoteResetTimerRef.current);
      remoteResetTimerRef.current = setTimeout(() => {
        if (mountedRef.current) setRemoteStatus('idle');
      }, 3000);
    });

    void addListener('remote_presets_offline', () => {
      if (mountedRef.current) setRemoteStatus('offline');
    });

    return () => {
      active = false;
      mountedRef.current = false;
      if (remoteResetTimerRef.current) {
        clearTimeout(remoteResetTimerRef.current);
        remoteResetTimerRef.current = null;
      }
      cleanupFns.forEach((fn) => fn());
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const canManageAutostart = canManageAutostartFor(sysInfo.os, isElevated);
  const showAdminWarning = shouldShowAutostartAdminWarning(sysInfo.os, isElevated);

  const handleAutostartToggle = async () => {
    if (!canManageAutostart || autostartLoadingRef.current) return;
    autostartLoadingRef.current = true;
    setAutostartLoading(true);
    setAutostartError(null);
    try {
      await invoke('set_autostart', { enabled: !autostartEnabled });
      if (!mountedRef.current) return;
      const verified = await invoke<boolean>('get_autostart_status').catch(() => !autostartEnabled);
      if (mountedRef.current) setAutostartEnabled(verified);
      invoke<boolean>('check_is_elevated')
        .then((val) => {
          if (mountedRef.current) setIsElevated(val);
        })
        .catch(() => { });
    } catch (e) {
      if (mountedRef.current) setAutostartError(String(e));
    } finally {
      autostartLoadingRef.current = false;
      if (mountedRef.current) setAutostartLoading(false);
    }
  };

  const handleManualSync = async () => {
    if (remoteStatus === 'syncing') return;
    setRemoteStatus('syncing');
    setRemoteError(null);
    try {
      const outcome = await invoke<string>('refresh_remote_presets');
      if (!mountedRef.current) return;
      refreshPresets();
      if (outcome && outcome !== 'unchanged') {
        setRemoteStatus('updated');
        if (remoteResetTimerRef.current) clearTimeout(remoteResetTimerRef.current);
        remoteResetTimerRef.current = setTimeout(() => {
          if (mountedRef.current) setRemoteStatus('idle');
        }, 3000);
      } else {
        setRemoteStatus('idle');
      }
    } catch (err) {
      if (!mountedRef.current) return;
      const msg = String(err);
      if (msg.startsWith('Offline:')) {
        setRemoteStatus('offline');
      } else {
        setRemoteStatus('error');
        setRemoteError(msg);
      }
    }
  };

  const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;

  const handleInstallUpdate = async () => {
    if (installingUpdateRef.current) return;
    installingUpdateRef.current = true;
    setInstallingUpdate(true);
    setUpdateError(null);
    try {
      await invoke('install_update');
    } catch (e) {
      console.error('Failed to install update:', e);
      if (mountedRef.current) {
        setInstallingUpdate(false);
        setUpdateError(String(e));
      }
    } finally {
      installingUpdateRef.current = false;
    }
  };

  const publicIpLabel =
    geoStatus === 'idle'
      ? t.notChecked
      : geoStatus === 'loading'
        ? t.checking
        : geoStatus === 'error'
          ? t.unavailable
          : (geoData.query ?? notAvailableLabel);

  const geoErrorMessage = geoErrorKey === 'refreshFailed'
    ? (isTr ? 'IP bilgisi yenilenemedi.' : 'Could not refresh IP information.')
    : null;

  const targetErrorMessage = targetError
    ? targetError.kind === 'invalid'
      ? (isTr
          ? `“${targetError.value}” geçerli bir alan adı değil (örn. example.com).`
          : `“${targetError.value}” is not a valid domain (e.g. example.com).`)
      : (isTr
          ? `“${targetError.value}” zaten listede.`
          : `“${targetError.value}” is already in the list.`)
    : null;

  return (
    <div className={styles.view}>
      {/* ─── Güncelleme Bildirim Banner'ı ─────────────────────────── */}
      {updateInfo && (
        <div className={styles.updateBanner}>
          <span className={styles.updateText}>
            {installingUpdate ? <RefreshCw size={12} className={styles.spinIcon} aria-hidden="true" /> : <Download size={12} aria-hidden="true" />}
            {t.newVersionAvailable} <strong className={styles.updateVersion}>v{updateInfo.version}</strong>
          </span>
          <div className={styles.updateActions}>
            <button
              type="button"
              onClick={() => void handleInstallUpdate()}
              disabled={installingUpdate}
              className={styles.updateBtn}
            >
              {installingUpdate ? (isTr ? 'Yükleniyor...' : 'Installing...') : t.update}
            </button>
            <button
              type="button"
              onClick={() => {
                setUpdateError(null);
                setUpdateInfo(null);
              }}
              disabled={installingUpdate}
              className={styles.updateCloseBtn}
              title={t.close}
              aria-label={t.close}
            >
              <X size={12} />
            </button>
          </div>
        </div>
      )}
      {updateError && (
        <p className={styles.errorNote} role="alert">
          {isTr ? `Güncelleme yüklenemedi: ${updateError}` : `Update installation failed: ${updateError}`}
        </p>
      )}

      <motion.div
        initial={{ opacity: 0, scale: 0.98 }}
        animate={{ opacity: 1, scale: 1 }}
        className={styles.infoCard}
      >
        <h3 className={styles.cardTitle}>{t.connectivityInfo}</h3>
        <div className={styles.infoRow}>
          <span>{t.connection}</span>
          <span className={`${styles.statusIndicator} ${isRunning ? styles.activeText : styles.inactiveText}`}>
            <span className={`${styles.statusDot} ${isRunning ? styles.statusDotActive : ''}`} aria-hidden="true" />
            {isRunning ? t.active : t.inactive}
          </span>
        </div>
        <div className={styles.infoRow}>
          <span>{t.preset}</span>
          <span>{presetLabel}</span>
        </div>
        <div className={styles.infoRow}>
          <span>{t.ispName}</span>
          <span
            className={`${styles.truncate} ${geoData.isp ? '' : styles.mutedItalic}`}
            title={geoData.isp ?? undefined}
          >
            {geoData.isp ?? notAvailableLabel}
          </span>
        </div>
        <div className={styles.infoRow}>
          <span>{t.org}</span>
          <span
            className={`${styles.truncate} ${geoData.org ? '' : styles.mutedItalic}`}
            title={geoData.org ?? undefined}
          >
            {geoData.org ?? notAvailableLabel}
          </span>
        </div>
        <div className={styles.infoRow}>
          <span>{t.location}</span>
          <span className={(geoData.city || geoData.country) ? '' : styles.mutedItalic}>
            {(geoData.city && geoData.country)
              ? `${geoData.city}, ${geoData.country}`
              : (geoData.city || geoData.country || notAvailableLabel)}
          </span>
        </div>
        <div className={styles.infoRow}>
          <span>{t.activeDns}</span>
          <span>{activeDns}</span>
        </div>
      </motion.div>

      <motion.div
        initial={{ opacity: 0, scale: 0.98 }}
        animate={{ opacity: 1, scale: 1 }}
        transition={{ delay: 0.05 }}
        className={styles.infoCard}
      >
        <div className={styles.infoRow}>
          <h3 className={`${styles.cardTitle} ${styles.cardTitleInline}`}>{t.yourDevice}</h3>
          <button
            type="button"
            onClick={() => void handleFetchGeoIp()}
            disabled={geoStatus === 'loading'}
            className={styles.secondaryBtn}
          >
            <RefreshCw
              size={10}
              className={geoStatus === 'loading' ? styles.spinIcon : undefined}
            />
            {geoStatus === 'loading' ? t.checking : geoStatus === 'loaded' ? t.refreshIpInfo : t.checkIpInfo}
          </button>
        </div>
        <div className={styles.infoRow}>
          <span>{t.publicIp}</span>
          {geoStatus === 'loaded' && geoData.query ? (
            <button
              type="button"
              className={`${styles.ipText} ${!showIp ? styles.blurredText : ''}`}
              onClick={() => setShowIp((prev) => !prev)}
              aria-label={t.toggleIpVisibility}
              aria-pressed={showIp}
            >
              {publicIpLabel}
            </button>
          ) : (
            <span className={styles.mutedItalic}>
              {publicIpLabel}
            </span>
          )}
        </div>
        <div className={styles.infoRow}>
          <span>{t.timezone}</span>
          <span>{timezone}</span>
        </div>
        <div className={styles.infoRow}>
          <span>{t.operatingSystem}</span>
          <span className={styles.capitalize}>{sysInfo.os || '...'}</span>
        </div>
        {geoErrorMessage && (
          <p className={styles.errorNote}>
            {geoErrorMessage}
          </p>
        )}
      </motion.div>

      {/* ─── Auto-Start & System Settings ─────────────────────────── */}
      <motion.div
        initial={{ opacity: 0, scale: 0.98 }}
        animate={{ opacity: 1, scale: 1 }}
        transition={{ delay: 0.1 }}
        className={styles.infoCard}
      >
        <h3 className={styles.cardTitle}>{t.system}</h3>

        <div className={styles.infoRow}>
          <span className={styles.rowLabel} title={showAdminWarning ? t.requiresAdminTooltip : undefined}>
            {showAdminWarning && <Shield size={12} className={styles.iconWarning} aria-hidden="true" />}
            {t.launchAtStartup}
          </span>
          <Toggle
            checked={autostartEnabled}
            disabled={!canManageAutostart || autostartLoading}
            ariaLabel={t.launchAtStartup}
            onChange={() => void handleAutostartToggle()}
          />
        </div>

        {showAdminWarning && (
          <p className={styles.warningNote}>
            {t.requiresAdmin}
          </p>
        )}

        {autostartError && (
          <p className={styles.errorNote}>
            {autostartError}
          </p>
        )}

        <div className={styles.divider} />

        {/* Remote Presets Sync */}
        <div className={styles.infoRow}>
          <span className={styles.rowLabel} title={t.remoteSyncTooltip}>
            <Wifi
              size={12}
              className={
                remoteStatus === 'offline' || remoteStatus === 'error'
                  ? styles.iconWarning
                  : remoteStatus === 'updated'
                    ? styles.iconSuccess
                    : styles.iconMuted
              }
              aria-hidden="true"
            />
            {t.remotePresets}
          </span>
          <button
            type="button"
            onClick={() => void handleManualSync()}
            disabled={remoteStatus === 'syncing'}
            className={styles.secondaryBtn}
          >
            <RefreshCw
              size={10}
              className={remoteStatus === 'syncing' ? styles.spinIcon : undefined}
            />
            {remoteStatus === 'offline' ? t.offline
              : remoteStatus === 'updated' ? `${t.updated}!`
              : remoteStatus === 'syncing' ? t.syncing
              : remoteStatus === 'error' ? (isTr ? 'Hata' : 'Error')
              : t.sync}
          </button>
        </div>
        {remoteError && (
          <p className={styles.errorNote}>
            {remoteError}
          </p>
        )}

        <div className={styles.divider} />

        {/* Health Check Targets */}
        <div className={styles.targetsSection}>
          <span className={styles.targetsTitle}>
            {t.healthCheck}
          </span>
          <p className={styles.targetsDesc}>
            {t.healthCheckDesc}
          </p>

          <div className={styles.targetsList}>
            {healthCheckTargets.map((target, idx) => (
              <div key={target} className={styles.targetItem}>
                <span className={styles.targetText}>{target}</span>
                <button
                  type="button"
                  disabled={healthCheckTargets.length === 1 && healthCheckTargets[0] === DEFAULT_HEALTH_CHECK_TARGET}
                  onClick={() => {
                    if (healthCheckTargets.length <= 1) {
                      if (healthCheckTargets[0] !== DEFAULT_HEALTH_CHECK_TARGET) {
                        setHealthCheckTargets([DEFAULT_HEALTH_CHECK_TARGET]);
                      }
                      return;
                    }
                    setHealthCheckTargets(healthCheckTargets.filter((_, i) => i !== idx));
                  }}
                  className={styles.targetRemoveBtn}
                  title={t.remove}
                  aria-label={t.remove}
                >
                  <X size={12} />
                </button>
              </div>
            ))}
          </div>

          <div className={styles.targetInputRow}>
            <input
              type="text"
              placeholder={healthCheckTargets.length >= 5 ? t.limitReached : t.targetPlaceholder}
              value={newTarget}
              disabled={healthCheckTargets.length >= 5}
              onChange={(e) => {
                setNewTarget(e.target.value);
                if (targetError) setTargetError(null);
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter') handleAddTarget();
              }}
              className={styles.targetInput}
            />
            <button
              type="button"
              onClick={handleAddTarget}
              disabled={!newTarget.trim() || healthCheckTargets.length >= 5}
              aria-label={t.addTargetAriaLabel}
              className={styles.targetAddBtn}
            >
              <Plus size={12} />
            </button>
          </div>
          {targetErrorMessage && (
            <p className={styles.errorNote}>
              {targetErrorMessage}
            </p>
          )}
        </div>

        <div className={styles.divider} />

        {/* Language Selector */}
        <div className={`${styles.infoRow} ${styles.languageRow}`}>
          <span className={styles.rowLabel}>
            <Globe size={12} className={styles.iconMuted} aria-hidden="true" />
            {t.language}
          </span>
          <CustomSelect
            compact
            className={styles.languageSelect}
            value={language}
            ariaLabel={t.language}
            options={[
              { value: 'tr', label: 'Türkçe' },
              { value: 'en', label: 'English' },
            ]}
            onChange={setLanguage}
          />
        </div>
      </motion.div>
    </div>
  );
}
