import { motion } from 'framer-motion';
import { useState, useEffect, useRef } from 'react';
import { useShallow } from 'zustand/react/shallow';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { useEngineStore } from '../store/engineStore';
import { Shield, RefreshCw, Wifi, Plus, X, Download, Globe } from 'lucide-react';
import { translations } from '../utils/translations';
import { CustomSelect } from '../components/CustomSelect/CustomSelect';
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
  const [geoError, setGeoError] = useState<string | null>(null);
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
  const [targetError, setTargetError] = useState<string | null>(null);

  const handleAddTarget = () => {
    const target = sanitizeDomainInput(newTarget);
    if (!target) return;

    if (healthCheckTargets.length >= 5) {
      return;
    }

    if (!isValidDomain(target)) {
      setTargetError(
        isTr
          ? `“${target}” geçerli bir alan adı değil (örn. example.com).`
          : `“${target}” is not a valid domain (e.g. example.com).`,
      );
      return;
    }

    if (healthCheckTargets.includes(target)) {
      setTargetError(
        isTr
          ? `“${target}” zaten listede.`
          : `“${target}” is already in the list.`,
      );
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
    setGeoError(null);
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
        setGeoError(isTr ? 'IP bilgisi yenilenemedi.' : 'Could not refresh IP information.');
      } else {
        setGeoStatus('loaded');
        setGeoData({
          query: data.ip ?? notAvailableLabel,
          isp: data.connection?.isp || null,
          org: data.connection?.org || null,
          city: data.city || null,
          country: data.country || null,
        });
      }
    } catch {
      if (!mountedRef.current) return;
      setGeoStatus(geoData.query ? 'loaded' : 'error');
      setGeoError(isTr ? 'IP bilgisi yenilenemedi.' : 'Could not refresh IP information.');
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
      refreshPresets();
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
    try {
      await invoke('install_update');
    } catch (e) {
      console.error('Failed to install update:', e);
      if (mountedRef.current) setInstallingUpdate(false);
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

  return (
    <div className={styles.view}>
      {/* ─── Güncelleme Bildirim Banner'ı ─────────────────────────── */}
      {updateInfo && (
        <div style={{
          background: 'var(--color-accent-dim)',
          border: '1px solid var(--color-border-accent)',
          borderRadius: 8,
          padding: '7px 12px',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 8,
          marginBottom: 4,
        }}>
          <span style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11, color: 'var(--color-accent-light)' }}>
            <Download size={12} />
            {t.invalidVersion} <strong style={{ color: 'var(--color-text-primary)' }}>v{updateInfo.version}</strong>
          </span>
          <div style={{ display: 'flex', gap: 6 }}>
            <button
              type="button"
              onClick={() => void handleInstallUpdate()}
              disabled={installingUpdate}
              style={{
                padding: '2px 10px',
                fontSize: 11,
                fontWeight: 600,
                borderRadius: 5,
                border: 'none',
                cursor: installingUpdate ? 'not-allowed' : 'pointer',
                background: 'var(--color-accent-glow)',
                color: 'var(--color-text-primary)',
                opacity: installingUpdate ? 0.6 : 1,
                transition: 'all 0.15s',
              }}
            >
              {t.update}
            </button>
            <button
              type="button"
              onClick={() => setUpdateInfo(null)}
              style={{ background: 'transparent', border: 'none', color: 'var(--color-text-secondary)', cursor: 'pointer', display: 'flex', alignItems: 'center' }}
              title={t.close}
              aria-label={t.close}
            >
              <X size={12} />
            </button>
          </div>
        </div>
      )}


      <motion.div
        initial={{ opacity: 0, scale: 0.98 }}
        animate={{ opacity: 1, scale: 1 }}
        className={styles.infoCard}
      >
        <h3 className={styles.cardTitle}>{t.connectivityInfo}</h3>
        <div className={styles.infoRow}>
          <span>{t.connection}</span>
          <span className={isRunning ? styles.activeText : styles.inactiveText}>
            {isRunning ? `● ${t.active}` : `○ ${t.inactive}`}
          </span>
        </div>
        <div className={styles.infoRow}>
          <span>{t.preset}</span>
          <span>{presetLabel}</span>
        </div>
        <div className={styles.infoRow}>
          <span>{t.ispName}</span>
          <span className={styles.truncate} style={{ color: geoData.isp ? undefined : 'var(--color-text-muted)', fontStyle: geoData.isp ? undefined : 'italic' }}>
            {geoData.isp ?? notAvailableLabel}
          </span>
        </div>
        <div className={styles.infoRow}>
          <span>{t.org}</span>
          <span className={styles.truncate} style={{ color: geoData.org ? undefined : 'var(--color-text-muted)', fontStyle: geoData.org ? undefined : 'italic' }}>
            {geoData.org ?? notAvailableLabel}
          </span>
        </div>
        <div className={styles.infoRow}>
          <span>{t.location}</span>
          <span style={{ color: (geoData.city || geoData.country) ? undefined : 'var(--color-text-muted)', fontStyle: (geoData.city || geoData.country) ? undefined : 'italic' }}>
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
          <h3 className={styles.cardTitle} style={{ marginBottom: 0 }}>{t.yourDevice}</h3>
          <button
            type="button"
            onClick={() => void handleFetchGeoIp()}
            disabled={geoStatus === 'loading'}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 4,
              padding: '2px 10px',
              fontSize: 11,
              borderRadius: 5,
              border: 'none',
              cursor: geoStatus === 'loading' ? 'not-allowed' : 'pointer',
              background: 'rgba(255,255,255,0.08)',
              color: 'var(--color-text-secondary)',
              transition: 'all 0.15s',
            }}
          >
            <RefreshCw
              size={10}
              style={geoStatus === 'loading' ? { animation: 'spin 0.8s linear infinite' } : undefined}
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
            <span style={{ color: 'var(--color-text-muted)', fontStyle: 'italic' }}>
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
          <span style={{ textTransform: 'capitalize' }}>{sysInfo.os || '...'}</span>
        </div>
        {geoError && (
          <p style={{ fontSize: 10, color: 'var(--color-error-light)', margin: '4px 0 0' }}>
            {geoError}
          </p>
        )}
        <div className={styles.divider} />
      </motion.div>

      {/* ─── Auto-Start & System Settings ─────────────────────────── */}
      <motion.div
        initial={{ opacity: 0, scale: 0.98 }}
        animate={{ opacity: 1, scale: 1 }}
        transition={{ delay: 0.1 }}
        className={styles.infoCard}
      >
        <h3 className={styles.cardTitle}>{t.system}</h3>

        <div className={styles.infoRow} style={{ justifyContent: 'space-between' }}>
          <span style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
            {showAdminWarning && <Shield size={12} style={{ color: '#f59e0b' }} />}
            {t.launchAtStartup}
          </span>
          <button
            type="button"
            onClick={() => void handleAutostartToggle()}
            disabled={!canManageAutostart || autostartLoading}
            style={{
              padding: '2px 10px',
              fontSize: 11,
              fontWeight: 600,
              borderRadius: 5,
              border: 'none',
              cursor: canManageAutostart ? 'pointer' : 'not-allowed',
              background: autostartEnabled
                ? 'var(--color-accent-dim)'
                : 'rgba(255,255,255,0.08)',
              color: autostartEnabled ? 'var(--color-accent-light)' : 'var(--color-text-secondary)',
              transition: 'all 0.15s',
              opacity: !canManageAutostart ? 0.5 : 1,
            }}
            title={showAdminWarning ? t.requiresAdminTooltip : undefined}
          >
            {autostartLoading ? '...' : autostartEnabled ? t.enabled : t.disabled}
          </button>
        </div>

        {showAdminWarning && (
          <p style={{ fontSize: 10, color: 'var(--color-warning)', margin: '4px 0 0', lineHeight: 1.4 }}>
            {t.requiresAdmin}
          </p>
        )}

        {autostartError && (
          <p style={{ fontSize: 10, color: 'var(--color-error)', margin: '4px 0 0' }}>
            {autostartError}
          </p>
        )}

        <div className={styles.divider} />

        {/* Remote Presets Sync */}
        <div className={styles.infoRow} style={{ justifyContent: 'space-between' }}>
          <span style={{ display: 'flex', alignItems: 'center', gap: 5 }} title={t.remoteSyncTooltip}>
            <Wifi size={12} style={{
              color: remoteStatus === 'offline' ? 'var(--color-warning)'
                : remoteStatus === 'updated' ? 'var(--color-success)'
                : 'var(--color-text-secondary)'
            }} />
            {t.remotePresets}
          </span>
          <button
            type="button"
            onClick={() => void handleManualSync()}
            disabled={remoteStatus === 'syncing'}
            style={{
              display: 'flex', alignItems: 'center', gap: 4,
              padding: '2px 10px',
              fontSize: 11,
              borderRadius: 5,
              border: 'none',
              cursor: remoteStatus === 'syncing' ? 'not-allowed' : 'pointer',
              background: 'rgba(255,255,255,0.08)',
              color: 'var(--color-text-secondary)',
              transition: 'all 0.15s',
            }}
          >
            <RefreshCw
              size={10}
              style={remoteStatus === 'syncing'
                ? { animation: 'spin 0.8s linear infinite' }
                : undefined}
            />
            {remoteStatus === 'offline' ? t.offline
              : remoteStatus === 'updated' ? `${t.updated}!`
              : remoteStatus === 'syncing' ? t.syncing
              : remoteStatus === 'error' ? (isTr ? 'Hata' : 'Error')
              : t.sync}
          </button>
        </div>
        {remoteError && (
          <p style={{ fontSize: 10, color: 'var(--color-error-light)', margin: '4px 0 0' }}>
            {remoteError}
          </p>
        )}

        <div className={styles.divider} />

        {/* Health Check Targets */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <span style={{ display: 'flex', alignItems: 'center', gap: 5, fontSize: 12, fontWeight: 600 }}>
            {t.healthCheck}
          </span>
          <p style={{ fontSize: 10, color: 'var(--color-text-secondary)', margin: 0 }}>
            {t.healthCheckDesc}
          </p>

          <div style={{ 
            display: 'flex', 
            flexDirection: 'column', 
            gap: 6, 
            maxHeight: '90px', 
            overflowY: 'auto',
            paddingRight: '4px'
          }}>
            {healthCheckTargets.map((target, idx) => (
              <div key={idx} style={{ 
                display: 'flex', 
                alignItems: 'center', 
                justifyContent: 'space-between',
                background: 'rgba(255,255,255,0.04)',
                padding: '4px 8px',
                borderRadius: 4,
                fontSize: 11
              }}>
                <span style={{ color: 'var(--color-text-primary)' }}>{target}</span>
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
                  style={{
                    background: 'transparent',
                    border: 'none',
                    color: 'var(--color-error)',
                    cursor: healthCheckTargets.length === 1 && healthCheckTargets[0] === DEFAULT_HEALTH_CHECK_TARGET ? 'not-allowed' : 'pointer',
                    opacity: healthCheckTargets.length === 1 && healthCheckTargets[0] === DEFAULT_HEALTH_CHECK_TARGET ? 0.35 : 1,
                    display: 'flex',
                    alignItems: 'center',
                    padding: 2
                  }}
                  title={t.remove}
                  aria-label={t.remove}
                >
                  <X size={12} />
                </button>
              </div>
            ))}
          </div>

          <div style={{ display: 'flex', gap: 4, marginTop: 4 }}>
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
              style={{
                flex: 1,
                background: 'var(--color-bg-input)',
                border: '1px solid var(--color-border-strong)',
                borderRadius: 4,
                color: healthCheckTargets.length >= 5 ? 'var(--color-text-muted)' : 'var(--color-text-primary)',
                padding: '4px 8px',
                fontSize: 11,
                outline: 'none',
                cursor: healthCheckTargets.length >= 5 ? 'not-allowed' : 'text'
              }}
            />
            <button
              type="button"
              onClick={handleAddTarget}
              disabled={!newTarget.trim() || healthCheckTargets.length >= 5}
              aria-label={t.addTargetAriaLabel}
              style={{
                background: 'var(--color-accent-dim)',
                color: 'var(--color-accent-light)',
                border: 'none',
                borderRadius: 4,
                padding: '0 8px',
                cursor: (newTarget.trim() && healthCheckTargets.length < 5) ? 'pointer' : 'not-allowed',
                opacity: (newTarget.trim() && healthCheckTargets.length < 5) ? 1 : 0.5,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center'
              }}
            >
              <Plus size={12} />
            </button>
          </div>
          {targetError && (
            <p style={{ fontSize: 10, color: 'var(--color-error-light)', margin: 0 }}>
              {targetError}
            </p>
          )}
        </div>

        <div className={styles.divider} />

        {/* Language Selector */}
        <div className={styles.infoRow} style={{ justifyContent: 'space-between', marginTop: 4 }}>
          <span style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
            <Globe size={12} style={{ color: 'var(--color-text-secondary)' }} />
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
