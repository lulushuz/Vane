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

  const isRunning = status.variant === 'ready';
  const t = translations[language];
  const activePreset = presets.find((p) => p.id === activePresetId);
  const presetLabel = activePreset?.label ?? activePresetId ?? 'Default';

  const activeDns = selectedDnsId === 'custom'
    ? 'Custom DNS'
    : (dnsProviders.find(d => d.id === selectedDnsId)?.name || 'Default');

  const [geoData, setGeoData] = useState<{
    query: string;
    isp: string | null;
    org: string | null;
    city: string | null;
    country: string | null;
    status?: string;
  }>({
    query: 'Checking...',
    isp: null,
    org: null,
    city: null,
    country: null,
  });

  // Güncelleme bildirim state'i
  const [updateInfo, setUpdateInfo] = useState<{ version: string; body: string | null } | null>(null);
  const [sysInfo, setSysInfo] = useState({ device_model: '', os: '' });
  const [showIp, setShowIp] = useState(false);

  // Auto-Start state
  const [isElevated, setIsElevated] = useState(false);
  const [autostartEnabled, setAutostartEnabled] = useState(false);
  const [autostartLoading, setAutostartLoading] = useState(false);
  const [autostartError, setAutostartError] = useState<string | null>(null);

  // Remote presets state
  const [remoteStatus, setRemoteStatus] = useState<'idle' | 'syncing' | 'offline' | 'updated'>('idle');



  // Health check targets state
  const [newTarget, setNewTarget] = useState('');

  const handleAddTarget = () => {
    let t = newTarget.trim().toLowerCase();
    if (!t) return;
    
    if (healthCheckTargets.length >= 5) {
      return;
    }
    
    // Automatically strip extra spaces and common bad inputs
    t = t.replace(/^(https?:\/\/)/, '').replace(/\/$/, '');

    if (healthCheckTargets.includes(t)) {
      setNewTarget('');
      return; // prevent duplicate
    }
    
    setHealthCheckTargets([...healthCheckTargets, t]);
    setNewTarget('');
  };

  const geoFetched = useRef(false);

  useEffect(() => {
    refreshPresets();

    if (!geoFetched.current) {
      geoFetched.current = true;

      // Backend üzerinden çek — CSP/sandbox sorunlarını atlar, ISP/Org alanlarını doğru döndürür
      invoke<{ ip?: string; success: boolean; city?: string; country?: string; connection?: { isp?: string; org?: string } }>('get_geoip_data')
        .then((data) => {
          if (!data.success) {
            setGeoData({ query: 'Unavailable', isp: null, org: null, city: null, country: null });
          } else {
            setGeoData({
              query: data.ip ?? 'N/A',
              isp: data.connection?.isp || null,
              org: data.connection?.org || null,
              city: data.city || null,
              country: data.country || null,
            });
          }
        })
        .catch(() => setGeoData({ query: 'Error', isp: null, org: null, city: null, country: null }));

      invoke<{ device_model: string; os: string }>('get_system_info')
        .then((info) => setSysInfo(info))
        .catch(() => { });

      // Açılışta güncelleme kontrolü (tek seferlik, kullanıcıyı bloklamaz)
      invoke<{ version: string; body: string | null } | null>('check_for_updates')
        .then((info) => {
          if (info) setUpdateInfo(info);
        })
        .catch(() => { /* sessizce geç */ });
    }

    // Query auto-start status and privilege level
    invoke<boolean>('check_is_elevated').then(setIsElevated).catch(() => { });
    invoke<boolean>('get_autostart_status').then(setAutostartEnabled).catch(() => { });

    // Proper cleanup: collect unlisten functions and call them on unmount.
    // Using a cleanup array instead of .then() prevents dangling listeners on
    // early unmount or promise rejection.
    const cleanupFns: UnlistenFn[] = [];
    let active = true;

    const addListener = async <T,>(event: string, handler: (payload: T) => void) => {
      const unlisten = await listen<T>(event, (e) => handler(e.payload));
      if (!active) {
        unlisten(); // component already unmounted before promise resolved
      } else {
        cleanupFns.push(unlisten);
      }
    };

    addListener('remote_presets_updated', () => {
      setRemoteStatus('updated');
      refreshPresets();
      setTimeout(() => setRemoteStatus('idle'), 3000);
    });

    addListener('remote_presets_offline', () => {
      setRemoteStatus('offline');
    });

    return () => {
      active = false;
      cleanupFns.forEach((fn) => fn());
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const canManageAutostart = canManageAutostartFor(sysInfo.os, isElevated);
  const showAdminWarning = shouldShowAutostartAdminWarning(sysInfo.os, isElevated);

  const handleAutostartToggle = async () => {
    if (!canManageAutostart || autostartLoading) return;
    setAutostartLoading(true);
    setAutostartError(null);
    try {
      await invoke('set_autostart', { enabled: !autostartEnabled });
      setAutostartEnabled(!autostartEnabled);
      invoke<boolean>('check_is_elevated').then(setIsElevated).catch(() => { });
    } catch (e) {
      setAutostartError(String(e));
    } finally {
      setAutostartLoading(false);
    }
  };

  const handleManualSync = async () => {
    setRemoteStatus('syncing');
    try {
      await invoke('refresh_remote_presets');
      refreshPresets();
      setRemoteStatus('idle');
    } catch {
      setRemoteStatus('offline');
    }
  };

  const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;



  const handleInstallUpdate = async () => {
    try {
      await invoke('install_update');
    } catch (e) {
      console.error('Failed to install update:', e);
    }
  };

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
            New version available: <strong style={{ color: 'var(--color-text-primary)' }}>v{updateInfo.version}</strong>
          </span>
          <div style={{ display: 'flex', gap: 6 }}>
            <button
              onClick={handleInstallUpdate}
              style={{
                padding: '2px 10px',
                fontSize: 11,
                fontWeight: 600,
                borderRadius: 5,
                border: 'none',
                cursor: 'pointer',
                background: 'var(--color-accent-glow)',
                color: 'var(--color-text-primary)',
                transition: 'all 0.15s',
              }}
            >
              Update
            </button>
            <button
              onClick={() => setUpdateInfo(null)}
              style={{ background: 'transparent', border: 'none', color: 'var(--color-text-secondary)', cursor: 'pointer', display: 'flex', alignItems: 'center' }}
              title="Close"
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
          <span className={styles.truncate} style={{ color: geoData.isp ? undefined : 'rgba(255,255,255,0.3)', fontStyle: geoData.isp ? undefined : 'italic' }}>
            {geoData.isp ?? 'N/A'}
          </span>
        </div>
        <div className={styles.infoRow}>
          <span>{t.org}</span>
          <span className={styles.truncate} style={{ color: geoData.org ? undefined : 'rgba(255,255,255,0.3)', fontStyle: geoData.org ? undefined : 'italic' }}>
            {geoData.org ?? 'N/A'}
          </span>
        </div>
        <div className={styles.infoRow}>
          <span>{language === 'tr' ? 'Konum:' : 'Location:'}</span>
          <span style={{ color: (geoData.city || geoData.country) ? undefined : 'rgba(255,255,255,0.3)', fontStyle: (geoData.city || geoData.country) ? undefined : 'italic' }}>
            {(geoData.city && geoData.country)
              ? `${geoData.city}, ${geoData.country}`
              : (geoData.city || geoData.country || 'N/A')}
          </span>
        </div>
        <div className={styles.infoRow}>
          <span>{language === 'tr' ? 'Aktif DNS:' : 'Active DNS:'}</span>
          <span>{activeDns}</span>
        </div>
      </motion.div>

      <motion.div
        initial={{ opacity: 0, scale: 0.98 }}
        animate={{ opacity: 1, scale: 1 }}
        transition={{ delay: 0.05 }}
        className={styles.infoCard}
      >
        <h3 className={styles.cardTitle}>{language === 'tr' ? 'Cihazınız' : 'Your device'}</h3>
        <div className={styles.infoRow}>
          <span>{language === 'tr' ? 'Harici IP:' : 'Public IP:'}</span>
          <span
            className={`${styles.ipText} ${!showIp ? styles.blurredText : ''}`}
            onClick={() => setShowIp(!showIp)}
          >
            {geoData.query === 'Checking...' && language === 'tr' ? 'Kontrol ediliyor...' : geoData.query}
          </span>
        </div>
        <div className={styles.infoRow}>
          <span>{language === 'tr' ? 'Saat Dilimi:' : 'Timezone:'}</span>
          <span>{timezone}</span>
        </div>
        <div className={styles.infoRow}>
          <span>{language === 'tr' ? 'İşletim Sistemi:' : 'OS:'}</span>
          <span style={{ textTransform: 'capitalize' }}>{sysInfo.os || '...'}</span>
        </div>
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
            onClick={handleAutostartToggle}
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
            title={showAdminWarning ? (language === 'tr' ? 'Yönetici yetkileri gerektirir' : 'Requires administrator privileges') : undefined}
          >
            {autostartLoading ? '...' : autostartEnabled ? (language === 'tr' ? 'Etkin' : 'Enabled') : (language === 'tr' ? 'Devre Dışı' : 'Disabled')}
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
            onClick={handleManualSync}
            disabled={remoteStatus === 'syncing'}
            style={{
              display: 'flex', alignItems: 'center', gap: 4,
              padding: '2px 10px',
              fontSize: 11,
              borderRadius: 5,
              border: 'none',
              cursor: 'pointer',
              background: 'rgba(255,255,255,0.08)',
              color: 'rgba(255,255,255,0.6)',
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
              : remoteStatus === 'updated' ? (language === 'tr' ? 'Güncellendi!' : 'Updated!')
              : remoteStatus === 'syncing' ? t.syncing
              : (language === 'tr' ? 'Eşitle' : 'Sync')}
          </button>
        </div>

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
                  onClick={() => {
                    if (healthCheckTargets.length <= 1) {
                      setHealthCheckTargets([DEFAULT_HEALTH_CHECK_TARGET]);
                      return;
                    }
                    setHealthCheckTargets(healthCheckTargets.filter((_, i) => i !== idx));
                  }}
                  style={{
                    background: 'transparent',
                    border: 'none',
                    color: 'var(--color-error)',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    padding: 2
                  }}
                  title={language === 'tr' ? 'Kaldır' : 'Remove'}
                >
                  <X size={12} />
                </button>
              </div>
            ))}
          </div>

          <div style={{ display: 'flex', gap: 4, marginTop: 4 }}>
            <input
              type="text"
              placeholder={
                healthCheckTargets.length >= 5
                  ? (language === 'tr' ? 'Limit doldu (Maks 5)' : 'Limit reached (Max 5)')
                  : (language === 'tr' ? 'örn. youtube.com' : 'e.g. youtube.com')
              }
              value={newTarget}
              disabled={healthCheckTargets.length >= 5}
              onChange={(e) => setNewTarget(e.target.value)}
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
              onClick={handleAddTarget}
              disabled={!newTarget.trim() || healthCheckTargets.length >= 5}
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
