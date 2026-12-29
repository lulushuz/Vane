import { useEffect, useCallback, useRef, useState } from 'react';
import { useShallow } from 'zustand/react/shallow';
import { motion, AnimatePresence } from 'framer-motion';
import { invoke } from '@tauri-apps/api/core';
import { Check, RefreshCw, ShieldCheck, X } from 'lucide-react';
import { useEngineStore } from '../store/engineStore';
import { translations } from '../utils/translations';
import { Toast } from '../components/Toast/Toast';
import { Toggle } from '../components/Toggle/Toggle';
import styles from './DnsView.module.css';
import { CustomSelect } from '../components/CustomSelect/CustomSelect';
import {
  applyProviderAndRefresh,
  DnsTransactionGate,
  type DnsForwarderStatus as ForwarderStatus,
} from './dnsForwarderFlow';

function isValidPlainDnsIpv4(raw: string): boolean {
  const parts = raw.trim().split('.');
  if (parts.length !== 4) return false;
  // Reject leading zeros (e.g. "01") to match Rust Ipv4Addr::from_str.
  const nums = parts.map((part) => (/^(?:0|[1-9]\d{0,2})$/.test(part) ? Number(part) : -1));
  if (nums.some((n) => n < 0 || n > 255)) return false;
  const [a, b, c, d] = nums;
  if (a === 0 && b === 0 && c === 0 && d === 0) return false;
  if (a === 127) return false;
  if (a >= 224) return false;
  return true;
}

const CloudflareIcon = ({ size = 24 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="#F38020">
    <path d="M19.34 8C18.66 4.6 15.68 2 12 2 9.11 2 6.6 3.64 5.35 6.04 2.34 6.36 0 8.91 0 12c0 3.31 2.69 6 6 6h13c2.76 0 5-2.24 5-5s-2.05-4.78-4.66-5z" />
  </svg>
);

const GoogleIcon = ({ size = 24 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24">
    <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"/>
    <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/>
    <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z"/>
    <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"/>
  </svg>
);

const Quad9Icon = ({ size = 24 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="#eb1f3d" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <rect x="3" y="3" width="18" height="18" rx="4" />
    <path d="M12 15a3 3 0 100-6 3 3 0 000 6z" />
    <path d="M12 15L12 19" />
  </svg>
);

const AdguardIcon = ({ size = 24 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="#65b169">
    <path d="M12 2L3 6v6.22C3 17.63 6.88 22.33 12 24c5.12-1.67 9-6.37 9-11.78V6l-9-4Zm-1 14.5l-4-4 1.41-1.41L11 13.67l6.59-6.59L19 8.5l-8 8Z"/>
  </svg>
);

const NextDnsIcon = ({ size = 24 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="#ffffff">
    <path d="M4 4h4v16H4zm6 0h4l5.5 8L14 20h-4l5.5-8z" />
  </svg>
);

const YandexIcon = ({ size = 24 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="#FF0000">
    <path d="M14.5 2H18v20h-3.5v-7.5L8.2 2H4l5.5 10v10H6v-6.5L14.5 2z" />
  </svg>
);

const MullvadIcon = ({ size = 24 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="#5C8567">
    <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 14h-2v-5l-1.5 2L8 11.5v4.5H6V8h2.5l2 3.5L12.5 8H15v8z" />
  </svg>
);

const OpenDnsIcon = ({ size = 24 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="#F47A20" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
    <circle cx="12" cy="12" r="8" />
    <circle cx="12" cy="12" r="3" fill="#F47A20" />
  </svg>
);

const DnsIcons: Record<string, JSX.Element> = {
  cloudflare: <CloudflareIcon />,
  google: <GoogleIcon />,
  quad9: <Quad9Icon />,
  adguard: <AdguardIcon />,
  nextdns: <NextDnsIcon />,
  yandex: <YandexIcon />,
  mullvad: <MullvadIcon />,
  opendns: <OpenDnsIcon />,
  custom: <ShieldCheck size={24} color="#5c7cfa" />,
};

export function DnsView() {
  // DNS state is read from the global store so it survives tab switches.
  const {
    dnsProviders: providers,
    selectedDnsId: selectedId,
    dnsCustomPrimary: customPrimary,
    dnsCustomSecondary: customSecondary,
    dnsSynced,
    setDnsSynced,
    refreshDnsStatus,
    setDnsProviderSelection,
    dnsProtocol,
    dnsAdBlock,
    dnsCache,
    setDnsProtocol,
    setDnsAdBlock,
    setDnsCache,
    watchdog,
    dnsForwarderEnabled,
    setDnsForwarderEnabled,
    appendLog,
    language,
  } = useEngineStore(
    useShallow((s) => ({
      dnsProviders: s.dnsProviders,
      selectedDnsId: s.selectedDnsId,
      dnsCustomPrimary: s.dnsCustomPrimary,
      dnsCustomSecondary: s.dnsCustomSecondary,
      dnsSynced: s.dnsSynced,
      setDnsSynced: s.setDnsSynced,
      refreshDnsStatus: s.refreshDnsStatus,
      setDnsProviderSelection: s.setDnsProviderSelection,
      dnsProtocol: s.dnsProtocol,
      dnsAdBlock: s.dnsAdBlock,
      dnsCache: s.dnsCache,
      setDnsProtocol: s.setDnsProtocol,
      setDnsAdBlock: s.setDnsAdBlock,
      setDnsCache: s.setDnsCache,
      watchdog: s.watchdog,
      dnsForwarderEnabled: s.dnsForwarderEnabled,
      setDnsForwarderEnabled: s.setDnsForwarderEnabled,
      appendLog: s.appendLog,
      language: s.language,
    })),
  );

  const t = translations[language];

  const [forwarder, setForwarder] = useState<ForwarderStatus | null>(null);
  const [isForwarderLoading, setIsForwarderLoading] = useState(false);
  const [isProviderLoading, setIsProviderLoading] = useState(false);
  const transactionGate = useRef(new DnsTransactionGate());
  const [customPrimaryDraft, setCustomPrimaryDraft] = useState(customPrimary);
  const [customSecondaryDraft, setCustomSecondaryDraft] = useState(customSecondary);
  const [customEditorOpen, setCustomEditorOpen] = useState(selectedId === 'custom');
  const [toast, setToast] = useState<{ message: string | null; type: 'error' | 'success' | 'warning' }>({
    message: null,
    type: 'error',
  });

  const isForwarderActive = forwarder !== null ? forwarder.active : dnsForwarderEnabled;

  useEffect(() => {
    setCustomPrimaryDraft(customPrimary);
    setCustomSecondaryDraft(customSecondary);
  }, [customPrimary, customSecondary]);

  useEffect(() => {
    if (forwarder !== null && forwarder.active !== dnsForwarderEnabled) {
      setForwarder((prev) => (prev ? { ...prev, active: dnsForwarderEnabled } : null));
    }
  }, [dnsForwarderEnabled, forwarder]);

  // Sync with the system once on mount.
  const syncWithSystem = useCallback(async () => {
    if (!dnsSynced) {
      await refreshDnsStatus();
    }
    try {
      const st = await invoke<ForwarderStatus>('get_doh_forwarder_status');
      setForwarder(st);
      setDnsForwarderEnabled(st.active);
    } catch(e) {
      console.error(e);
    }
  }, [dnsSynced, refreshDnsStatus, setDnsForwarderEnabled]);

  useEffect(() => {
    syncWithSystem();
  }, [syncWithSystem]);

  const toggleForwarder = async () => {
    if (!transactionGate.current.tryEnter()) return;
    setIsForwarderLoading(true);
    try {
      if (isForwarderActive) {
        setDnsForwarderEnabled(false);
        setForwarder((prev) => (prev ? { ...prev, active: false } : null));
        await invoke('stop_doh_forwarder');
        const verified = await invoke<ForwarderStatus>('get_doh_forwarder_status');
        setForwarder(verified);
        setDnsForwarderEnabled(verified.active);
        appendLog(language === 'tr'
          ? '[DNS] DNS yönlendiricisinin durduğu ve sistem DNS ayarının geri yüklendiği doğrulandı.'
          : '[DNS] Verified that the DNS forwarder stopped and the system DNS setting was restored.', 'info');
      } else {
        setDnsForwarderEnabled(true);
        setForwarder((prev) => (prev ? { ...prev, active: true } : null));
        const st = await invoke<ForwarderStatus>('start_doh_forwarder', { watchdog });
        setForwarder(st);
        setDnsForwarderEnabled(st.active);
        appendLog(language === 'tr'
          ? `[DNS] DNS yönlendiricisi doğrulandı: ${st.protocol.toUpperCase()}, önbellek ${st.cache ? 'açık' : 'kapalı'}, reklam filtresi ${st.adblock ? 'açık' : 'kapalı'}, bağlantı gözlemcisi ${st.watchdogEnabled ? 'çalışıyor' : 'kapalı'}.`
          : `[DNS] DNS forwarder verified: ${st.protocol.toUpperCase()}, cache ${st.cache ? 'on' : 'off'}, ad filter ${st.adblock ? 'on' : 'off'}, connection watchdog ${st.watchdogEnabled ? 'running' : 'off'}.`, 'info');
      }
    } catch (e: any) {
      const verified = await invoke<ForwarderStatus>('get_doh_forwarder_status').catch(() => null);
      if (verified) {
        setForwarder(verified);
        setDnsForwarderEnabled(verified.active);
      }
      const msg = language === 'tr' ? `DNS yönlendiricisi işlemi başarısız: ${e}` : `DNS forwarder operation failed: ${e}`;
      appendLog(`[ERROR] ${msg}`, 'error');
      setToast({ message: msg, type: 'error' });
    } finally {
      setIsForwarderLoading(false);
      transactionGate.current.leave();
    }
  };

  const stopActiveForwarderIfNeeded = async (): Promise<boolean> => {
    if (!isForwarderActive) return true;
    if (!transactionGate.current.tryEnter()) return false;
    setIsForwarderLoading(true);
    try {
      setDnsForwarderEnabled(false);
      setForwarder((prev) => (prev ? { ...prev, active: false } : null));
      await invoke('stop_doh_forwarder');
      const verified = await invoke<ForwarderStatus>('get_doh_forwarder_status');
      setForwarder(verified);
      setDnsForwarderEnabled(verified.active);
      appendLog(language === 'tr'
        ? '[DNS] Sistem DNS sağlayıcısı değiştirilmeden önce yerel yönlendirici durduruldu ve önceki DNS geri yüklendi.'
        : '[DNS] The local forwarder was stopped and the previous DNS restored before changing the system DNS provider.', 'info');
      return true;
    } catch (error) {
      const actual = await invoke<ForwarderStatus>('get_doh_forwarder_status').catch(() => null);
      if (actual) {
        setForwarder(actual);
        setDnsForwarderEnabled(actual.active);
      }
      const msg = language === 'tr'
        ? `DNS sağlayıcısı değiştirilmedi; yönlendirici güvenli biçimde durdurulamadı: ${error}`
        : `DNS provider was not changed because the forwarder could not be stopped safely: ${error}`;
      appendLog(`[ERROR] ${msg}`, 'error');
      setToast({ message: msg, type: 'error' });
      return false;
    } finally {
      setIsForwarderLoading(false);
      transactionGate.current.leave();
    }
  };

  // Apply the selected DNS to the backend.
  const saveToBackend = async (id: string, primary?: string, secondary?: string): Promise<boolean> => {
    if (!transactionGate.current.tryEnter()) return false;
    setIsProviderLoading(true);
    try {
      const targetProvider = providers.find(p => p.id === id);
      const p = (primary ?? targetProvider?.primary)?.trim();
      const s = id === 'custom'
        ? (secondary?.trim() ?? '')
        : (secondary?.trim() || targetProvider?.secondary || p || '');

      if (!p) return false;

      const flow = await applyProviderAndRefresh(invoke, {
        primary: p,
        secondary: s,
      });
      setForwarder(flow.status);
      setDnsForwarderEnabled(flow.status.active);

      if (flow.error) throw flow.error;
      const res = flow.result;

      if (!res?.success) {
        console.error('DNS apply failed:', res?.error);
        // Re-sync on failure to restore correct UI state.
        setDnsSynced(false);
        await syncWithSystem();
        const msg = language === 'tr' ? `Sistem DNS ayarı uygulanamadı: ${res?.error}` : `System DNS setting could not be applied: ${res?.error}`;
        appendLog(`[ERROR] ${msg}`, 'error');
        setToast({ message: msg, type: 'error' });
        return false;
      } else {
        if (id === 'custom') {
          setDnsProviderSelection('custom', p, s);
        } else {
          setDnsProviderSelection(id);
        }
        appendLog(language === 'tr'
          ? `[DNS] Sistem DNS ayarı başarıyla uygulandı ve işletim sistemi tarafından kabul edildi: ${p}${s ? ` / ${s}` : ''}.`
          : `[DNS] System DNS setting was applied and accepted by the operating system: ${p}${s ? ` / ${s}` : ''}.`, 'info');
        return true;
      }
    } catch (err) {
      console.error('Invoke error:', err);
      const msg = language === 'tr' ? `Sistem DNS ayarı doğrulanamadı: ${err}` : `System DNS setting could not be verified: ${err}`;
      appendLog(`[ERROR] ${msg}`, 'error');
      setToast({ message: msg, type: 'error' });
      return false;
    } finally {
      setIsProviderLoading(false);
      transactionGate.current.leave();
    }
  };

  const handleSelect = async (id: string) => {
    if (id === 'custom') {
      setCustomPrimaryDraft(customPrimary);
      setCustomSecondaryDraft(customSecondary);
      setCustomEditorOpen(true);
      return;
    }
    if (id === selectedId && !isForwarderActive && dnsSynced) return;
    if (!(await stopActiveForwarderIfNeeded())) return;
    if (await saveToBackend(id)) setCustomEditorOpen(false);
  };

  const handleCustomSave = async () => {
    const p = customPrimaryDraft.trim();
    const s = customSecondaryDraft.trim();
    if (!isValidPlainDnsIpv4(p)) {
      setToast({
        message: language === 'tr' ? 'Geçerli bir birincil IPv4 DNS adresi girin.' : 'Enter a valid primary IPv4 DNS address.',
        type: 'error',
      });
      return;
    }
    if (s && !isValidPlainDnsIpv4(s)) {
      setToast({
        message: language === 'tr' ? 'Geçerli bir ikincil IPv4 DNS adresi girin veya boş bırakın.' : 'Enter a valid secondary IPv4 DNS address or leave it blank.',
        type: 'error',
      });
      return;
    }
    if (!(await stopActiveForwarderIfNeeded())) return;
    if (await saveToBackend('custom', p, s)) {
      setCustomEditorOpen(false);
    }
  };

  return (
    <motion.div
      initial={{ opacity: 0, scale: 0.98 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ duration: 0.2, ease: 'easeOut' }}
      className={styles.view}
    >
      <header className={styles.header}>
        <div className={styles.titleRow}>
          <h2 className={styles.title}>{t.dnsProvider}</h2>
          {!dnsSynced && providers.length === 0 && (
            <RefreshCw className={styles.spin} size={16} color="#5c7cfa" />
          )}
        </div>
        <p className={styles.subtitle}>{t.dnsAutoSaveDesc}</p>
      </header>

      {/* F8: DoH Forwarder Banner */}
      <div className={styles.forwarderBanner}>
        <div className={styles.fwInfo}>
          <ShieldCheck size={18} color={isForwarderActive ? "var(--color-success-light)" : "var(--color-text-secondary)"} />
          <div>
            <strong>{t.localDnsForwarder}</strong>
            <span>{isForwarderActive ? t.forwarderActiveDesc.replace('{protocol}', dnsProtocol.toUpperCase()) : t.forwarderInactiveDesc}</span>
          </div>
        </div>
        <button
          type="button"
          className={`${styles.fwToggle} ${isForwarderActive ? styles.fwActive : ""}`}
          onClick={toggleForwarder}
          disabled={isForwarderLoading || isProviderLoading}
        >
          {isForwarderLoading || isProviderLoading ? "..." : isForwarderActive ? t.stopForwarder : t.startForwarder}
        </button>
      </div>

      {/* Forwarder Configuration Panel */}
      <div className={styles.configPanel}>
        <h3 className={styles.panelTitle}>{t.forwarderConfig}</h3>
        <div className={styles.configGrid}>
          {/* Protocol Selection */}
          <div className={styles.configItem}>
            <label className={styles.configLabel}>{t.transportProtocol}</label>
            <CustomSelect
              value={dnsProtocol}
              ariaLabel={t.transportProtocol}
              disabled={isForwarderLoading || isProviderLoading}
              options={[
                { value: 'doh', label: 'DNS over HTTPS (DoH)', description: language === 'tr' ? 'HTTPS üzerinden şifreli DNS' : 'Encrypted DNS over HTTPS' },
                { value: 'dot', label: 'DNS over TLS (DoT)', description: language === 'tr' ? 'TLS üzerinden şifreli DNS' : 'Encrypted DNS over TLS' },
              ]}
              onChange={(val) => {
                if (val === dnsProtocol) return;
                const accepted = setDnsProtocol(val);
                if (!accepted) {
                  setToast({
                    message: language === 'tr'
                      ? 'SOCKS5 proxy etkinken DoT seçilemez; önce proxy ayarını temizleyin.'
                      : 'DoT cannot be selected while SOCKS5 is configured; clear the proxy first.',
                    type: 'error',
                  });
                }
              }}
            />
          </div>

          {/* AdBlock Toggle */}
          <div className={styles.configItemRow}>
            <div className={styles.toggleText}>
              <span className={styles.toggleTitle}>{t.localAdblock}</span>
              <span className={styles.toggleDesc}>{t.localAdblockDesc}</span>
            </div>
            <Toggle
              checked={dnsAdBlock}
              disabled={isForwarderLoading || isProviderLoading}
              ariaLabel={t.localAdblock}
              onChange={setDnsAdBlock}
            />
          </div>

          {/* DNS Cache Toggle */}
          <div className={styles.configItemRow}>
            <div className={styles.toggleText}>
              <span className={styles.toggleTitle}>{t.dnsCache}</span>
              <span className={styles.toggleDesc}>{t.dnsCacheDesc}</span>
            </div>
            <Toggle
              checked={dnsCache}
              disabled={isForwarderLoading || isProviderLoading}
              ariaLabel={t.dnsCache}
              onChange={setDnsCache}
            />
          </div>
        </div>
      </div>

      <div className={styles.grid}>
        {providers.map((p) => (
          <button
            type="button"
            key={p.id}
            className={`${styles.card} ${selectedId === p.id ? styles.selected : ''}`}
            onClick={() => handleSelect(p.id)}
            disabled={isForwarderLoading || isProviderLoading}
          >
            {selectedId === p.id && (
              <motion.div layoutId="activeCheck" className={styles.badge}>
                <Check size={12} strokeWidth={3} />
              </motion.div>
            )}
            <div className={styles.icon}>{DnsIcons[p.id.toLowerCase()] ?? DnsIcons.google}</div>
            <div className={styles.name}>{p.name}</div>
            <div className={styles.ip}>{p.primary}</div>
          </button>
        ))}

        <button
          type="button"
          className={`${styles.card} ${selectedId === 'custom' ? styles.selected : (customEditorOpen ? styles.editing : '')}`}
          onClick={() => handleSelect('custom')}
          disabled={isForwarderLoading || isProviderLoading}
        >
          {selectedId === 'custom' && (
            <div className={styles.badge}><Check size={12} strokeWidth={3} /></div>
          )}
          <div className={styles.icon}>{DnsIcons.custom}</div>
          <div className={styles.name}>{t.customDnsEntry}</div>
          <div className={styles.ip}>{t.manualEntry}</div>
        </button>
      </div>

      <AnimatePresence>
        {customEditorOpen && (
          <motion.div
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 8 }}
            transition={{ duration: 0.18, ease: 'easeOut' }}
            className={styles.customPanel}
          >
            <div className={styles.customLeft}>
              <div className={styles.customDot} />
              <div className={styles.customText}>
                <span className={styles.customTitle}>{t.customDnsSetup}</span>
                <div className={styles.customInputs}>
                  <input
                    type="text"
                    placeholder={language === 'tr' ? 'Birincil DNS' : 'Primary DNS'}
                    value={customPrimaryDraft}
                    onChange={(e) => setCustomPrimaryDraft(e.target.value)}
                  />
                  <input
                    type="text"
                    placeholder={language === 'tr' ? 'İkincil DNS' : 'Secondary DNS'}
                    value={customSecondaryDraft}
                    onChange={(e) => setCustomSecondaryDraft(e.target.value)}
                  />
                </div>
              </div>
            </div>
            
            <div className={styles.customActions}>
              <button
                type="button"
                className={styles.cancelBtn}
                onClick={() => {
                  setCustomPrimaryDraft(customPrimary);
                  setCustomSecondaryDraft(customSecondary);
                  setCustomEditorOpen(false);
                }}
                disabled={isForwarderLoading || isProviderLoading}
              >
                <X size={14} /> {t.cancel}
              </button>
              <button
                type="button"
                className={styles.saveBtn}
                onClick={() => void handleCustomSave()}
                disabled={!customPrimaryDraft.trim() || isForwarderLoading || isProviderLoading}
              >
                <Check size={14} /> {t.save}
              </button>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      <Toast
        floating
        message={toast.message}
        type={toast.type}
        onDismiss={() => setToast((prev) => ({ ...prev, message: null }))}
      />
    </motion.div>
  );
}
