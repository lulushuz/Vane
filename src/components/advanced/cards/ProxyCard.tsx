import { Network } from 'lucide-react';
import styles from '../../../views/AdvancedView.module.css';
import { useShallow } from 'zustand/react/shallow';
import { useEngineStore } from '../../../store/engineStore';
import { maskProxyCredentialsInText } from '../../../store/persistence';
import { translations } from '../../../utils/translations';
import { useEffect, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';

export function ProxyCard() {
  const {
    proxySocks5,
    setProxySocks5,
    language,
    appendLog,
    dnsProtocol,
  } = useEngineStore(
    useShallow((s) => ({
      proxySocks5: s.proxySocks5,
      setProxySocks5: s.setProxySocks5,
      language: s.language,
      appendLog: s.appendLog,
      dnsProtocol: s.dnsProtocol,
    })),
  );

  const t = translations[language];
  const [draft, setDraft] = useState(proxySocks5);
  const [isSaving, setIsSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => setDraft(proxySocks5), [proxySocks5]);

  const saveProxy = async () => {
    if (isSaving) return;
    if (draft.trim() === proxySocks5.trim()) {
      setErrorMsg(null);
      return;
    }
    setIsSaving(true);
    setErrorMsg(null);
    try {
      const verified = await invoke<string>('validate_socks5_proxy', { proxy: draft });
      if (verified && dnsProtocol === 'dot') {
        throw new Error(language === 'tr' ? 'Önce DNS protokolünü DoH olarak seçin.' : 'Select DoH as the DNS protocol first.');
      }
      const applied = await setProxySocks5(verified);
      const current = useEngineStore.getState().proxySocks5;
      setDraft(applied ? verified : current);
      if (!applied) {
        setErrorMsg(language === 'tr'
          ? 'SOCKS5 proxy uygulanamadı; önceki ayar korundu.'
          : 'SOCKS5 proxy could not be applied; previous value preserved.');
      }
    } catch (error) {
      const current = useEngineStore.getState().proxySocks5;
      setDraft(current);
      const safeError = maskProxyCredentialsInText(String(error));
      setErrorMsg(safeError);
      appendLog(language === 'tr'
        ? `[ERROR] SOCKS5 proxy kaydedilmedi: ${safeError}`
        : `[ERROR] SOCKS5 proxy was not saved: ${safeError}`, 'error');
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <div className={styles.card}>
      <div className={styles.cardHeader}>
        <Network size={18} className={styles.cardIcon} style={{ color: 'var(--color-success)' }} />
        <h3>{t.proxy}</h3>
      </div>
      <div className={styles.settingsList}>
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{t.socks5Proxy}</label>
            <span>{t.socks5ProxyDesc}</span>
            {errorMsg && (
              <span style={{ color: 'var(--color-error-light)', marginTop: 2 }}>{errorMsg}</span>
            )}
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <input
              type="text"
              className={styles.textInput}
              value={draft}
              disabled={isSaving}
              onChange={(e) => {
                setDraft(e.target.value);
                if (errorMsg) setErrorMsg(null);
              }}
              onBlur={() => void saveProxy()}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  void saveProxy();
                }
              }}
              placeholder="127.0.0.1:9050"
            />
            <button
              type="button"
              className={styles.actionBtn}
              disabled={isSaving || draft.trim() === proxySocks5.trim()}
              onClick={() => void saveProxy()}
            >
              {t.save}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
