import { useEffect, useState } from 'react';
import { useShallow } from 'zustand/react/shallow';
import { useEngineStore } from '../store/engineStore';
import { X, Plus, CheckCircle, AlertTriangle, Info } from 'lucide-react';
import { translations } from '../utils/translations';
import { motion, AnimatePresence } from 'framer-motion';
import styles from './PatternView.module.css';
import { CustomSelect } from '../components/CustomSelect/CustomSelect';
import { isValidDomain, sanitizeDomainInput } from '../utils/domainValidation';

export function PatternView() {
  const {
    bypassMode,
    whitelistDomains,
    blacklistDomains,
    setBypassMode,
    setWhitelistDomains,
    setBlacklistDomains,
    appendLog,
    language,
  } = useEngineStore(
    useShallow((s) => ({
      bypassMode: s.bypassMode,
      whitelistDomains: s.whitelistDomains,
      blacklistDomains: s.blacklistDomains,
      setBypassMode: s.setBypassMode,
      setWhitelistDomains: s.setWhitelistDomains,
      setBlacklistDomains: s.setBlacklistDomains,
      appendLog: s.appendLog,
      language: s.language,
    })),
  );

  const t = translations[language];
  const isTr = language === 'tr';

  const [newDomain, setNewDomain] = useState('');
  const [inputError, setInputError] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<'all' | 'whitelist' | 'blacklist'>(bypassMode);

  useEffect(() => {
    setViewMode((prev) => {
      // Keep the empty whitelist draft open so users can add their first domain cleanly.
      if (prev === 'whitelist' && bypassMode === 'all' && whitelistDomains.length === 0) {
        return prev;
      }
      return bypassMode;
    });
  }, [bypassMode, whitelistDomains.length]);

  const handleModeChange = (nextMode: 'all' | 'whitelist' | 'blacklist') => {
    setInputError(null);
    setViewMode(nextMode);
    if (nextMode === 'whitelist' && whitelistDomains.length === 0) {
      return;
    }
    setBypassMode(nextMode);
  };

  const addDomain = () => {
    const sanitized = sanitizeDomainInput(newDomain);
    if (!sanitized) return;

    if (!isValidDomain(sanitized)) {
      const msg = isTr
        ? `“${sanitized}” geçerli bir alan adı değil (örn. example.com).`
        : `“${sanitized}” is not a valid domain (e.g. example.com).`;
      setInputError(msg);
      appendLog(`[ERROR] ${msg}`, 'error');
      return;
    }

    if (viewMode === 'whitelist') {
      if (whitelistDomains.includes(sanitized)) {
        setInputError(isTr ? `“${sanitized}” zaten beyaz listede.` : `“${sanitized}” is already in the whitelist.`);
        return;
      }
      const next = [...whitelistDomains, sanitized];
      setWhitelistDomains(next);
      if (bypassMode !== 'whitelist') {
        setBypassMode('whitelist');
      }
    } else {
      if (blacklistDomains.includes(sanitized)) {
        setInputError(isTr ? `“${sanitized}” zaten kara listede.` : `“${sanitized}” is already in the blacklist.`);
        return;
      }
      const next = [...blacklistDomains, sanitized];
      setBlacklistDomains(next);
      if (bypassMode !== 'blacklist') {
        setBypassMode('blacklist');
      }
    }
    setInputError(null);
    setNewDomain('');
  };

  const removeDomain = (idx: number) => {
    setInputError(null);
    if (viewMode === 'whitelist') {
      const next = whitelistDomains.filter((_, i) => i !== idx);
      setWhitelistDomains(next);
      if (next.length === 0 && bypassMode === 'whitelist') {
        setBypassMode('all');
      }
    } else {
      const next = blacklistDomains.filter((_, i) => i !== idx);
      setBlacklistDomains(next);
    }
  };

  const activeDomains = viewMode === 'whitelist' ? whitelistDomains : blacklistDomains;
  const modeOptions = [
    { value: 'all' as const, label: t.bypassAll, description: t.bypassAllDesc },
    { value: 'whitelist' as const, label: t.onlyWhitelist, description: t.onlyWhitelistDesc },
    { value: 'blacklist' as const, label: t.excludeBlacklist, description: t.excludeBlacklistDesc },
  ];

  return (
    <motion.div
      initial={{ opacity: 0, scale: 0.98 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ duration: 0.2, ease: 'easeOut' }}
      className={styles.container}
    >
      <header className={styles.header}>
        <h2 className={styles.title}>{t.bypassPatternControl}</h2>
        <p className={styles.subtitle}>
          {t.bypassPatternDesc}
        </p>
      </header>

      {/* Mode Selection Dropdown */}
      <div className={styles.selectWrapper}>
        <label className={styles.selectLabel}>{isTr ? 'Bypass Modu Seçin' : 'Select Bypass Mode'}</label>
        <CustomSelect
          value={viewMode}
          options={modeOptions}
          ariaLabel={isTr ? 'Bypass modu' : 'Bypass mode'}
          onChange={handleModeChange}
        />
      </div>

      {/* Domain List Manager Section */}
      <AnimatePresence mode="wait">
        {viewMode !== 'all' && (
          <motion.div
            key={viewMode}
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -10 }}
            transition={{ duration: 0.2 }}
            className={styles.managerSection}
          >
            {viewMode === 'whitelist' && whitelistDomains.length === 0 && (
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8,
                  padding: '8px 12px',
                  borderRadius: 8,
                  fontSize: '0.8rem',
                  background: 'var(--color-accent-dim)',
                  border: '1px solid var(--color-border-accent)',
                  color: 'var(--color-accent-light)',
                }}
              >
                <Info size={14} />
                <span>
                  {isTr
                    ? 'Beyaz liste modunu etkinleştirmek için en az bir alan adı ekleyin. Şu an tüm siteler aktif.'
                    : 'Add at least one domain to activate Whitelist mode. All sites are currently active.'}
                </span>
              </div>
            )}

            <div className={styles.managerHeader}>
              <span className={styles.managerLabel}>
                {viewMode === 'whitelist' ? t.whitelistDomains : t.blacklistDomains}
              </span>
              <span className={styles.badge}>
                {activeDomains.length} {isTr ? 'alan adı listelendi' : `domain${activeDomains.length !== 1 ? 's' : ''} listed`}
              </span>
            </div>

            {/* Input to add domain */}
            <div className={styles.inputRow}>
              <input
                type="text"
                className={styles.input}
                value={newDomain}
                onChange={(e) => {
                  setNewDomain(e.target.value);
                  if (inputError) setInputError(null);
                }}
                placeholder="example.com"
                onKeyDown={(e) => { if (e.key === 'Enter') addDomain(); }}
              />
              <button type="button" className={styles.addBtn} onClick={addDomain} disabled={!newDomain.trim()}>
                <Plus size={16} />
                <span>{isTr ? 'Ekle' : 'Add'}</span>
              </button>
            </div>

            {inputError && (
              <span style={{ fontSize: '0.78rem', color: 'var(--color-error-light)' }}>
                {inputError}
              </span>
            )}

            {/* Domains List View (Scrollable) */}
            <div className={styles.listContainer}>
              {activeDomains.length === 0 ? (
                <div className={styles.emptyList}>
                  {isTr ? 'Henüz hiçbir alan adı eklenmemiş.' : 'No domains added yet.'}
                </div>
              ) : (
                activeDomains.map((domain, idx) => {
                  const isValid = isValidDomain(domain);
                  return (
                    <div key={`${domain}-${idx}`} className={styles.listItem}>
                      <div className={styles.domainInfo}>
                        {isValid ? (
                          <div className={`${styles.statusBadge} ${styles.valid}`}>
                            <CheckCircle size={12} />
                            <span>{isTr ? 'Geçerli' : 'Valid'}</span>
                          </div>
                        ) : (
                          <div className={`${styles.statusBadge} ${styles.invalid}`}>
                            <AlertTriangle size={12} />
                            <span>{isTr ? 'Geçersiz' : 'Invalid'}</span>
                          </div>
                        )}
                        <span className={styles.domainName}>{domain}</span>
                      </div>
                      <button type="button" className={styles.removeBtn} onClick={() => removeDomain(idx)} aria-label={t.remove}>
                        <X size={14} />
                      </button>
                    </div>
                  );
                })
              )}
            </div>

            <span className={styles.helperText}>
              {t.wildcardHelper}
            </span>
          </motion.div>
        )}
      </AnimatePresence>
    </motion.div>
  );
}
