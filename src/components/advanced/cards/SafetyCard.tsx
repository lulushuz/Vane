import { useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import styles from '../../../views/AdvancedView.module.css';
import { Toggle } from '../../Toggle/Toggle';
import { useShallow } from 'zustand/react/shallow';
import { useEngineStore } from '../../../store/engineStore';
import { translations } from '../../../utils/translations';

export function SafetyCard() {
  const {
    killSwitch,
    watchdog,
    setKillSwitch,
    setWatchdog,
    language,
  } = useEngineStore(
    useShallow((s) => ({
      killSwitch: s.killSwitch,
      watchdog: s.watchdog,
      setKillSwitch: s.setKillSwitch,
      setWatchdog: s.setWatchdog,
      language: s.language,
    })),
  );

  const [isKillSwitchLoading, setIsKillSwitchLoading] = useState(false);
  const [isWatchdogLoading, setIsWatchdogLoading] = useState(false);
  const t = translations[language];

  const handleKillSwitch = async (next: boolean) => {
    if (isKillSwitchLoading) return;
    setIsKillSwitchLoading(true);
    try {
      await setKillSwitch(next);
    } finally {
      setIsKillSwitchLoading(false);
    }
  };

  const handleWatchdog = async (next: boolean) => {
    if (isWatchdogLoading) return;
    setIsWatchdogLoading(true);
    try {
      await setWatchdog(next);
    } finally {
      setIsWatchdogLoading(false);
    }
  };

  return (
    <div className={styles.card}>
      <div className={styles.cardHeader}>
        <ShieldCheck size={18} className={styles.cardIcon} />
        <h3>{t.privacySecurity}</h3>
      </div>
      <div className={styles.settingsList}>
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{t.dnsLeakProtection}</label>
            <span>{t.dnsLeakProtectionDesc}</span>
          </div>
          <Toggle
            checked={killSwitch}
            disabled={isKillSwitchLoading}
            onChange={(next) => void handleKillSwitch(next)}
            ariaLabel={t.dnsLeakProtection}
          />
        </div>

        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{t.watchdog}</label>
            <span>{t.watchdogDesc}</span>
          </div>
          <Toggle
            checked={watchdog}
            disabled={isWatchdogLoading}
            onChange={(next) => void handleWatchdog(next)}
            ariaLabel={t.watchdog}
          />
        </div>
      </div>
    </div>
  );
}
