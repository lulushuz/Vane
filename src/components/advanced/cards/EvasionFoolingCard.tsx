import { Ghost } from 'lucide-react';
import styles from '../../../views/AdvancedView.module.css';
import { Toggle } from '../../Toggle/Toggle';
import { useEngineStore } from '../../../store/engineStore';
import type { AdvancedCapabilities, AdvancedConfigCandidate } from '../../../types/advanced';

interface Props {
  config: AdvancedConfigCandidate;
  capabilities: AdvancedCapabilities | null;
  update: <K extends keyof AdvancedConfigCandidate>(key: K, value: AdvancedConfigCandidate[K]) => void;
}

const FOOLING_FLAGS = [
  {
    value: 'badseq',
    label: 'BadSeq',
    descEn: 'Sends fake packets with an invalid sequence number. (--dpi-desync-fooling=badseq)',
    descTr: 'Geçersiz sıra numarasıyla sahte paket gönderir. (--dpi-desync-fooling=badseq)',
  },
  {
    value: 'badsum',
    label: 'BadSum',
    descEn: 'Generates invalid TCP checksums for fake packets. (--dpi-desync-fooling=badsum)',
    descTr: 'Sahte paketler için geçersiz TCP sağlama toplamı üretir. (--dpi-desync-fooling=badsum)',
  },
  {
    value: 'md5sig',
    label: 'MD5Sig',
    descEn: 'Sets the TCP MD5 signature option to fool simple DPI. (--dpi-desync-fooling=md5sig)',
    descTr: 'Basit DPI sistemlerini yanıltmak için TCP MD5 imza seçeneğini ekler. (--dpi-desync-fooling=md5sig)',
  },
  {
    value: 'datanoack',
    label: 'DataNoAck',
    descEn: 'Sends payload immediately without waiting for ACK. (--dpi-desync-fooling=datanoack)',
    descTr: 'ACK beklemeden veriyi doğrudan gönderir. (--dpi-desync-fooling=datanoack)',
  },
  {
    value: 'ts',
    label: 'Timestamp',
    descEn: 'Applies TCP timestamp-based fooling. (--dpi-desync-fooling=ts)',
    descTr: 'TCP zaman damgası tabanlı yanıltma uygular. (--dpi-desync-fooling=ts)',
  },
];

export function EvasionFoolingCard({ config: c, capabilities, update }: Props) {
  const language = useEngineStore((s) => s.language);
  const isTr = language === 'tr';

  if (capabilities && capabilities.options.fooling.state === 'unsupported') {
    return null;
  }

  const handleToggleFlag = (flag: string) => {
    const active = c.fooling.includes(flag);
    const next = active
      ? c.fooling.filter((f) => f !== flag)
      : [...c.fooling, flag];
    update('fooling', next);
  };

  return (
    <div className={styles.card}>
      <div className={styles.cardHeader}>
        <Ghost size={18} className={styles.cardIcon} />
        <h3>{isTr ? 'Atlatma & Yanıltma Seçenekleri' : 'Evasion & Fooling Options'}</h3>
      </div>
      <div className={styles.settingsList}>
        {FOOLING_FLAGS.map((flag) => {
          const isChecked = c.fooling.includes(flag.value);
          return (
            <div key={flag.value} className={styles.settingRow}>
              <div className={styles.settingInfo}>
                <label>{flag.label}</label>
                <span>{isTr ? flag.descTr : flag.descEn}</span>
              </div>
              <Toggle
                checked={isChecked}
                onChange={() => handleToggleFlag(flag.value)}
                ariaLabel={flag.label}
              />
            </div>
          );
        })}
      </div>
    </div>
  );
}
