import { Ghost } from 'lucide-react';
import styles from '../../../views/AdvancedView.module.css';
import { Toggle } from '../ui/Toggle';
import { useEngineStore } from '../../../store/engineStore';
import type { AdvancedConfig } from '../../../store/engineStore';

interface Props {
  config: AdvancedConfig;
  update: <K extends keyof AdvancedConfig>(key: K, value: AdvancedConfig[K]) => void;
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
    value: 'hopbyhop',
    label: 'HopByHop',
    descEn: 'IPv6: Adds Hop-by-Hop options to bypass filtering. (--dpi-desync-fooling=hopbyhop)',
    descTr: 'IPv6: Filtreyi aşmak için Hop-by-Hop seçeneklerini ekler. (--dpi-desync-fooling=hopbyhop)',
  },
  {
    value: 'hopbyhop2',
    label: 'HopByHop2',
    descEn: 'IPv6: Uses the second Hop-by-Hop fooling variant. (--dpi-desync-fooling=hopbyhop2)',
    descTr: 'IPv6: İkinci Hop-by-Hop yanıltma varyantını kullanır. (--dpi-desync-fooling=hopbyhop2)',
  },
  {
    value: 'ts',
    label: 'Timestamp',
    descEn: 'Applies TCP timestamp-based fooling. (--dpi-desync-fooling=ts)',
    descTr: 'TCP zaman damgası tabanlı yanıltma uygular. (--dpi-desync-fooling=ts)',
  },
];

export function EvasionFoolingCard({ config: c, update }: Props) {
  const language = useEngineStore((s) => s.language);
  const isTr = language === 'tr';

  const handleToggleFlag = (flag: string) => {
    const active = c.desyncFooling.includes(flag);
    const next = active
      ? c.desyncFooling.filter((f: string) => f !== flag)
      : [...c.desyncFooling, flag];
    update('desyncFooling', next);
  };

  return (
    <div className={styles.card}>
      <div className={styles.cardHeader}>
        <Ghost size={18} className={styles.cardIcon} />
        <h3>{isTr ? 'Atlatma & Yanıltma Seçenekleri' : 'Evasion & Fooling Options'}</h3>
      </div>
      <div className={styles.settingsList}>
        {FOOLING_FLAGS.map((flag) => {
          const isChecked = c.desyncFooling.includes(flag.value);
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
