import { Shield } from 'lucide-react';
import styles from '../../../views/AdvancedView.module.css';
import { Toggle } from '../../Toggle/Toggle';
import { NumberInput } from '../ui/NumberInput';
import { useEngineStore } from '../../../store/engineStore';
import type { AdvancedCapabilities, AdvancedConfigCandidate } from '../../../types/advanced';

interface Props {
  config: AdvancedConfigCandidate;
  capabilities: AdvancedCapabilities | null;
  update: <K extends keyof AdvancedConfigCandidate>(key: K, value: AdvancedConfigCandidate[K]) => void;
}

export function PacketTrafficCard({ config: c, capabilities, update }: Props) {
  const language = useEngineStore((s) => s.language);
  const isTr = language === 'tr';

  const autoTtlCap = capabilities?.options.autoTtl;
  const fixedTtlCap = capabilities?.options.fixedTtl;
  const repeatsCap = capabilities?.options.repeats;
  const windowSizeCap = capabilities?.options.windowSize;

  const showAutoTtl = !autoTtlCap || autoTtlCap.state !== 'unsupported';
  const showFixedTtl = (!fixedTtlCap || fixedTtlCap.state !== 'unsupported') && c.ttlMode !== 'auto';
  const showRepeats = !repeatsCap || repeatsCap.state !== 'unsupported';
  const showWindowSize = !windowSizeCap || windowSizeCap.state !== 'unsupported';

  if (!showAutoTtl && !showFixedTtl && !showRepeats && !showWindowSize) {
    return null;
  }

  const parsedWindowSize = c.windowSize ? parseInt(c.windowSize, 10) : 0;

  return (
    <div className={styles.card}>
      <div className={styles.cardHeader}>
        <Shield size={18} className={styles.cardIcon} />
        <h3>{isTr ? 'Paket & Trafik Ayarları' : 'Packet & Traffic'}</h3>
      </div>
      <div className={styles.settingsList}>
        {showAutoTtl && (
          <div className={styles.settingRow}>
            <div className={styles.settingInfo}>
              <label>{isTr ? 'Otomatik TTL' : 'Auto TTL'}</label>
              <span>{isTr ? 'Hedef için otomatik olarak güvenli bir sahte TTL seçer. (--dpi-desync-autottl)' : 'Automatically pick a safe fake TTL for the target. (--dpi-desync-autottl)'}</span>
            </div>
            <Toggle
              checked={c.ttlMode === 'auto'}
              ariaLabel={isTr ? 'Otomatik TTL' : 'Auto TTL'}
              onChange={(enabled) => {
                update('ttlMode', enabled ? 'auto' : 'default');
                if (enabled) update('ttlValue', undefined);
              }}
            />
          </div>
        )}

        {showFixedTtl && (
          <div className={styles.settingRow}>
            <div className={styles.settingInfo}>
              <label>{isTr ? 'Sahte TTL (Fake TTL)' : 'Fake TTL'}</label>
              <span>{isTr ? 'Sahte paket yaşam süresi (katı sağlayıcılar için 3-8 önerilir). (--dpi-desync-ttl)' : 'Fake packet life (3-8 is recommended for strict ISPs). (--dpi-desync-ttl)'}</span>
            </div>
            <NumberInput
              value={c.ttlValue ?? 0}
              min={0}
              max={255}
              ariaLabel={isTr ? 'Sahte TTL (Fake TTL)' : 'Fake TTL'}
              onChange={(v) => {
                if (v <= 0) {
                  update('ttlMode', 'default');
                  update('ttlValue', undefined);
                } else {
                  update('ttlMode', 'fixed');
                  update('ttlValue', v);
                }
              }}
            />
          </div>
        )}

        {showRepeats && (
          <div className={styles.settingRow}>
            <div className={styles.settingInfo}>
              <label>{isTr ? 'Tekrarlama Sayısı (Repeats)' : 'Desync Repeats'}</label>
              <span>{isTr ? 'Paket manipülasyonunun kaç kez tekrarlanacağı. (--dpi-desync-repeats)' : 'How many times desync manipulation is repeated. (--dpi-desync-repeats)'}</span>
            </div>
            <NumberInput
              value={c.repeats ?? 0}
              min={0}
              max={20}
              ariaLabel={isTr ? 'Tekrarlama Sayısı (Repeats)' : 'Desync Repeats'}
              onChange={(v) => update('repeats', v <= 0 ? undefined : v)}
            />
          </div>
        )}

        {showWindowSize && (
          <div className={styles.settingRow}>
            <div className={styles.settingInfo}>
              <label>{isTr ? 'TCP Pencere Boyutu' : 'TCP Receiver Window'}</label>
              <span>{isTr ? 'Sunucudan gelen veriyi küçültmek için alıcı penceresini ayarlar. (--wssize)' : 'Adjust the receive window to reduce server-to-client chunks. (--wssize)'}</span>
            </div>
            <NumberInput
              value={Number.isFinite(parsedWindowSize) ? parsedWindowSize : 0}
              min={0}
              max={65535}
              ariaLabel={isTr ? 'TCP Pencere Boyutu' : 'TCP Receiver Window'}
              onChange={(v) => update('windowSize', v <= 0 ? undefined : String(v))}
            />
          </div>
        )}
      </div>
    </div>
  );
}
