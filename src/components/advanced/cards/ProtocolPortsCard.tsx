import { useEffect, useState } from 'react';
import { Radio } from 'lucide-react';
import styles from '../../../views/AdvancedView.module.css';
import { Toggle } from '../../Toggle/Toggle';
import { useEngineStore } from '../../../store/engineStore';
import type { AdvancedCapabilities, AdvancedConfigCandidate } from '../../../types/advanced';

interface Props {
  config: AdvancedConfigCandidate;
  capabilities: AdvancedCapabilities | null;
  update: <K extends keyof AdvancedConfigCandidate>(key: K, value: AdvancedConfigCandidate[K]) => void;
}

export function ProtocolPortsCard({ config: c, capabilities, update }: Props) {
  const language = useEngineStore((s) => s.language);
  const isTr = language === 'tr';

  const tcpCap = capabilities?.traffic.tcpFiltering;
  const customTcpCap = capabilities?.traffic.customTcpPorts;
  const udpCap = capabilities?.traffic.udpFiltering;
  const customUdpCap = capabilities?.traffic.customUdpPorts;

  const showTcp =
    (!tcpCap || tcpCap.state !== 'unsupported') &&
    (!customTcpCap || customTcpCap.state !== 'unsupported');
  const showUdp =
    (!udpCap || udpCap.state !== 'unsupported') &&
    (!customUdpCap || customUdpCap.state !== 'unsupported');

  if (!showTcp && !showUdp) {
    return null;
  }

  const [udpEnabled, setUdpEnabled] = useState(c.udpPorts.trim().length > 0);
  const hasUdpText = c.udpPorts.trim().length > 0;

  useEffect(() => {
    if (hasUdpText) {
      setUdpEnabled(true);
    }
  }, [hasUdpText]);

  const tcpExperimental = tcpCap?.state === 'experimental' || customTcpCap?.state === 'experimental';
  const udpExperimental = udpCap?.state === 'experimental' || customUdpCap?.state === 'experimental';

  return (
    <div className={styles.card}>
      <div className={styles.cardHeader}>
        <Radio size={18} className={styles.cardIcon} />
        <h3>{isTr ? 'Protokol & Port Ayarları' : 'Protocol & Ports'}</h3>
      </div>
      <div className={styles.settingsList}>
        {showUdp && (
          <>
            <div className={styles.settingRow}>
              <div className={styles.settingInfo}>
                <label>
                  {isTr ? 'QUIC / UDP İşleme' : 'QUIC / UDP Handling'}
                  {udpExperimental ? (isTr ? ' (Deneysel)' : ' (Experimental)') : ''}
                </label>
                <span>
                  {isTr ? 'UDP trafiğini desync tüneline dahil et. (--wf-udp)' : 'Include UDP traffic in bypass. (--wf-udp)'}
                  {udpExperimental && udpCap?.reason ? ` — ${udpCap.reason}` : ''}
                </span>
              </div>
              <Toggle
                checked={udpEnabled}
                ariaLabel={isTr ? 'QUIC / UDP İşleme' : 'QUIC / UDP Handling'}
                onChange={(enabled) => {
                  setUdpEnabled(enabled);
                  update('udpPorts', enabled ? (c.udpPorts.trim() || '443') : '');
                }}
              />
            </div>

            {udpEnabled && (
              <div className={styles.settingRow}>
                <div className={styles.settingInfo}>
                  <label>{isTr ? 'UDP Portları' : 'UDP Ports'}</label>
                  <span>{isTr ? 'Virgülle ayrılmış port veya aralık (örn: 443,50000-65535). (--wf-udp)' : 'Comma-separated ports or ranges (e.g. 443,50000-65535). (--wf-udp)'}</span>
                </div>
                <input
                  type="text"
                  className={styles.textInput}
                  value={c.udpPorts}
                  aria-label={isTr ? 'UDP Portları' : 'UDP Ports'}
                  onChange={(e) => update('udpPorts', e.target.value)}
                  inputMode="numeric"
                  pattern="[0-9, -]+"
                  placeholder="443"
                />
              </div>
            )}
          </>
        )}

        {showTcp && (
          <div className={styles.settingRow}>
            <div className={styles.settingInfo}>
              <label>
                {isTr ? 'TCP Portları' : 'TCP Ports'}
                {tcpExperimental ? (isTr ? ' (Deneysel)' : ' (Experimental)') : ''}
              </label>
              <span>
                {isTr ? 'Yönlendirme motoruna girecek TCP portları (virgülle ayırın). (--wf-tcp)' : 'TCP ports to enter the bypass engine (comma separated). (--wf-tcp)'}
                {tcpExperimental && tcpCap?.reason ? ` — ${tcpCap.reason}` : ''}
              </span>
            </div>
            <input
              type="text"
              className={styles.textInput}
              value={c.tcpPorts}
              aria-label={isTr ? 'TCP Portları' : 'TCP Ports'}
              onChange={(e) => update('tcpPorts', e.target.value)}
              inputMode="numeric"
              pattern="[0-9, -]+"
              placeholder="80,443"
            />
          </div>
        )}
      </div>
    </div>
  );
}
