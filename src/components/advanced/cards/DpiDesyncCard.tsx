import { ServerCrash } from 'lucide-react';
import styles from '../../../views/AdvancedView.module.css';
import { Toggle } from '../ui/Toggle';
import { NumberInput } from '../ui/NumberInput';
import { CustomSelect, type CustomSelectOption } from '../../CustomSelect/CustomSelect';
import { useEngineStore } from '../../../store/engineStore';
import type { AdvancedConfig } from '../../../store/engineStore';

interface Props {
  config: AdvancedConfig;
  update: <K extends keyof AdvancedConfig>(key: K, value: AdvancedConfig[K]) => void;
}

export function DpiDesyncCard({ config: c, update }: Props) {
  const language = useEngineStore((s) => s.language);

  const isTr = language === 'tr';
  const noneLabel = isTr ? 'Yok' : 'None';

  const baseDesyncOptions: CustomSelectOption<string>[] = [
    { value: 'none', label: noneLabel },
    { value: 'fake', label: 'Fake' },
    { value: 'multisplit', label: 'MultiSplit' },
    { value: 'multidisorder', label: 'MultiDisorder' },
    { value: 'fakedsplit', label: 'FakedSplit' },
    { value: 'fakeddisorder', label: 'FakedDisorder' },
    { value: 'hostfakesplit', label: 'HostFakeSplit' },
    { value: 'syndata', label: 'Syndata' },
  ];

  const generalDesyncOptions: CustomSelectOption<string>[] = [
    ...baseDesyncOptions,
    { value: 'custom', label: 'Custom' },
  ];
  if (
    c.desyncMethod &&
    !generalDesyncOptions.some((option) => option.value === c.desyncMethod)
  ) {
    generalDesyncOptions.push({ value: c.desyncMethod, label: c.desyncMethod });
  }

  const quicDesyncOptions: CustomSelectOption<string>[] = [
    { value: 'none', label: noneLabel },
    { value: 'split', label: 'Split' },
    { value: 'disorder', label: 'Disorder' },
    { value: 'fake', label: 'Fake' },
  ];

  const secondStageOptions: CustomSelectOption<string>[] = [
    { value: 'none', label: noneLabel },
    { value: 'split', label: 'Split' },
    { value: 'split2', label: 'Split2' },
    { value: 'disorder', label: 'Disorder' },
    { value: 'fake', label: 'Fake' },
    { value: 'oob', label: 'OOB' },
    { value: 'syndata', label: 'Syndata' },
  ];

  const httpSplitOptions: CustomSelectOption<string>[] = [
    { value: 'none', label: noneLabel },
    { value: 'method', label: 'Method' },
    { value: 'host', label: 'Host' },
  ];

  const tlsSplitOptions: CustomSelectOption<string>[] = [
    { value: 'none', label: noneLabel },
    { value: 'sni', label: 'SNI' },
    { value: 'sniext', label: 'SNI Extension' },
  ];

  return (
    <div className={styles.card}>
      <div className={styles.cardHeader}>
        <ServerCrash size={18} className={styles.cardIcon} />
        <h3>{isTr ? 'DPI Desenkronizasyon Yöntemleri' : 'DPI Desynchronization'}</h3>
      </div>
      <div className={styles.settingsList}>
        {/* General Desync Method */}
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{isTr ? 'Genel Yöntem' : 'General Method'}</label>
            <span>{isTr ? 'Genel paket bölme veya manipülasyon taktiği. (--dpi-desync)' : 'General packet splitting or corruption tactic. (--dpi-desync)'}</span>
          </div>
          <div className={styles.flexCol}>
            <CustomSelect
              compact
              className={styles.selectControl}
              value={c.desyncMethod}
              options={generalDesyncOptions}
              ariaLabel={isTr ? 'Genel Yöntem' : 'General Method'}
              onChange={(v) => update('desyncMethod', v)}
            />
            {c.desyncMethod === 'custom' && (
              <input type="text" className={`${styles.textInput} ${styles.mt2}`} placeholder="örn: fake,multidisorder" value={c.customDesyncMethod} onChange={(e) => update('customDesyncMethod', e.target.value)} />
            )}
          </div>
        </div>

        {/* Any Protocol */}
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{isTr ? 'Tüm Protokoller' : 'Any Protocol'}</label>
            <span>{isTr ? 'Sadece HTTP/S değil, tüm giden protokollere uygula. (--dpi-desync-any-protocol)' : 'Apply to all outbound protocols, not just HTTP/S. (--dpi-desync-any-protocol)'}</span>
          </div>
          <Toggle checked={c.anyProtocol} onChange={(v) => update('anyProtocol', v)} />
        </div>

        {/* Cutoff */}
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{isTr ? 'Desync Kesme Limiti (Cutoff)' : 'Desync Cutoff'}</label>
            <span>{isTr ? 'Kaç paketten sonra manipülasyonun duracağını belirler (örn: d3). (--dpi-desync-cutoff)' : 'Number of packets or bytes to desync before stopping (e.g. d3). (--dpi-desync-cutoff)'}</span>
          </div>
          <input
            type="text"
            className={styles.textInput}
            value={c.desyncCutoff}
            onChange={(e) => update('desyncCutoff', e.target.value)}
            placeholder="e.g. d3"
            pattern="[nds][0-9]+"
          />
        </div>

        {/* HTTP Specific desync */}
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{isTr ? 'HTTP Özel Yöntemi' : 'HTTP Specific Strategy'}</label>
            <span>{isTr ? 'Paketle gelen winws bu bayrağı desteklemediği için kullanılamaz.' : 'Unavailable because the bundled winws does not support this flag.'}</span>
          </div>
          <CustomSelect
            compact
            disabled
            className={styles.selectControl}
            value={c.desyncHttp ?? 'none'}
            options={baseDesyncOptions}
            ariaLabel={isTr ? 'HTTP Özel Yöntemi' : 'HTTP Specific Strategy'}
            onChange={(v) => update('desyncHttp', v)}
          />
        </div>

        {/* HTTPS (TLS) Specific desync */}
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{isTr ? 'HTTPS (TLS) Özel Yöntemi' : 'HTTPS (TLS) Specific Strategy'}</label>
            <span>{isTr ? 'Paketle gelen winws bu bayrağı desteklemediği için kullanılamaz.' : 'Unavailable because the bundled winws does not support this flag.'}</span>
          </div>
          <CustomSelect
            compact
            disabled
            className={styles.selectControl}
            value={c.desyncHttps ?? 'none'}
            options={baseDesyncOptions}
            ariaLabel={isTr ? 'HTTPS (TLS) Özel Yöntemi' : 'HTTPS (TLS) Specific Strategy'}
            onChange={(v) => update('desyncHttps', v)}
          />
        </div>

        {/* QUIC Specific desync */}
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{isTr ? 'QUIC Özel Yöntemi' : 'QUIC Specific Strategy'}</label>
            <span>{isTr ? 'Paketle gelen winws bu bayrağı desteklemediği için kullanılamaz.' : 'Unavailable because the bundled winws does not support this flag.'}</span>
          </div>
          <CustomSelect
            compact
            disabled
            className={styles.selectControl}
            value={c.desyncQuic ?? 'none'}
            options={quicDesyncOptions}
            ariaLabel={isTr ? 'QUIC Özel Yöntemi' : 'QUIC Specific Strategy'}
            onChange={(v) => update('desyncQuic', v)}
          />
        </div>

        {/* Second Stage Desync */}
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{isTr ? 'İkinci Aşama Desync' : 'Second Stage Desync'}</label>
            <span>{isTr ? 'Paketle gelen winws bu bayrağı desteklemediği için kullanılamaz.' : 'Unavailable because the bundled winws does not support this flag.'}</span>
          </div>
          <CustomSelect
            compact
            disabled
            className={styles.selectControl}
            value={c.desync2 ?? 'none'}
            options={secondStageOptions}
            ariaLabel={isTr ? 'İkinci Aşama Desync' : 'Second Stage Desync'}
            onChange={(v) => update('desync2', v)}
          />
        </div>

        {/* Split Position (General) */}
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{isTr ? 'Genel Bölme Konumu' : 'General Split Position'}</label>
            <span>{isTr ? 'Paketin bölüneceği genel byte konumu. (--dpi-desync-split-pos)' : 'At which byte the general packets are split. (--dpi-desync-split-pos)'}</span>
          </div>
          <NumberInput value={c.splitPosition} min={1} max={1500} onChange={(v) => update('splitPosition', v)} />
        </div>

        {/* HTTP Split Type */}
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{isTr ? 'HTTP Bölme Türü' : 'HTTP Split Type'}</label>
            <span>{isTr ? 'HTTP bölme yöntemi (method / host). (--dpi-desync-split-http-req)' : 'Select HTTP split tactic (method / host). (--dpi-desync-split-http-req)'}</span>
          </div>
          <CustomSelect
            compact
            className={styles.selectControl}
            value={c.splitHttpReq}
            options={httpSplitOptions}
            ariaLabel={isTr ? 'HTTP Bölme Türü' : 'HTTP Split Type'}
            onChange={(v) => update('splitHttpReq', v)}
          />
        </div>

        {/* HTTP Split Position */}
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{isTr ? 'HTTP Bölme Konumu' : 'HTTP Split Position'}</label>
            <span>{isTr ? 'Bu ayrı konum bayrağı paketle gelen winws tarafından desteklenmiyor.' : 'This separate position flag is not supported by the bundled winws.'}</span>
          </div>
          <NumberInput disabled value={parseInt(c.splitPosHttpReq || '0', 10)} min={0} max={1500} onChange={(v) => update('splitPosHttpReq', String(v))} />
        </div>

        {/* TLS Split Type */}
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{isTr ? 'TLS Bölme Türü' : 'TLS Split Type'}</label>
            <span>{isTr ? 'HTTPS/TLS bölme yöntemi (sni / sniext). (--dpi-desync-split-tls)' : 'Select TLS ClientHello split tactic (sni / sniext). (--dpi-desync-split-tls)'}</span>
          </div>
          <CustomSelect
            compact
            className={styles.selectControl}
            value={c.splitTls}
            options={tlsSplitOptions}
            ariaLabel={isTr ? 'TLS Bölme Türü' : 'TLS Split Type'}
            onChange={(v) => update('splitTls', v)}
          />
        </div>

        {/* TLS Split Position */}
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{isTr ? 'TLS Bölme Konumu' : 'TLS Split Position'}</label>
            <span>{isTr ? 'Bu ayrı konum bayrağı paketle gelen winws tarafından desteklenmiyor.' : 'This separate position flag is not supported by the bundled winws.'}</span>
          </div>
          <NumberInput disabled value={parseInt(c.splitPosTls || '0', 10)} min={0} max={1500} onChange={(v) => update('splitPosTls', String(v))} />
        </div>
      </div>
    </div>
  );
}
