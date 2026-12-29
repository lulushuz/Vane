import { useEffect, useState } from 'react';
import { ServerCrash } from 'lucide-react';
import styles from '../../../views/AdvancedView.module.css';
import { Toggle } from '../../Toggle/Toggle';
import { CustomSelect, type CustomSelectOption } from '../../CustomSelect/CustomSelect';
import { useEngineStore } from '../../../store/engineStore';
import type { AdvancedCapabilities, AdvancedConfigCandidate } from '../../../types/advanced';
import {
  getPassthroughFlagValue,
  hasPassthroughFlag,
  setPassthroughBooleanFlag,
  setPassthroughFlagValue,
} from '../../../utils/argsParser';

interface Props {
  config: AdvancedConfigCandidate;
  capabilities: AdvancedCapabilities | null;
  update: <K extends keyof AdvancedConfigCandidate>(key: K, value: AdvancedConfigCandidate[K]) => void;
}

const METHOD_LABELS: Record<string, string> = {
  syndata: 'Syndata',
  rst: 'RST',
  rstack: 'RST+ACK',
  fake: 'Fake',
  fakeknown: 'FakeKnown',
  split: 'Split',
  split2: 'Split2',
  multisplit: 'MultiSplit',
  disorder: 'Disorder',
  multidisorder: 'MultiDisorder',
  hostfakesplit: 'HostFakeSplit',
  fakedsplit: 'FakedSplit',
  fakeddisorder: 'FakedDisorder',
  destopt: 'DestOpt',
  ipfrag1: 'IPFrag1',
  ipfrag2: 'IPFrag2',
  udplen: 'UDPLen',
  tamper: 'Tamper',
};

const SPLIT_METHODS = new Set([
  'split',
  'split2',
  'multisplit',
  'disorder',
  'multidisorder',
  'hostfakesplit',
  'fakedsplit',
  'fakeddisorder',
]);

export function DpiDesyncCard({ config: c, capabilities, update }: Props) {
  const language = useEngineStore((s) => s.language);
  const isTr = language === 'tr';
  const noneLabel = isTr ? 'Yok' : 'None';

  const supportedMethods = (capabilities
    ? Object.entries(capabilities.methods)
        .filter(([, status]) => status.state !== 'unsupported')
        .map(([name]) => name)
    : Object.keys(METHOD_LABELS)
  ).filter((method) => method !== 'none');

  const methodOptions: CustomSelectOption<string>[] = [
    { value: 'none', label: noneLabel },
    ...supportedMethods.map((method) => ({
      value: method,
      label: METHOD_LABELS[method] ?? method,
    })),
    { value: 'custom', label: isTr ? 'Özel Kombinasyon' : 'Custom Combo' },
  ];

  const joinedMethods = c.methods.join(',');
  const derivedCustomCombo = c.methods.length > 1 || (c.methods.length === 1 && !supportedMethods.includes(c.methods[0]));
  const [customComboMode, setCustomComboMode] = useState(derivedCustomCombo);
  const [customDraft, setCustomDraft] = useState(joinedMethods);

  useEffect(() => {
    if (derivedCustomCombo) {
      setCustomComboMode(true);
    }
    const parsedDraft = customDraft
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean)
      .join(',');
    if (parsedDraft !== joinedMethods) {
      setCustomDraft(joinedMethods);
      if (!derivedCustomCombo && c.methods.length <= 1) {
        setCustomComboMode(false);
      }
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [joinedMethods, derivedCustomCombo]);

  const showCustomInput = customComboMode || derivedCustomCombo;
  const selectedMethodValue = showCustomInput
    ? 'custom'
    : (c.methods.length === 0 ? 'none' : c.methods[0]);

  const syncMethodsAndSplit = (nextMethods: string[]) => {
    update('methods', nextMethods);
    if (c.splitPosition && !nextMethods.some((m) => SPLIT_METHODS.has(m))) {
      update('splitPosition', undefined);
    }
    if (c.repeats !== undefined && nextMethods.length === 0) {
      update('repeats', undefined);
    }
  };

  const anyProtocol = hasPassthroughFlag(c.passthrough, '--dpi-desync-any-protocol');
  const desyncCutoff = getPassthroughFlagValue(c.passthrough, '--dpi-desync-cutoff=');
  const splitHttpReq = getPassthroughFlagValue(c.passthrough, '--dpi-desync-split-http-req=') || 'none';
  const splitTls = getPassthroughFlagValue(c.passthrough, '--dpi-desync-split-tls=') || 'none';

  const splitCapability = capabilities?.options.splitPosition;
  const showSplitPosition = !splitCapability || splitCapability.state !== 'unsupported';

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
        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{isTr ? 'Genel Yöntem' : 'General Method'}</label>
            <span>{isTr ? 'Genel paket bölme veya manipülasyon taktiği. (--dpi-desync)' : 'General packet splitting or manipulation tactic. (--dpi-desync)'}</span>
          </div>
          <div className={styles.flexCol}>
            <CustomSelect
              compact
              className={styles.selectControl}
              value={selectedMethodValue}
              options={methodOptions}
              ariaLabel={isTr ? 'Genel Yöntem' : 'General Method'}
              onChange={(value) => {
                if (value === 'none') {
                  setCustomComboMode(false);
                  setCustomDraft('');
                  syncMethodsAndSplit([]);
                } else if (value === 'custom') {
                  const initial = c.methods.length > 0 ? c.methods : ['fake', 'multidisorder'];
                  setCustomComboMode(true);
                  setCustomDraft(initial.join(','));
                  syncMethodsAndSplit(initial);
                } else {
                  setCustomComboMode(false);
                  setCustomDraft(value);
                  syncMethodsAndSplit([value]);
                }
              }}
            />
            {showCustomInput && (
              <input
                type="text"
                className={`${styles.textInput} ${styles.mt2}`}
                placeholder="fake,multidisorder"
                aria-label={isTr ? 'Özel desync yöntemleri' : 'Custom desync methods'}
                value={customDraft}
                onChange={(e) => {
                  const raw = e.target.value;
                  setCustomDraft(raw);
                  const next = raw
                    .split(',')
                    .map((item) => item.trim())
                    .filter(Boolean);
                  syncMethodsAndSplit(next);
                }}
              />
            )}
          </div>
        </div>

        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{isTr ? 'Tüm Protokoller' : 'Any Protocol'}</label>
            <span>{isTr ? 'Sadece HTTP/S değil, tüm giden protokollere uygula. (--dpi-desync-any-protocol)' : 'Apply to all outbound protocols, not just HTTP/S. (--dpi-desync-any-protocol)'}</span>
          </div>
          <Toggle
            checked={anyProtocol}
            ariaLabel={isTr ? 'Tüm Protokoller' : 'Any Protocol'}
            onChange={(enabled) =>
              update('passthrough', setPassthroughBooleanFlag(c.passthrough, '--dpi-desync-any-protocol', enabled))
            }
          />
        </div>

        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{isTr ? 'Desync Kesme Limiti (Cutoff)' : 'Desync Cutoff'}</label>
            <span>{isTr ? 'Kaç paketten sonra manipülasyonun duracağını belirler (örn: d3). (--dpi-desync-cutoff)' : 'Number of packets or bytes to desync before stopping (e.g. d3). (--dpi-desync-cutoff)'}</span>
          </div>
          <input
            type="text"
            className={styles.textInput}
            value={desyncCutoff}
            aria-label={isTr ? 'Desync Kesme Limiti' : 'Desync Cutoff'}
            onChange={(e) =>
              update('passthrough', setPassthroughFlagValue(c.passthrough, '--dpi-desync-cutoff=', e.target.value))
            }
            placeholder="e.g. d3"
            pattern="[nds][0-9]+"
          />
        </div>

        {showSplitPosition && (
          <div className={styles.settingRow}>
            <div className={styles.settingInfo}>
              <label>{isTr ? 'Genel Bölme Konumu' : 'General Split Position'}</label>
              <span>
                {isTr
                  ? 'Byte konumu veya seçici (örn: 1, host, sniext+1). (--dpi-desync-split-pos)'
                  : 'Byte position or selector (e.g. 1, host, sniext+1). (--dpi-desync-split-pos)'}
                {splitCapability?.state === 'experimental' ? ` [${splitCapability.reason || 'Experimental'}]` : ''}
              </span>
            </div>
            <input
              type="text"
              className={styles.textInput}
              value={c.splitPosition ?? ''}
              aria-label={isTr ? 'Genel Bölme Konumu' : 'General Split Position'}
              placeholder="e.g. 1 or sniext+1"
              onChange={(e) => {
                const raw = e.target.value.trim();
                update('splitPosition', raw || undefined);
              }}
            />
          </div>
        )}

        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{isTr ? 'HTTP Bölme Türü' : 'HTTP Split Type'}</label>
            <span>{isTr ? 'HTTP bölme yöntemi (method / host). (--dpi-desync-split-http-req)' : 'Select HTTP split tactic (method / host). (--dpi-desync-split-http-req)'}</span>
          </div>
          <CustomSelect
            compact
            className={styles.selectControl}
            value={splitHttpReq}
            options={httpSplitOptions}
            ariaLabel={isTr ? 'HTTP Bölme Türü' : 'HTTP Split Type'}
            onChange={(val) =>
              update(
                'passthrough',
                setPassthroughFlagValue(c.passthrough, '--dpi-desync-split-http-req=', val === 'none' ? '' : val),
              )
            }
          />
        </div>

        <div className={styles.settingRow}>
          <div className={styles.settingInfo}>
            <label>{isTr ? 'TLS Bölme Türü' : 'TLS Split Type'}</label>
            <span>{isTr ? 'HTTPS/TLS bölme yöntemi (sni / sniext). (--dpi-desync-split-tls)' : 'Select TLS ClientHello split tactic (sni / sniext). (--dpi-desync-split-tls)'}</span>
          </div>
          <CustomSelect
            compact
            className={styles.selectControl}
            value={splitTls}
            options={tlsSplitOptions}
            ariaLabel={isTr ? 'TLS Bölme Türü' : 'TLS Split Type'}
            onChange={(val) =>
              update(
                'passthrough',
                setPassthroughFlagValue(c.passthrough, '--dpi-desync-split-tls=', val === 'none' ? '' : val),
              )
            }
          />
        </div>
      </div>
    </div>
  );
}
