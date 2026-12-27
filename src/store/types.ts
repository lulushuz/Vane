import type { AdvancedConfigCandidate } from '../types/advanced';
import type { EngineStatus, Preset } from '../types/engine';

export interface LogLine {
  id: string;
  timestamp: Date;
  content: string;
  level: 'info' | 'warn' | 'error';
}

export type AppTab = 'home' | 'logs' | 'custom' | 'test' | 'dns';

export interface DnsProvider {
  id: string;
  name: string;
  primary: string;
  secondary: string;
}

export interface UiSlice {
  logs: LogLine[];
  activeTab: AppTab;
  language: 'tr' | 'en';
  hasHydrated: boolean;
  persistenceError: string | null;
  appendLog: (content: string, level?: LogLine['level']) => void;
  appendLogs: (entries: { content: string; level: LogLine['level'] }[]) => void;
  clearLogs: () => void;
  setActiveTab: (tab: AppTab) => void;
  setLanguage: (lang: 'tr' | 'en') => Promise<void>;
  setHasHydrated: (val: boolean) => void;
}

export interface BypassSlice {
  bypassMode: 'all' | 'whitelist' | 'blacklist';
  domainList: string;
  whitelistDomains: string[];
  blacklistDomains: string[];
  killSwitch: boolean;
  setBypassMode: (mode: 'all' | 'whitelist' | 'blacklist') => void;
  setDomainList: (list: string) => void;
  setWhitelistDomains: (list: string[]) => void;
  setBlacklistDomains: (list: string[]) => void;
  setKillSwitch: (enabled: boolean) => void;
  syncBypassToBackend: () => void;
}

export interface DnsSlice {
  selectedDnsId: string;
  dnsCustomPrimary: string;
  dnsCustomSecondary: string;
  dnsProtocol: 'doh' | 'dot';
  dnsAdBlock: boolean;
  dnsCache: boolean;
  proxySocks5: string;
  watchdog: boolean;
  dnsForwarderEnabled: boolean;
  healthCheckTargets: string[];
  dnsProviders: DnsProvider[];
  dnsSynced: boolean;
  setHealthCheckTargets: (targets: string[]) => void;
  setDnsProtocol: (protocol: 'doh' | 'dot') => void;
  setDnsAdBlock: (enabled: boolean) => void;
  setDnsCache: (enabled: boolean) => void;
  setProxySocks5: (addr: string) => Promise<boolean>;
  setWatchdog: (enabled: boolean) => void;
  setDnsForwarderEnabled: (enabled: boolean) => void;
  syncDnsToBackend: () => void;
  refreshDnsStatus: () => Promise<void>;
  setDnsProviders: (providers: DnsProvider[]) => void;
  setSelectedDnsId: (id: string) => void;
  setDnsCustom: (primary: string, secondary: string) => void;
  setDnsSynced: (synced: boolean) => void;
}

export interface EngineSlice {
  activePresetId: string | null;
  advancedConfig: AdvancedConfigCandidate;
  advancedConfigSchemaVersion: number;
  status: EngineStatus;
  presets: Preset[];
  advancedDirty: boolean;
  setStatus: (status: EngineStatus) => void;
  setActivePreset: (presetId: string | null) => Promise<void>;
  setPresets: (presets: Preset[]) => void;
  upsertPreset: (preset: Preset) => void;
  setAdvancedConfig: (config: Partial<AdvancedConfigCandidate>) => void;
  resetAdvancedConfig: () => void;
  setAdvancedDirty: (dirty: boolean) => void;
  refreshPresets: () => Promise<void>;
  deletePreset: (presetId: string) => Promise<void>;
  startEngine: (presetId?: string) => Promise<void>;
  stopEngine: () => Promise<void>;
}

export type EngineStore = UiSlice & BypassSlice & DnsSlice & EngineSlice;
