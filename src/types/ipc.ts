import type { EngineStatus } from './engine';

export const DEFAULT_HEALTH_CHECK_TARGET = 'example.com';

export const IPC_EVENTS = {
  LOG_BATCH: 'log_batch',
  LOG_STRUCTURED: 'log_structured',
  ENGINE_STATUS: 'engine_status',
  RUNTIME_STATE_CHANGED: 'runtime_state_changed',
  DNS_STATUS_CHANGED: 'dns_status_changed',
  DNS_AUTO_APPLIED: 'dns_auto_applied',
  NETWORK_CHANGED: 'network_changed',
  SYNC_LANGUAGE: 'sync_language',
  BYPASS_CONFIG_SYNCED: 'bypass_config_synced',
  DNS_CONFIG_SYNCED: 'dns_config_synced',
  PRESETS_CHANGED: 'presets_changed',
  REMOTE_PRESETS_UPDATED: 'remote_presets_updated',
} as const;

export const DNS_WATCHDOG_ROLLBACK_CODE = 'DNS_WATCHDOG_TRANSACTION_ROLLBACK_COMPLETED' as const;

export const LOG_CATEGORIES = [
  'ENGINE',
  'DNS',
  'PATTERN',
  'SECURITY',
  'SYSTEM',
  'ADBLOCK',
  'UPDATE',
] as const;

export type LogCategory = (typeof LOG_CATEGORIES)[number];

export type StructuredLogLevel = 'info' | 'warn' | 'error';

export const STRUCTURED_LOG_CODES = [
  'ENGINE_STARTED',
  'ENGINE_STOPPED',
  'ENGINE_ALREADY_RUNNING',
  'ENGINE_START_FAILED_KILL_SWITCH_ROLLBACK',
  'ENGINE_STOP_KILL_SWITCH_CLEANUP_FAILED',
  'DNS_AUTO_GUARD_APPLIED',
  'DNS_AUTO_GUARD_FAILED',
  'DNS_FORWARDER_VERIFIED',
  'DNS_FORWARDER_STOPPED',
  'DNS_FORWARDER_ALREADY_ACTIVE',
  'DNS_FORWARDER_RESTARTED',
  'DNS_FORWARDER_STARTED_FOR_KILL_SWITCH',
  'DNS_STARTUP_RECOVERY_RESTORED',
  'DNS_WATCHDOG_ENABLED',
  'DNS_WATCHDOG_DISABLED',
  'DNS_WATCHDOG_PROBE_FAILED',
  'DNS_WATCHDOG_ROLLBACK_TRIGGERED',
  'DNS_WATCHDOG_ROLLBACK_COMPLETED',
  'DNS_CACHE_ENABLED',
  'DNS_CACHE_DISABLED',
  'DNS_SOCKS5H_VERIFIED',
  'DNS_KILL_SWITCH_APPLIED',
  'DNS_KILL_SWITCH_CLEANUP_COMPLETED',
  'PATTERN_VERIFIED_ALL',
  'PATTERN_VERIFIED_WHITELIST',
  'PATTERN_VERIFIED_BLACKLIST',
  'PATTERN_SAVED',
  'PATTERN_RESTARTING_ENGINE',
  'SETTINGS_BACKUP_RECOVERED',
  'NETWORK_CHANGED',
] as const;

export type StructuredLogCode = (typeof STRUCTURED_LOG_CODES)[number];

export interface StructuredLogEvent {
  code: StructuredLogCode;
  category: LogCategory;
  level: StructuredLogLevel;
  timestampMs: number;
  params: Record<string, string>;
}

export const BYPASS_APPLY_STAGES = [
  'prepared',
  'process_started',
  'rolled_back',
  'superseded',
] as const;

export type BypassApplyStage = (typeof BYPASS_APPLY_STAGES)[number];

export const DNS_APPLY_STAGES = [
  'prepared',
  'forwarder_started',
  'applied',
  'disabled',
  'rolled_back',
  'superseded',
] as const;

export type DnsApplyStage = (typeof DNS_APPLY_STAGES)[number];

export const DNS_FORWARDER_STATES = [
  'stopped',
  'preparing',
  'starting',
  'waiting_for_local_readiness',
  'ready',
  'stopping',
  'failed',
] as const;

export type DnsForwarderState = (typeof DNS_FORWARDER_STATES)[number];

export interface IpcErrorPayload {
  code: string;
  message: string;
  operation?: string;
  retryable?: boolean;
  configRevision?: number;
}

export interface BypassConfigStatus {
  mode: 'all' | 'whitelist' | 'blacklist';
  domainCount: number;
  configRevision: number;
  configFingerprint?: string;
  stage: BypassApplyStage;
  appliedRevision?: number | null;
  appliedFingerprint?: string | null;
  engineRestarted: boolean;
  engineRunning: boolean;
  rollbackPerformed?: boolean;
  rollbackSucceeded?: boolean;
  superseded?: boolean;
  whitelistDomains: string[];
  blacklistDomains: string[];
  canonicalWhitelistDomains?: string[];
  canonicalBlacklistDomains?: string[];
  activePresetId: string;
}

export interface DnsConfigStatus {
  protocol: 'doh' | 'dot';
  adblock: boolean;
  cache: boolean;
  socks5Proxy: string;
  forwarderActive: boolean;
  configRevision: number;
  configFingerprint?: string;
  stage: DnsApplyStage;
  appliedRevision?: number | null;
  appliedFingerprint?: string | null;
  forwarderState?: DnsForwarderState;
  killSwitchApplied?: boolean;
  rollbackPerformed?: boolean;
  rollbackSucceeded?: boolean;
  superseded?: boolean;
}

export function normalizeIpcError(error: unknown): IpcErrorPayload {
  if (typeof error === 'object' && error !== null) {
    const payload = error as Record<string, unknown>;
    return {
      code: typeof payload.code === 'string' ? payload.code : 'UNKNOWN',
      message: typeof payload.message === 'string' ? payload.message : String(error),
      operation: typeof payload.operation === 'string' ? payload.operation : undefined,
      retryable: typeof payload.retryable === 'boolean' ? payload.retryable : undefined,
      configRevision: typeof payload.configRevision === 'number' ? payload.configRevision : undefined,
    };
  }

  return {
    code: 'UNKNOWN',
    message: error instanceof Error ? error.message : String(error),
  };
}

export interface ArtifactIntegrityStatusDto {
  status: 'verified' | 'missing' | 'modified' | 'invalid_manifest' | 'unsupported_target' | string;
  target: string;
  verifiedArtifacts: number;
  failedArtifactId?: string;
  errorCode?: string;
  lastVerifiedAt?: string;
}

export type ReplayLogEntry =
  | { kind: 'raw'; timestampMs: number; line: string }
  | ({ kind: 'structured' } & StructuredLogEvent);

export interface RuntimeSnapshot {
  stateRevision: number;
  engineStatus: EngineStatus;
  activePresetId: string;
  bypassMode: 'all' | 'whitelist' | 'blacklist';
  whitelistDomains: string[];
  blacklistDomains: string[];
  dnsProtocol: 'doh' | 'dot';
  dnsAdBlock: boolean;
  dnsCache: boolean;
  proxySocks5: string;
  killSwitch: boolean;
  watchdog: boolean;
  dnsForwarderEnabled: boolean;
  healthCheckTargets: string[];
  selectedDnsId: string;
  dnsCustomPrimary: string;
  dnsCustomSecondary: string;
}

