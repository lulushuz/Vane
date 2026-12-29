if (typeof window === 'undefined') {
  (globalThis as any).window = globalThis;
}
if (!(globalThis as any).window.__TAURI_INTERNALS__) {
  (globalThis as any).window.__TAURI_INTERNALS__ = {
    invoke: (cmd: string, args: any) => (globalThis as any).__mockIpc?.handleInvoke(cmd, args) ?? Promise.resolve(null),
    plugins: {},
  };
}

import { vi } from 'vitest';
import { ipcSyncCoordinator } from '../services/ipcSyncCoordinator';
import {
  SETTINGS_STORAGE_KEY,
  partializeEngineStore,
  resetRuntimeRevisionGate,
  useEngineStore,
} from '../store/engineStore';
import { PERSIST_SCHEMA_VERSION } from '../store/persistence';
import { primeCachedValue, resetStorageAdapterCache } from '../store/storageAdapter';
import { DEFAULT_ADVANCED_CANDIDATE } from '../types/advanced';
import { DEFAULT_HEALTH_CHECK_TARGET } from '../types/ipc';

export interface InvocationCall {
  command: string;
  payload?: Record<string, any>;
  timestamp: number;
}

export interface EventCall {
  event: string;
  payload?: any;
  timestamp: number;
}

export type CommandHandler = (payload?: Record<string, any>) => any | Promise<any>;

export type EventCallback = (event: { event: string; payload: any }) => void;

class MockIpcController {
  public calls: InvocationCall[] = [];
  public events: EventCall[] = [];
  private handlers: Map<string, CommandHandler> = new Map();
  private listeners: Map<string, Set<EventCallback>> = new Map();
  private defaultHandler: CommandHandler | null = null;

  constructor() {
    (globalThis as any).__mockIpc = this;
    this.setupDefaults();
  }

  public reset() {
    this.calls = [];
    this.events = [];
    this.handlers.clear();
    this.listeners.clear();
    this.setupDefaults();
  }

  public registerHandler(command: string, handler: CommandHandler) {
    this.handlers.set(command, handler);
  }

  public registerResponses(command: string, responses: any[]) {
    let index = 0;
    this.handlers.set(command, () => {
      const res = responses[Math.min(index, responses.length - 1)];
      index++;
      if (res instanceof Error) throw res;
      return res;
    });
  }

  public registerError(command: string, error: any) {
    this.handlers.set(command, () => {
      throw error;
    });
  }

  public setupDefaults() {
    this.handlers.set('sync_bypass_config', (payload) => ({
      configRevision: 1,
      mode: payload?.mode || 'all',
      domainCount: Array.isArray(payload?.whitelistDomains) ? payload?.whitelistDomains.length : 0,
      stage: 'prepared',
      engineRunning: false,
      whitelistDomains: payload?.whitelistDomains || [],
      blacklistDomains: payload?.blacklistDomains || [],
    }));

    this.handlers.set('sync_dns_settings', (payload) => ({
      configRevision: 1,
      protocol: payload?.protocol || 'doh',
      adblock: Boolean(payload?.adblock),
      cache: Boolean(payload?.cache),
      stage: 'disabled',
    }));

    this.handlers.set('start_engine_with_dns_guard', () => ({
      variant: 'ready', generation: 1, revision: 1, fingerprint: 'fixture',
      pid: 1234,
    }));

    this.handlers.set('stop_engine', () => ({}));
    this.handlers.set('get_doh_forwarder_status', () => ({ active: false }));
    this.handlers.set('start_doh_forwarder', () => ({ active: true }));
    this.handlers.set('set_dns_watchdog', (payload) => ({ active: true, watchdogEnabled: payload?.enabled ?? true }));
    this.handlers.set('list_presets', () => []);
    this.handlers.set('list_dns_providers', () => [
      { id: 'cloudflare', name: 'Cloudflare', primary: '1.1.1.1', secondary: '1.0.0.1' },
      { id: 'google', name: 'Google', primary: '8.8.8.8', secondary: '8.8.4.4' },
    ]);
    this.handlers.set('get_network_adapters', () => []);
    this.handlers.set('apply_dns_settings', () => ({ success: true }));
    this.handlers.set('settings_get', () => null);
    this.handlers.set('settings_set', () => ({}));
    this.handlers.set('settings_remove', () => ({}));
    this.handlers.set('export_preset', () => ({}));
    this.handlers.set('clear_recent_logs', () => ({}));
    this.handlers.set('export_support_bundle', () => ({
      fileName: 'vane-support-bundle.json',
      logCount: 0,
      hasCrashReport: false,
    }));
    this.handlers.set('delete_custom_preset', () => ({}));
    this.handlers.set('get_artifact_integrity_status', () => ({
      status: 'verified',
      target: 'LinuxX64',
      verifiedArtifacts: 1,
      failedArtifactId: null,
      errorCode: null,
      lastVerifiedAt: '1700000000',
    }));
    this.handlers.set('get_advanced_capabilities', () => ({
      platform: 'linux',
      methods: {
        fake: { state: 'supported' },
        split: { state: 'supported' },
        split2: { state: 'supported' },
        multisplit: { state: 'supported' },
        disorder: { state: 'supported' },
        multidisorder: { state: 'supported' },
        syndata: { state: 'supported' },
        rst: { state: 'supported' },
        rstack: { state: 'supported' },
        fakeknown: { state: 'supported' },
        hostfakesplit: { state: 'supported' },
        fakedsplit: { state: 'supported' },
        fakeddisorder: { state: 'supported' },
        destopt: { state: 'supported' },
        ipfrag1: { state: 'supported' },
        ipfrag2: { state: 'supported' },
        udplen: { state: 'supported' },
        tamper: { state: 'supported' },
      },
      traffic: {
        tcpFiltering: { state: 'supported' },
        udpFiltering: { state: 'supported' },
        customTcpPorts: { state: 'supported' },
        customUdpPorts: { state: 'supported' },
      },
      options: {
        autoTtl: { state: 'supported' },
        fixedTtl: { state: 'supported' },
        repeats: { state: 'supported' },
        fooling: { state: 'supported' },
        splitPosition: { state: 'supported' },
        windowSize: { state: 'supported' },
        mss: { state: 'unsupported', reason: 'Unsupported on this platform' },
        fakePayload: { state: 'supported' },
        fakeTlsSni: { state: 'supported' },
        bindAddress: { state: 'supported' },
        ipset: { state: 'supported' },
        tpws: { state: 'supported' },
      },
    }));
    this.handlers.set('get_runtime_snapshot', () => ({
      stateRevision: 1,
      engineStatus: { variant: 'stopped' },
      activePresetId: 'default',
      bypassMode: 'all',
      whitelistDomains: [],
      blacklistDomains: [],
      dnsProtocol: 'doh',
      dnsAdBlock: false,
      dnsCache: true,
      proxySocks5: '',
      killSwitch: false,
      watchdog: true,
      dnsForwarderEnabled: false,
      healthCheckTargets: [DEFAULT_HEALTH_CHECK_TARGET],
      selectedDnsId: '',
      dnsCustomPrimary: '',
      dnsCustomSecondary: '',
    }));
    this.handlers.set('set_active_preset', (payload) => ({
      stateRevision: 2,
      engineStatus: { variant: 'stopped' },
      activePresetId: payload?.presetId ?? 'default',
      bypassMode: 'all',
      whitelistDomains: [],
      blacklistDomains: [],
      dnsProtocol: 'doh',
      dnsAdBlock: false,
      dnsCache: true,
      proxySocks5: '',
      killSwitch: false,
      watchdog: true,
      dnsForwarderEnabled: false,
      healthCheckTargets: [DEFAULT_HEALTH_CHECK_TARGET],
      selectedDnsId: '',
      dnsCustomPrimary: '',
      dnsCustomSecondary: '',
    }));
    this.handlers.set('set_dns_provider_selection', (payload) => ({
      stateRevision: 2,
      engineStatus: { variant: 'stopped' },
      activePresetId: 'default',
      bypassMode: 'all',
      whitelistDomains: [],
      blacklistDomains: [],
      dnsProtocol: 'doh',
      dnsAdBlock: false,
      dnsCache: true,
      proxySocks5: '',
      killSwitch: false,
      watchdog: true,
      dnsForwarderEnabled: false,
      healthCheckTargets: [DEFAULT_HEALTH_CHECK_TARGET],
      selectedDnsId: payload?.selectedDnsId ?? '',
      dnsCustomPrimary: payload?.customPrimary ?? '',
      dnsCustomSecondary: payload?.customSecondary ?? '',
    }));
  }

  public async handleInvoke(command: string, payload?: Record<string, any>): Promise<any> {
    this.calls.push({ command, payload, timestamp: Date.now() });
    const handler = this.handlers.get(command) || this.defaultHandler;
    if (handler) {
      return handler(payload);
    }
    return null;
  }

  public handleEmit(event: string, payload?: any): void {
    this.events.push({ event, payload, timestamp: Date.now() });
  }

  public handleListen(event: string, callback: EventCallback): () => void {
    let set = this.listeners.get(event);
    if (!set) {
      set = new Set();
      this.listeners.set(event, set);
    }
    set.add(callback);
    return () => {
      const current = this.listeners.get(event);
      if (!current) return;
      current.delete(callback);
      if (current.size === 0) {
        this.listeners.delete(event);
      }
    };
  }

  public dispatchEvent(event: string, payload?: any): void {
    const current = this.listeners.get(event);
    if (!current) return;
    for (const callback of [...current]) {
      callback({ event, payload });
    }
  }

  public getListenerCount(event?: string): number {
    if (event !== undefined) {
      return this.listeners.get(event)?.size ?? 0;
    }
    let total = 0;
    for (const set of this.listeners.values()) {
      total += set.size;
    }
    return total;
  }

  public getCallsForCommand(command: string): InvocationCall[] {
    return this.calls.filter((c) => c.command === command);
  }

  public getCommandNames(): string[] {
    return this.calls.map((c) => c.command);
  }
}

export const mockIpc = new MockIpcController();

export function resetStoreToDefaults() {
  ipcSyncCoordinator.reset();
  resetRuntimeRevisionGate();
  resetStorageAdapterCache();
  const defaults = {
    activePresetId: 'default',
    selectedDnsId: '',
    dnsCustomPrimary: '',
    dnsCustomSecondary: '',
    advancedConfig: DEFAULT_ADVANCED_CANDIDATE,
    bypassMode: 'all' as const,
    domainList: '',
    whitelistDomains: [],
    blacklistDomains: [],
    dnsProtocol: 'doh' as const,
    dnsAdBlock: false,
    dnsCache: true,
    proxySocks5: '',
    killSwitch: false,
    watchdog: true,
    dnsForwarderEnabled: false,
    language: 'en' as const,
    status: { variant: 'stopped' as const },
    presets: [],
    logs: [],
    dnsProviders: [],
    dnsSynced: false,
    advancedDirty: false,
    healthCheckTargets: [DEFAULT_HEALTH_CHECK_TARGET],
    hasHydrated: true,
    persistenceError: null,
  };
  const nextState = { ...useEngineStore.getState(), ...defaults };
  primeCachedValue(
    SETTINGS_STORAGE_KEY,
    JSON.stringify({
      state: partializeEngineStore(nextState),
      version: PERSIST_SCHEMA_VERSION,
    }),
  );
  useEngineStore.setState(defaults);
  resetStorageAdapterCache();
}

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (command: string, payload?: Record<string, any>) =>
    (globalThis as any).__mockIpc?.handleInvoke(command, payload) ?? Promise.resolve(null),
}));

vi.mock('@tauri-apps/api/event', () => ({
  emit: (event: string, payload?: any) =>
    Promise.resolve((globalThis as any).__mockIpc?.handleEmit(event, payload)),
  listen: (event: string, callback: EventCallback) =>
    Promise.resolve((globalThis as any).__mockIpc?.handleListen(event, callback) ?? (() => {})),
}));
