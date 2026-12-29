import * as fs from 'node:fs';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  applyExternalLanguage,
  applyRuntimeSnapshot,
  useEngineStore,
} from '../store/engineStore';
import { mockIpc, resetStoreToDefaults } from './mockIpc';

const SRC_ROOT = path.resolve(__dirname, '..');

function walkSourceFiles(dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkSourceFiles(full, out);
    } else if (
      (full.endsWith('.ts') || full.endsWith('.tsx'))
      && !full.includes('.test.')
      && !full.includes(`${path.sep}test${path.sep}`)
    ) {
      out.push(full);
    }
  }
  return out;
}

describe('M4.3 — Store concurrency, rollback isolation, cross-window dedup & selectors', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    mockIpc.reset();
    resetStoreToDefaults();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('BUG-03.1: setKillSwitch flushes pending debounced pattern edit without being overwritten by stale timer', async () => {
    useEngineStore.getState().setBypassMode('whitelist');
    useEngineStore.getState().setWhitelistDomains(['keep.example']);
    useEngineStore.getState().setKillSwitch(true);

    await vi.advanceTimersByTimeAsync(150);

    const calls = mockIpc.getCallsForCommand('sync_bypass_config');
    expect(calls).toHaveLength(1);
    expect(calls[0].payload).toMatchObject({
      mode: 'whitelist',
      whitelistDomains: ['keep.example'],
      killSwitch: true,
    });
    expect(useEngineStore.getState().killSwitch).toBe(true);
  });

  it('BUG-03.2: setProxySocks5 cancels pending timers and discards superseded post-await completions', async () => {
    let resolveFirstDns!: (value: unknown) => void;
    let dnsCalls = 0;
    mockIpc.registerHandler('sync_dns_settings', () => {
      dnsCalls += 1;
      if (dnsCalls === 1) {
        return new Promise((resolve) => {
          resolveFirstDns = resolve;
        });
      }
      return {
        configRevision: 2,
        protocol: 'doh',
        adblock: false,
        cache: true,
        socks5Proxy: '',
        forwarderActive: false,
        stage: 'disabled',
      };
    });

    useEngineStore.getState().setDnsAdBlock(true);
    const firstProxyPromise = useEngineStore.getState().setProxySocks5('127.0.0.1:9050');
    await Promise.resolve();

    // Supersede the first proxy update before its IPC resolves.
    useEngineStore.getState().setDnsAdBlock(false);
    await vi.advanceTimersByTimeAsync(100);

    resolveFirstDns({
      configRevision: 1,
      protocol: 'doh',
      adblock: true,
      cache: true,
      socks5Proxy: '127.0.0.1:9050',
      forwarderActive: false,
      stage: 'disabled',
    });
    const applied = await firstProxyPromise;

    expect(applied).toBe(false);
    expect(useEngineStore.getState().proxySocks5).toBe('');
  });

  it('BUG-03.3: earlier DNS commit clears only its own rollback snapshot when a newer request fails', async () => {
    let resolveFirst!: (value: unknown) => void;
    let rejectSecond!: (reason?: unknown) => void;
    let callCount = 0;

    mockIpc.registerHandler('sync_dns_settings', () => {
      callCount += 1;
      if (callCount === 1) {
        return new Promise((resolve) => {
          resolveFirst = resolve;
        });
      }
      return new Promise((_resolve, reject) => {
        rejectSecond = reject;
      });
    });

    // Request 1: adblock false -> true
    useEngineStore.getState().setDnsAdBlock(true);
    await vi.advanceTimersByTimeAsync(100);

    // Request 2: cache true -> false (queued while Request 1 is still in flight)
    useEngineStore.getState().setDnsCache(false);
    await vi.advanceTimersByTimeAsync(100);

    // Request 1 succeeds on the backend while Request 2 is still in flight.
    resolveFirst({
      configRevision: 1,
      protocol: 'doh',
      adblock: true,
      cache: true,
      socks5Proxy: '',
      forwarderActive: false,
      stage: 'applied',
    });
    await vi.advanceTimersByTimeAsync(0);

    // Request 2 fails -> ONLY dnsCache must roll back; dnsAdBlock stays true!
    rejectSecond({ code: 'DNS_SYNC_FAILED', message: 'cache rejected' });
    await vi.advanceTimersByTimeAsync(0);

    expect(useEngineStore.getState().dnsAdBlock).toBe(true);
    expect(useEngineStore.getState().dnsCache).toBe(true);
  });

  it('BUG-03.4: setDnsForwarderEnabled does not silently drop pending dirty DNS edits', async () => {
    useEngineStore.getState().setDnsAdBlock(true);
    useEngineStore.getState().setDnsForwarderEnabled(true);

    await vi.advanceTimersByTimeAsync(100);

    const calls = mockIpc.getCallsForCommand('sync_dns_settings');
    expect(calls).toHaveLength(1);
    expect(calls[0].payload).toMatchObject({
      adblock: true,
    });
    expect(calls[0].payload).not.toHaveProperty('enabled');
  });

  it('BUG-04: bypass rejection rolls back optimistic state and ignores stale catch blocks', async () => {
    mockIpc.registerError('sync_bypass_config', {
      code: 'WHITELIST_EMPTY',
      message: 'Whitelist requires at least one domain',
    });

    useEngineStore.getState().setBypassMode('whitelist');
    useEngineStore.getState().setWhitelistDomains([]);
    await vi.advanceTimersByTimeAsync(100);

    expect(useEngineStore.getState().bypassMode).toBe('all');
    expect(useEngineStore.getState().whitelistDomains).toEqual([]);

    // Stale rejection must NOT overwrite a newer successful update.
    let rejectFirst!: (reason?: unknown) => void;
    let calls = 0;
    mockIpc.registerHandler('sync_bypass_config', () => {
      calls += 1;
      if (calls === 1) {
        return new Promise((_resolve, reject) => {
          rejectFirst = reject;
        });
      }
      return {
        configRevision: 2,
        mode: 'whitelist',
        domainCount: 1,
        stage: 'prepared',
        engineRestarted: false,
        engineRunning: false,
        whitelistDomains: ['good.example'],
        blacklistDomains: [],
        activePresetId: 'default',
      };
    });

    useEngineStore.getState().setBypassMode('whitelist');
    useEngineStore.getState().setWhitelistDomains(['bad.example']);
    await vi.advanceTimersByTimeAsync(100);

    useEngineStore.getState().setWhitelistDomains(['good.example']);
    await vi.advanceTimersByTimeAsync(100);

    rejectFirst({ code: 'STALE', message: 'stale rejection' });
    await Promise.resolve();
    await Promise.resolve();

    expect(useEngineStore.getState().bypassMode).toBe('whitelist');
    expect(useEngineStore.getState().whitelistDomains).toEqual(['good.example']);
  });

  it('BUG-04: startEngine catch rolls back pending bypass edits', async () => {
    mockIpc.registerError('sync_bypass_config', {
      code: 'WHITELIST_EMPTY',
      message: 'Empty whitelist',
    });

    useEngineStore.getState().setBypassMode('whitelist');
    await useEngineStore.getState().startEngine('default');

    expect(useEngineStore.getState().bypassMode).toBe('all');
  });

  it('BUG-13: applyRuntimeSnapshot and applyExternalLanguage trigger zero redundant settings_set IPC writes', async () => {
    applyExternalLanguage('tr');
    applyRuntimeSnapshot({
      stateRevision: 2,
      engineStatus: { variant: 'stopped' },
      activePresetId: 'tr-1',
      bypassMode: 'whitelist',
      whitelistDomains: ['example.com'],
      blacklistDomains: [],
      dnsProtocol: 'dot',
      dnsAdBlock: true,
      dnsCache: true,
      proxySocks5: '',
      killSwitch: true,
      watchdog: true,
      dnsForwarderEnabled: true,
      healthCheckTargets: ['example.com'],
      selectedDnsId: 'google',
      dnsCustomPrimary: '',
      dnsCustomSecondary: '',
    });
    await vi.advanceTimersByTimeAsync(0);

    expect(useEngineStore.getState().language).toBe('tr');
    expect(useEngineStore.getState().activePresetId).toBe('tr-1');
    expect(useEngineStore.getState().killSwitch).toBe(true);
    expect(useEngineStore.getState().dnsProtocol).toBe('dot');
    expect(mockIpc.getCallsForCommand('settings_set')).toHaveLength(0);

    // Out-of-order stale snapshot is discarded.
    applyRuntimeSnapshot({
      stateRevision: 1,
      engineStatus: { variant: 'stopped' },
      activePresetId: 'default',
      bypassMode: 'all',
      whitelistDomains: [],
      blacklistDomains: [],
      dnsProtocol: 'doh',
      dnsAdBlock: false,
      dnsCache: false,
      proxySocks5: '',
      killSwitch: false,
      watchdog: false,
      dnsForwarderEnabled: false,
      healthCheckTargets: ['example.com'],
      selectedDnsId: '',
      dnsCustomPrimary: '',
      dnsCustomSecondary: '',
    });
    expect(useEngineStore.getState().activePresetId).toBe('tr-1');
    expect(useEngineStore.getState().killSwitch).toBe(true);

    // Local UI-only language mutation still writes settings_set once.
    await useEngineStore.getState().setLanguage('en');
    await vi.advanceTimersByTimeAsync(0);
    expect(mockIpc.getCallsForCommand('settings_set')).toHaveLength(1);
  });

  it('ARCH-02: contains zero selectorless useEngineStore() calls in live source files', () => {
    const offenders: string[] = [];
    for (const file of walkSourceFiles(SRC_ROOT)) {
      const content = fs.readFileSync(file, 'utf8');
      if (/\buseEngineStore\s*\(\s*\)/.test(content)) {
        offenders.push(path.relative(SRC_ROOT, file));
      }
    }
    expect(offenders).toEqual([]);
  });

  it('H7a: storageAdapter persists rapid A -> B -> A toggle and serializes getItem behind pending setItem', async () => {
    const events: string[] = [];
    let releaseFirst!: () => void;
    let first = true;
    mockIpc.registerHandler('settings_set', async (payload) => {
      events.push(`set:${payload?.value}`);
      if (first) {
        first = false;
        await new Promise<void>((resolve) => {
          releaseFirst = resolve;
        });
      }
      return {};
    });
    mockIpc.registerHandler('settings_get', async () => {
      events.push('get');
      return JSON.stringify('A');
    });

    const storage = (useEngineStore.persist as any).getOptions().storage;
    const p1 = storage.setItem('toggle-key', 'A');
    const p2 = storage.setItem('toggle-key', 'B');
    const p3 = storage.setItem('toggle-key', 'A');
    const pGet = storage.getItem('toggle-key');

    await vi.advanceTimersByTimeAsync(0);
    releaseFirst();
    await Promise.all([p1, p2, p3, pGet]);

    expect(events).toEqual(['set:"A"', 'set:"B"', 'set:"A"', 'get']);
  });

  it('H7b: late hydration merge and onRehydrateStorage preserve live RuntimeSnapshot fields', () => {
    applyRuntimeSnapshot({
      stateRevision: 2,
      engineStatus: { variant: 'stopped' },
      activePresetId: 'tr-1',
      bypassMode: 'whitelist',
      whitelistDomains: ['example.com'],
      blacklistDomains: [],
      dnsProtocol: 'dot',
      dnsAdBlock: true,
      dnsCache: true,
      proxySocks5: '',
      killSwitch: true,
      watchdog: true,
      dnsForwarderEnabled: true,
      healthCheckTargets: ['example.com'],
      selectedDnsId: 'google',
      dnsCustomPrimary: '',
      dnsCustomSecondary: '',
    });

    const persistOpts = (useEngineStore.persist as any).getOptions();
    const merged = persistOpts.merge(
      {
        language: 'tr',
        advancedConfigSchemaVersion: 2,
        activePresetId: 'stale-preset',
        dnsForwarderEnabled: false,
      },
      useEngineStore.getState(),
    );
    expect(merged.language).toBe('tr');
    expect(merged.activePresetId).toBe('tr-1');
    expect(merged.dnsForwarderEnabled).toBe(true);

    const rehydrated = {
      ...merged,
      dnsForwarderEnabled: true,
    };
    persistOpts.onRehydrateStorage()(rehydrated, undefined);
    expect(rehydrated.dnsForwarderEnabled).toBe(true);
    expect(rehydrated.activePresetId).toBe('tr-1');
  });
});
