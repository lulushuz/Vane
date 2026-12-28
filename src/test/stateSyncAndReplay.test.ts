import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mockIpc, resetStoreToDefaults } from './mockIpc';
import { useEngineStore } from '../store/engineStore';
import { classifyLogLevel } from '../hooks/useEventListeners';
import { IPC_EVENTS } from '../types/ipc';

describe('Wave B1 — State Sync, Replay & Cross-Window Correctness', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    mockIpc.reset();
    resetStoreToDefaults();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('onRehydrateStorage resets dnsForwarderEnabled without mutating backend state', async () => {
    const onRehydrateStorage = (useEngineStore.persist as any).getOptions().onRehydrateStorage;
    const rehydrated = {
      ...useEngineStore.getState(),
      dnsForwarderEnabled: true,
    };

    onRehydrateStorage()(rehydrated, undefined);
    await vi.advanceTimersByTimeAsync(250);

    expect(rehydrated.dnsForwarderEnabled).toBe(false);
    expect(mockIpc.getCallsForCommand('sync_bypass_config')).toHaveLength(0);
    expect(mockIpc.getCallsForCommand('sync_dns_settings')).toHaveLength(0);
  });

  it('classifyLogLevel avoids painting NoError or 0 errors responses red while catching real errors/warnings', () => {
    expect(classifyLogLevel('[DNS] response: ; header 447:RESPONSE:RD,RA:NoError:QUERY')).toBe('info');
    expect(classifyLogLevel('[ENGINE] Completed with 0 errors')).toBe('info');
    expect(classifyLogLevel('[HATA] Engine startup failed')).toBe('error');
    expect(classifyLogLevel('[ERROR] Invalid DNS config')).toBe('error');
    expect(classifyLogLevel('[UYARI] Could not resolve host')).toBe('warn');
    expect(classifyLogLevel('[DNS] request timed out: 447')).toBe('warn');
    expect(classifyLogLevel('[ENGINE] started successfully')).toBe('info');
  });

  it('startEngine emits SYNC_ACTIVE_PRESET, omits enabled, and passes provider + killSwitch', async () => {
    useEngineStore.setState({
      selectedDnsId: 'google',
      killSwitch: true,
      dnsForwarderEnabled: false,
    });

    await useEngineStore.getState().startEngine('tr-1');

    const syncPresetEvent = mockIpc.events.find((e) => e.event === IPC_EVENTS.SYNC_ACTIVE_PRESET);
    expect(syncPresetEvent?.payload).toBe('tr-1');

    const dnsCall = mockIpc.getCallsForCommand('sync_dns_settings').pop();
    expect(dnsCall?.payload).toMatchObject({
      provider: 'google',
      killSwitch: true,
    });
    expect(dnsCall?.payload).not.toHaveProperty('enabled');
  });

  it('syncDnsToBackend reverts store state and logs error on rolled_back stage', async () => {
    useEngineStore.setState({
      dnsProtocol: 'dot',
      dnsAdBlock: true,
      dnsCache: false,
      proxySocks5: '',
      dnsForwarderEnabled: true,
      language: 'en',
    });

    mockIpc.registerHandler('sync_dns_settings', () => ({
      configRevision: 4,
      protocol: 'doh',
      adblock: false,
      cache: true,
      socks5Proxy: '127.0.0.1:9050',
      forwarderActive: true,
      stage: 'rolled_back',
      rollbackPerformed: true,
    }));

    useEngineStore.getState().syncDnsToBackend();
    await vi.advanceTimersByTimeAsync(100);

    const state = useEngineStore.getState();
    expect(state.dnsProtocol).toBe('doh');
    expect(state.dnsAdBlock).toBe(false);
    expect(state.dnsCache).toBe(true);
    expect(state.proxySocks5).toBe('127.0.0.1:9050');
    expect(state.dnsForwarderEnabled).toBe(true);
    expect(state.logs.some((l) => l.level === 'error' && l.content.includes('rolled back'))).toBe(true);
    expect(state.logs.some((l) => l.content.includes('accepted'))).toBe(false);
  });

  it('setDnsProtocol returns false on DoT + SOCKS5 conflict and true otherwise', () => {
    useEngineStore.setState({ proxySocks5: '127.0.0.1:9050', dnsProtocol: 'doh' });
    expect(useEngineStore.getState().setDnsProtocol('dot')).toBe(false);
    expect(useEngineStore.getState().dnsProtocol).toBe('doh');

    useEngineStore.setState({ proxySocks5: '' });
    expect(useEngineStore.getState().setDnsProtocol('doh')).toBe(true);
    expect(useEngineStore.getState().setDnsProtocol('dot')).toBe(true);
    expect(useEngineStore.getState().dnsProtocol).toBe('dot');
  });

  it('deletePreset stops active engine before deleting and rethrows on IPC error', async () => {
    useEngineStore.setState({
      activePresetId: 'custom-1',
      status: { variant: 'ready', pid: 42, generation: 1, revision: 1, fingerprint: 'abc' },
    });

    await useEngineStore.getState().deletePreset('custom-1');
    const commands = mockIpc.getCommandNames();
    expect(commands.indexOf('stop_engine')).toBeGreaterThanOrEqual(0);
    expect(commands.indexOf('stop_engine')).toBeLessThan(commands.indexOf('delete_custom_preset'));

    mockIpc.registerError('delete_custom_preset', 'Permission denied');
    await expect(useEngineStore.getState().deletePreset('custom-2')).rejects.toThrow('Permission denied');
  });
});
