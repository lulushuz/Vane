// @vitest-environment jsdom
import { mockIpc, resetStoreToDefaults } from '../mockIpc';
import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mockWindow = vi.hoisted(() => ({
  isFocused: vi.fn(() => Promise.resolve(true)),
  onFocusChanged: vi.fn(() => Promise.resolve(() => {})),
  onCloseRequested: vi.fn(() => Promise.resolve(() => {})),
  close: vi.fn(() => Promise.resolve()),
  hide: vi.fn(() => Promise.resolve()),
  minimize: vi.fn(() => Promise.resolve()),
  toggleMaximize: vi.fn(() => Promise.resolve()),
  startDragging: vi.fn(() => Promise.resolve()),
}));

vi.mock('@tauri-apps/api/webviewWindow', () => ({
  getCurrentWebviewWindow: () => mockWindow,
}));

vi.mock('@tauri-apps/api/app', () => ({
  getVersion: () => Promise.resolve('0.4.0'),
}));

vi.mock('@tauri-apps/plugin-dialog', () => ({
  save: vi.fn(() => Promise.resolve(null)),
}));

import { useEventListeners } from '../../hooks/useEventListeners';
import { ipcSyncCoordinator } from '../../services/ipcSyncCoordinator';
import { useEngineStore } from '../../store/engineStore';
import { IPC_EVENTS, type RuntimeSnapshot } from '../../types/ipc';
import { translations } from '../../utils/translations';
import { AdvancedView } from '../../views/AdvancedView';
import { DnsView } from '../../views/DnsView';
import { PatternView } from '../../views/PatternView';
import { SettingsWindow } from '../../views/SettingsWindow';
import { WidgetView } from '../../views/WidgetView';

function makeSnapshot(overrides: Partial<RuntimeSnapshot> = {}): RuntimeSnapshot {
  return {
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
    healthCheckTargets: ['discord.com'],
    selectedDnsId: '',
    dnsCustomPrimary: '',
    dnsCustomSecondary: '',
    ...overrides,
  };
}

function defaultForwarderStatus(overrides: Partial<{
  active: boolean;
  port: number;
  endpoint: string;
  protocol: 'doh' | 'dot';
  adblock: boolean;
  cache: boolean;
  watchdogEnabled: boolean;
}> = {}) {
  return {
    active: false,
    port: 53,
    endpoint: 'https://cloudflare-dns.com/dns-query',
    protocol: 'doh' as const,
    adblock: false,
    cache: true,
    watchdogEnabled: true,
    ...overrides,
  };
}

beforeEach(() => {
  mockIpc.reset();
  resetStoreToDefaults();
  mockWindow.isFocused.mockClear();
  mockWindow.onFocusChanged.mockClear();
  mockWindow.onCloseRequested.mockClear();
  mockWindow.close.mockClear();
  mockWindow.hide.mockClear();
  mockWindow.minimize.mockClear();
  mockWindow.toggleMaximize.mockClear();
  mockWindow.startDragging.mockClear();
});

afterEach(() => {
  cleanup();
});

describe('WidgetView DOM interactions', () => {
  it('displays version, enables toggle after verification, starts and stops engine, and opens settings', async () => {
    const user = userEvent.setup();
    render(<WidgetView />);

    await waitFor(() => {
      expect(screen.getByText('v0.4.0')).toBeTruthy();
    });

    const toggleBtn = screen.getByRole('button', { name: translations.en.toggleEngineAriaLabel }) as HTMLButtonElement;
    await waitFor(() => {
      expect(toggleBtn.disabled).toBe(false);
    });

    await user.click(toggleBtn);
    await waitFor(() => {
      expect(mockIpc.getCallsForCommand('start_engine_with_dns_guard')).toHaveLength(1);
    });

    act(() => {
      useEngineStore.setState({
        status: { variant: 'ready', generation: 1, revision: 1, fingerprint: 'fp', pid: 100 },
      });
    });

    await user.click(toggleBtn);
    await waitFor(() => {
      expect(mockIpc.getCallsForCommand('stop_engine')).toHaveLength(1);
    });

    await user.click(screen.getByRole('button', { name: translations.en.advancedSettings }));
    expect(mockIpc.getCallsForCommand('open_settings_window')).toHaveLength(1);
  });

  it('keeps toggle disabled and shows integrity error when artifact verification reports modified', async () => {
    const user = userEvent.setup();
    mockIpc.registerHandler('get_artifact_integrity_status', () => ({
      status: 'modified',
      target: 'LinuxX64',
      verifiedArtifacts: 0,
      failedArtifactId: 'nfqws',
      errorCode: 'artifact_hash_mismatch',
      lastVerifiedAt: '1700000000',
    }));

    render(<WidgetView />);

    await waitFor(() => {
      expect(screen.getByText(translations.en.integrityFailedError)).toBeTruthy();
    });

    const toggleBtn = screen.getByRole('button', { name: translations.en.toggleEngineAriaLabel }) as HTMLButtonElement;
    expect(toggleBtn.disabled).toBe(true);
    await user.click(toggleBtn);
    expect(mockIpc.getCallsForCommand('start_engine_with_dns_guard')).toHaveLength(0);
  });

  it('renders error box message when engine status is error', async () => {
    useEngineStore.setState({
      status: { variant: 'error', message: 'Engine failed' },
    });

    render(<WidgetView />);

    await waitFor(() => {
      expect(screen.getByText('Engine failed')).toBeTruthy();
    });
  });

  it('stays in Connecting during pre-start stopped snapshots and shows auth error toast on AUTHORIZATION_FAILED', async () => {
    const user = userEvent.setup();
    let resolveBypass: ((val: unknown) => void) | null = null;
    mockIpc.registerHandler('sync_bypass_config', () => new Promise((resolve) => {
      resolveBypass = resolve;
    }));
    mockIpc.registerError('start_engine_with_dns_guard', {
      code: 'AUTHORIZATION_FAILED',
      message: 'Polkit prompt dismissed',
    });

    render(<WidgetView />);

    const toggleBtn = screen.getByRole('button', { name: translations.en.toggleEngineAriaLabel }) as HTMLButtonElement;
    await waitFor(() => {
      expect(toggleBtn.disabled).toBe(false);
    });

    await user.click(toggleBtn);
    await waitFor(() => {
      expect(mockIpc.getCallsForCommand('sync_bypass_config')).toHaveLength(1);
    });

    // Simulate intermediate stopped snapshot emitted by set_active_preset / sync_bypass_config.
    act(() => {
      useEngineStore.setState({ status: { variant: 'stopped' } });
    });
    expect(screen.getByText(translations.en.statusConnecting)).toBeTruthy();
    expect(screen.queryByText(translations.en.statusDisconnected)).toBeNull();

    await act(async () => {
      resolveBypass?.({
        mode: 'all',
        domainCount: 0,
        configRevision: 1,
        configFingerprint: 'fp',
        stage: 'prepared',
        appliedRevision: null,
        appliedFingerprint: null,
        engineRestarted: false,
        engineRunning: false,
        rollbackPerformed: false,
        rollbackSucceeded: false,
        superseded: false,
        whitelistDomains: [],
        blacklistDomains: [],
        canonicalWhitelistDomains: [],
        canonicalBlacklistDomains: [],
        activePresetId: 'default',
      });
    });

    await waitFor(() => {
      expect(screen.getByText(translations.en.authFailedError)).toBeTruthy();
    });
    expect(useEngineStore.getState().status).toMatchObject({
      variant: 'error',
      code: 'AUTHORIZATION_FAILED',
    });
  });

  it('shows reconnecting progress during recovering status and cancels recovery on toggle click', async () => {
    const user = userEvent.setup();
    useEngineStore.setState({
      status: { variant: 'recovering', attempt: 2, maxAttempts: 3, retryInSecs: 5 },
    });

    render(<WidgetView />);

    await waitFor(() => {
      expect(screen.getByText('Reconnecting (2/3)...')).toBeTruthy();
    });

    const toggleBtn = screen.getByRole('button', { name: translations.en.toggleEngineAriaLabel }) as HTMLButtonElement;
    await waitFor(() => {
      expect(toggleBtn.disabled).toBe(false);
    });
    await user.click(toggleBtn);
    await waitFor(() => {
      expect(mockIpc.getCallsForCommand('stop_engine')).toHaveLength(1);
    });
  });
});

describe('DnsView DOM interactions', () => {
  it('loads providers, applies Google, validates custom DNS, toggles forwarder, and omits stale enabled key', async () => {
    const user = userEvent.setup();
    mockIpc.registerHandler('get_doh_forwarder_status', () => defaultForwarderStatus());
    mockIpc.registerHandler('start_doh_forwarder', () => defaultForwarderStatus({ active: true }));

    useEngineStore.setState({
      dnsProviders: [
        { id: 'cloudflare', name: 'Cloudflare', primary: '1.1.1.1', secondary: '1.0.0.1' },
        { id: 'google', name: 'Google', primary: '8.8.8.8', secondary: '8.8.4.4' },
      ],
      dnsSynced: true,
    });

    render(<DnsView />);

    await waitFor(() => {
      expect(mockIpc.getCallsForCommand('get_doh_forwarder_status').length).toBeGreaterThanOrEqual(1);
    });

    await user.click(screen.getByRole('button', { name: /Google/ }));
    await waitFor(() => {
      expect(mockIpc.getCallsForCommand('apply_dns_settings')).toHaveLength(1);
    });
    expect(mockIpc.getCallsForCommand('apply_dns_settings')[0].payload).toEqual({
      primary: '8.8.8.8',
      secondary: '8.8.4.4',
    });
    expect(useEngineStore.getState().selectedDnsId).toBe('google');

    // Custom DNS: invalid IPv4 rejected without IPC call.
    await user.click(screen.getByRole('button', { name: new RegExp(translations.en.customDnsEntry) }));
    const primaryInput = screen.getByPlaceholderText('Primary DNS');
    await user.clear(primaryInput);
    await user.type(primaryInput, '127.0.0.1');
    await user.click(screen.getByRole('button', { name: translations.en.save }));
    expect(screen.getByText('Enter a valid primary IPv4 DNS address.')).toBeTruthy();
    expect(mockIpc.getCallsForCommand('apply_dns_settings')).toHaveLength(1);

    // Custom DNS: valid primary with empty secondary accepted.
    await user.clear(primaryInput);
    await user.type(primaryInput, '9.9.9.9');
    await user.click(screen.getByRole('button', { name: translations.en.save }));
    await waitFor(() => {
      expect(mockIpc.getCallsForCommand('apply_dns_settings')).toHaveLength(2);
    });
    expect(mockIpc.getCallsForCommand('apply_dns_settings')[1].payload).toEqual({
      primary: '9.9.9.9',
      secondary: '',
    });

    // Start forwarder and sync AdBlock, Cache, and DoT protocol without stale `enabled` key.
    await user.click(screen.getByRole('button', { name: translations.en.startForwarder }));
    await waitFor(() => {
      expect(mockIpc.getCallsForCommand('start_doh_forwarder')).toHaveLength(1);
    });

    await user.click(screen.getByRole('switch', { name: translations.en.localAdblock }));
    await user.click(screen.getByRole('switch', { name: translations.en.dnsCache }));
    await user.click(screen.getByRole('button', { name: translations.en.transportProtocol }));
    await user.click(screen.getByRole('option', { name: /DNS over TLS/ }));

    act(() => {
      ipcSyncCoordinator.flushPendingSyncs();
    });

    await waitFor(() => {
      expect(mockIpc.getCallsForCommand('sync_dns_settings').length).toBeGreaterThanOrEqual(1);
    });
    const syncCalls = mockIpc.getCallsForCommand('sync_dns_settings');
    const lastSyncPayload = syncCalls[syncCalls.length - 1].payload ?? {};
    expect('enabled' in lastSyncPayload).toBe(false);
    expect(lastSyncPayload.protocol).toBe('dot');
    expect(lastSyncPayload.adblock).toBe(true);
    expect(lastSyncPayload.cache).toBe(false);
  });

  it('rejects switching to DoT while SOCKS5 proxy is configured', async () => {
    const user = userEvent.setup();
    mockIpc.registerHandler('get_doh_forwarder_status', () => defaultForwarderStatus());
    useEngineStore.setState({
      proxySocks5: '127.0.0.1:1080',
      dnsProtocol: 'doh',
      dnsSynced: true,
    });

    render(<DnsView />);

    await user.click(screen.getByRole('button', { name: translations.en.transportProtocol }));
    await user.click(screen.getByRole('option', { name: /DNS over TLS/ }));

    expect(
      screen.getByText('DoT cannot be selected while SOCKS5 is configured; clear the proxy first.'),
    ).toBeTruthy();
    expect(useEngineStore.getState().dnsProtocol).toBe('doh');
  });

  it('saves custom DNS with a single atomic set_dns_provider_selection IPC call', async () => {
    const user = userEvent.setup();
    mockIpc.registerHandler('get_doh_forwarder_status', () => defaultForwarderStatus());
    mockIpc.registerHandler('apply_dns_settings', () => ({
      success: true,
      appliedAdapters: ['eth0'],
      error: null,
    }));
    useEngineStore.setState({
      selectedDnsId: 'cloudflare',
      dnsCustomPrimary: '',
      dnsCustomSecondary: '',
      dnsSynced: true,
      dnsForwarderEnabled: false,
      dnsProviders: [
        { id: 'cloudflare', name: 'Cloudflare', primary: '1.1.1.1', secondary: '1.0.0.1' },
      ],
    });

    render(<DnsView />);

    await user.click(screen.getByRole('button', { name: new RegExp(translations.en.customDnsEntry) }));
    const primaryInput = screen.getByPlaceholderText('Primary DNS');
    const secondaryInput = screen.getByPlaceholderText('Secondary DNS');
    await user.type(primaryInput, '9.9.9.9');
    await user.type(secondaryInput, '149.112.112.112');
    await user.click(screen.getByRole('button', { name: translations.en.save }));

    await waitFor(() => {
      expect(mockIpc.getCallsForCommand('set_dns_provider_selection')).toHaveLength(1);
    });
    expect(mockIpc.getCallsForCommand('set_dns_provider_selection')[0].payload).toEqual({
      selectedDnsId: 'custom',
      customPrimary: '9.9.9.9',
      customSecondary: '149.112.112.112',
    });
    expect(useEngineStore.getState().selectedDnsId).toBe('custom');
    expect(useEngineStore.getState().dnsCustomPrimary).toBe('9.9.9.9');
    expect(useEngineStore.getState().dnsCustomSecondary).toBe('149.112.112.112');
  });
});

describe('PatternView DOM interactions', () => {
  it('opens empty whitelist draft, sanitizes valid domain, rejects IPv4, and falls back to all when last domain is removed', async () => {
    const user = userEvent.setup();
    render(<PatternView />);

    await user.click(screen.getByRole('button', { name: 'Bypass mode' }));
    await user.click(screen.getByRole('option', { name: new RegExp(translations.en.onlyWhitelist) }));

    expect(
      screen.getByText('Add at least one domain to activate Whitelist mode. All sites are currently active.'),
    ).toBeTruthy();

    const input = screen.getByPlaceholderText('example.com');
    await user.type(input, '1.1.1.1');
    await user.click(screen.getByRole('button', { name: 'Add' }));
    expect(screen.getByText(/is not a valid domain/)).toBeTruthy();
    expect(mockIpc.getCallsForCommand('sync_bypass_config')).toHaveLength(0);

    await user.clear(input);
    await user.type(input, 'https://*.Discord.com/app');
    await user.click(screen.getByRole('button', { name: 'Add' }));

    expect(screen.getByText('discord.com')).toBeTruthy();
    act(() => {
      ipcSyncCoordinator.flushPendingSyncs();
    });

    await waitFor(() => {
      expect(mockIpc.getCallsForCommand('sync_bypass_config').length).toBeGreaterThanOrEqual(1);
    });
    const addedCall = mockIpc.getCallsForCommand('sync_bypass_config')[0].payload ?? {};
    expect(addedCall.mode).toBe('whitelist');
    expect(addedCall.whitelistDomains).toEqual(['discord.com']);

    await user.click(screen.getByRole('button', { name: translations.en.remove }));
    expect(useEngineStore.getState().bypassMode).toBe('all');
    expect(useEngineStore.getState().whitelistDomains).toEqual([]);
  });
});

describe('AdvancedView DOM interactions', () => {
  it('transitions from null capabilities without hook errors and handles Kill Switch rejection cleanly', async () => {
    const user = userEvent.setup();
    let resolveCaps: ((value: unknown) => void) | null = null;
    mockIpc.registerHandler(
      'get_advanced_capabilities',
      () => new Promise((resolve) => { resolveCaps = resolve; }),
    );
    mockIpc.registerError('sync_bypass_config', {
      code: 'PERMISSION_DENIED',
      message: 'Elevated privileges required',
    });

    useEngineStore.setState({
      presets: [
        {
          id: 'default',
          label: 'Default',
          description: 'Default preset',
          icon: 'zap',
          args: ['--wf-tcp=80,443', '--dpi-desync=fake'],
          isCustom: false,
          priority: 1,
          category: 'general',
        },
      ],
      activePresetId: 'default',
    });

    render(<AdvancedView />);

    await act(async () => {
      resolveCaps?.({
        platform: 'linux',
        methods: { fake: { state: 'supported' } },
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
      });
    });

    const killSwitch = screen.getByRole('switch', { name: translations.en.dnsLeakProtection });
    await user.click(killSwitch);

    await waitFor(() => {
      expect(mockIpc.getCallsForCommand('sync_bypass_config')).toHaveLength(1);
    });
    expect(mockIpc.getCallsForCommand('sync_bypass_config')[0].payload?.killSwitch).toBe(true);
    await waitFor(() => {
      expect(useEngineStore.getState().killSwitch).toBe(false);
    });
    expect(useEngineStore.getState().logs.some((line) => line.content.includes('PERMISSION_DENIED'))).toBe(true);
  });
});

describe('useEventListeners and SettingsWindow DOM interactions', () => {
  function ListenerHarness({ subscribeLogs }: { subscribeLogs: boolean }) {
    useEventListeners(subscribeLogs);
    return null;
  }

  it('gates runtime snapshots monotonically, respects subscribeLogs, syncs language without echo, and cleans up listeners', async () => {
    const { unmount } = render(<ListenerHarness subscribeLogs />);

    await waitFor(() => {
      expect(mockIpc.getListenerCount(IPC_EVENTS.RUNTIME_STATE_CHANGED)).toBe(1);
      expect(mockIpc.getListenerCount(IPC_EVENTS.LOG_STRUCTURED)).toBe(1);
    });

    act(() => {
      mockIpc.dispatchEvent(IPC_EVENTS.RUNTIME_STATE_CHANGED, makeSnapshot({
        stateRevision: 5,
        activePresetId: 'preset-5',
      }));
    });
    expect(useEngineStore.getState().activePresetId).toBe('preset-5');

    // Stale revision 3 must be ignored.
    act(() => {
      mockIpc.dispatchEvent(IPC_EVENTS.RUNTIME_STATE_CHANGED, makeSnapshot({
        stateRevision: 3,
        activePresetId: 'stale-3',
      }));
    });
    expect(useEngineStore.getState().activePresetId).toBe('preset-5');

    // Newer revision 6 must apply.
    act(() => {
      mockIpc.dispatchEvent(IPC_EVENTS.RUNTIME_STATE_CHANGED, makeSnapshot({
        stateRevision: 6,
        activePresetId: 'preset-6',
      }));
    });
    expect(useEngineStore.getState().activePresetId).toBe('preset-6');

    act(() => {
      mockIpc.dispatchEvent(IPC_EVENTS.LOG_STRUCTURED, {
        code: 'NETWORK_CHANGED',
        category: 'SYSTEM',
        level: 'warn',
        timestampMs: Date.now(),
        params: {},
      });
    });
    expect(useEngineStore.getState().logs.length).toBe(1);

    act(() => {
      mockIpc.dispatchEvent(IPC_EVENTS.SYNC_LANGUAGE, 'tr');
    });
    expect(useEngineStore.getState().language).toBe('tr');
    expect(mockIpc.events.filter((e) => e.event === IPC_EVENTS.SYNC_LANGUAGE)).toHaveLength(0);

    unmount();
    expect(mockIpc.getListenerCount()).toBe(0);

    const silentHarness = render(<ListenerHarness subscribeLogs={false} />);
    await waitFor(() => {
      expect(mockIpc.getListenerCount(IPC_EVENTS.RUNTIME_STATE_CHANGED)).toBe(1);
    });
    expect(mockIpc.getListenerCount(IPC_EVENTS.LOG_STRUCTURED)).toBe(0);

    const logCountBefore = useEngineStore.getState().logs.length;
    act(() => {
      mockIpc.dispatchEvent(IPC_EVENTS.LOG_STRUCTURED, {
        code: 'NETWORK_CHANGED',
        category: 'SYSTEM',
        level: 'warn',
        timestampMs: Date.now(),
        params: {},
      });
    });
    expect(useEngineStore.getState().logs.length).toBe(logCountBefore);

    silentHarness.unmount();
    expect(mockIpc.getListenerCount()).toBe(0);
  });

  it('flushes pending syncs on close and prompts confirmation when Advanced has unsaved changes', async () => {
    const user = userEvent.setup();
    const flushSpy = vi.spyOn(ipcSyncCoordinator, 'flushPendingSyncs');
    mockIpc.registerHandler('get_system_info', () => ({ device_model: 'Test PC', os: 'linux' }));
    mockIpc.registerHandler('is_elevated', () => false);
    mockIpc.registerHandler('check_autostart', () => false);
    mockIpc.registerHandler('get_cached_geoip', () => null);
    mockIpc.registerHandler('check_for_updates', () => null);

    const { unmount } = render(<SettingsWindow />);
    await user.click(screen.getByRole('button', { name: translations.en.close }));

    await waitFor(() => {
      expect(flushSpy).toHaveBeenCalledTimes(1);
      expect(mockWindow.close).toHaveBeenCalledTimes(1);
    });

    unmount();
    flushSpy.mockClear();
    mockWindow.close.mockClear();

    useEngineStore.setState({ advancedDirty: true });
    render(<SettingsWindow />);

    await user.click(screen.getByRole('button', { name: translations.en.close }));
    expect(screen.getByRole('dialog')).toBeTruthy();
    expect(mockWindow.close).toHaveBeenCalledTimes(0);

    await user.click(screen.getByRole('button', { name: 'Close Without Saving' }));
    await waitFor(() => {
      expect(flushSpy).toHaveBeenCalledTimes(1);
      expect(mockWindow.close).toHaveBeenCalledTimes(1);
    });
  });
});
