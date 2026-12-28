import { describe, expect, it, beforeEach } from 'vitest';
import { mockIpc, resetStoreToDefaults } from './mockIpc';
import { useEngineStore } from '../store/engineStore';
import { parseAdvancedArguments } from '../utils/argsParser';
import { validateAdvancedConfig } from '../utils/advancedValidator';
import { serializeVerifiedAdvancedConfig } from '../utils/advancedSerializer';
import type { AdvancedCapabilities } from '../types/advanced';

describe('Bug Reproducer Tests (P01 Behavior Freezing)', () => {
  beforeEach(() => {
    mockIpc.reset();
    resetStoreToDefaults();
  });

  it('BR-01 resolved: engine restart uses the verified Pattern snapshot', async () => {
    useEngineStore.setState({
      bypassMode: 'whitelist',
      whitelistDomains: ['verified-authoritative.com'],
    });

    const startPromise = useEngineStore.getState().startEngine('default');

    const bypassCall = mockIpc.getCallsForCommand('sync_bypass_config').pop();
    expect(bypassCall).toBeDefined();
    expect(bypassCall?.payload?.mode).toBe('whitelist');
    expect(bypassCall?.payload?.whitelistDomains).toEqual(['verified-authoritative.com']);

    await startPromise;
  });


  it('BR-03: verifies legacy doq selection is migrated to doh upon state hydration (R-14 resolved)', async () => {
    const { migratePersistedEngineState } = await import('../store/persistence');
    const migrated = migratePersistedEngineState({ dnsProtocol: 'doq' });
    expect(migrated.dnsProtocol).toBe('doh');
  });

  it('BR-04: syncs whitelist bypass config and preserves Prepared stage when engine is stopped', async () => {
    mockIpc.registerHandler('sync_bypass_config', () => ({
      configRevision: 1,
      mode: 'whitelist',
      domainCount: 1,
      whitelistDomains: ['site.com'],
      blacklistDomains: [],
      canonicalWhitelistDomains: ['site.com'],
      canonicalBlacklistDomains: [],
      stage: 'prepared',
      engineRunning: false,
      engineRestarted: false,
    }));

    useEngineStore.getState().setBypassMode('whitelist');
    useEngineStore.getState().setWhitelistDomains(['site.com']);
    await new Promise((resolve) => setTimeout(resolve, 150));

    const bypassCall = mockIpc.getCallsForCommand('sync_bypass_config').pop();
    expect(bypassCall).toBeDefined();
    expect(bypassCall?.payload?.mode).toBe('whitelist');
    expect(bypassCall?.payload?.whitelistDomains).toEqual(['site.com']);
    expect(useEngineStore.getState().bypassMode).toBe('whitelist');
    expect(useEngineStore.getState().whitelistDomains).toEqual(['site.com']);
    expect(useEngineStore.getState().status.variant).toBe('stopped');
  });

  it('BR-06 resolved: non-443 UDP port ranges survive Advanced parse and serialization', () => {
    const caps: AdvancedCapabilities = {
      platform: 'windows',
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
        mss: { state: 'unsupported' },
        fakePayload: { state: 'unsupported' },
        fakeTlsSni: { state: 'unsupported' },
        bindAddress: { state: 'unsupported' },
        ipset: { state: 'unsupported' },
        tpws: { state: 'unsupported' },
      },
    };
    const rawArgs = ['--wf-tcp=80,443', '--wf-udp=50000-65535', '--dpi-desync=fake'];
    const parsed = parseAdvancedArguments(rawArgs, caps);
    const validated = validateAdvancedConfig(parsed.candidate, caps);
    expect(validated.valid).toBe(true);
    if (validated.valid) {
      expect(serializeVerifiedAdvancedConfig(validated.config)).toContain('--wf-udp=50000-65535');
    }
  });

  it('BR-07 resolved: late start completion cannot override a newer stop operation', async () => {
    let resolveStart: (val: any) => void;
    const slowStartPromise = new Promise((r) => {
      resolveStart = r;
    });

    mockIpc.registerHandler('start_engine_with_dns_guard', () => slowStartPromise);

    const startPromise = useEngineStore.getState().startEngine('default');
    expect(useEngineStore.getState().status).toEqual({ variant: 'starting' });

    // Stop engine while start is in flight
    await useEngineStore.getState().stopEngine();
    expect(useEngineStore.getState().status).toEqual({ variant: 'stopped' });

    // Resolve slow start afterwards
    resolveStart!({ variant: 'ready', pid: 7777, generation: 1, revision: 1, fingerprint: 'fixture' });
    await startPromise;

    // Late start completion MUST NOT override status to running when stop was requested
    expect(useEngineStore.getState().status).toEqual({ variant: 'stopped' });
  });

  it('BR-08 resolved: stale DNS responses cannot override a newer backend revision', async () => {
    let resolveFirstDns: (val: any) => void;
    const slowDnsPromise = new Promise((r) => {
      resolveFirstDns = r;
    });

    let callCount = 0;
    mockIpc.registerHandler('sync_dns_settings', () => {
      callCount++;
      if (callCount === 1) return slowDnsPromise;
      return { configRevision: 2, protocol: 'dot', adblock: false, cache: true, stage: 'applied' };
    });

    // Call 1
    useEngineStore.getState().setDnsAdBlock(true);

    // Call 2
    useEngineStore.getState().setDnsAdBlock(false);

    // Resolve call 1 after call 2 with stale revision 1
    resolveFirstDns!({ configRevision: 1, protocol: 'doh', adblock: true, cache: true, stage: 'applied', superseded: true });
    await Promise.resolve();

    expect(useEngineStore.getState().dnsAdBlock).toBe(false);
  });
});
