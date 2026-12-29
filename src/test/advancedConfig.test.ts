import { describe, expect, it } from 'vitest';
import { DEFAULT_ADVANCED_CANDIDATE, type AdvancedCapabilities } from '../types/advanced';
import { validateAdvancedConfig } from '../utils/advancedValidator';
import { serializeVerifiedAdvancedConfig } from '../utils/advancedSerializer';
import { parseAdvancedArguments, verifiedAdvancedConfigToCandidate } from '../utils/argsParser';
import builtinPresets from '../../presets/builtin.json';

const caps: AdvancedCapabilities = {
  platform: 'windows',
  methods: {
    syndata: { state: 'supported' },
    fake: { state: 'supported' },
    split: { state: 'supported' },
    multisplit: { state: 'supported' },
    multidisorder: { state: 'supported' },
    fakedsplit: { state: 'supported' },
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
    mss: { state: 'unsupported' },
    fakePayload: { state: 'unsupported' },
    fakeTlsSni: { state: 'unsupported' },
    bindAddress: { state: 'unsupported' },
    ipset: { state: 'unsupported' },
    tpws: { state: 'unsupported' },
  },
};

describe('Test Group A — Unified Advanced Config Parser & Candidate Contract', () => {
  it('A-01: parses empty arguments into an empty candidate', () => {
    const result = parseAdvancedArguments([], caps);
    expect(result.lossless).toBe(true);
    expect(result.candidate).toEqual({
      methods: [],
      tcpPorts: '',
      udpPorts: '',
      ttlMode: 'default',
      ttlValue: undefined,
      repeats: undefined,
      fooling: [],
      splitPosition: undefined,
      windowSize: undefined,
      passthrough: [],
    });
  });

  it('A-02: parses single and combined desync strategies cleanly', () => {
    expect(parseAdvancedArguments(['--dpi-desync=fake'], caps).candidate.methods).toEqual(['fake']);
    expect(parseAdvancedArguments(['--dpi-desync=fake,multidisorder'], caps).candidate.methods).toEqual([
      'fake',
      'multidisorder',
    ]);
  });

  it('A-03: preserves TCP and non-443 UDP port ranges', () => {
    const parsed = parseAdvancedArguments(['--wf-tcp=80,443,8443', '--wf-udp=50000-65535'], caps);
    expect(parsed.candidate.tcpPorts).toBe('80,443,8443');
    expect(parsed.candidate.udpPorts).toBe('50000-65535');
  });

  it('A-04: applies last-write-wins ordering for auto vs fixed TTL', () => {
    const autoToFixed = parseAdvancedArguments(['--dpi-desync-autottl', '--dpi-desync-ttl=5'], caps);
    expect(autoToFixed.candidate.ttlMode).toBe('fixed');
    expect(autoToFixed.candidate.ttlValue).toBe(5);

    const fixedToAuto = parseAdvancedArguments(['--dpi-desync-ttl=5', '--dpi-desync-autottl'], caps);
    expect(fixedToAuto.candidate.ttlMode).toBe('auto');
    expect(fixedToAuto.candidate.ttlValue).toBeUndefined();
  });

  it('A-05: quarantines unsupported phantom flags into diagnostics', () => {
    const unsupported = [
      '--mss=1300',
      '--tcp-window-size=1024',
      '--bind-addr=127.0.0.1',
      '--dpi-desync-fake-tls-sni=example.com',
      '--dpi-desync-http=fake',
      '--dpi-desync-https=multisplit',
      '--dpi-desync-quic=fake',
      '--dpi-desync2=multisplit',
    ];
    const parsed = parseAdvancedArguments(unsupported, caps);
    expect(parsed.diagnostics.map((d) => d.argument)).toEqual(unsupported);
    expect(parsed.candidate.passthrough).toEqual([]);
  });

  it('A-06: round-trips every built-in preset cleanly through the single candidate contract', () => {
    const presets = builtinPresets as Array<{ id: string; args: string[] }>;
    for (const preset of presets) {
      const parsed = parseAdvancedArguments(preset.args, caps);
      expect(parsed.lossless, `preset ${preset.id} had diagnostics`).toBe(true);

      const firstValidation = validateAdvancedConfig(parsed.candidate, caps);
      expect(firstValidation.valid, `preset ${preset.id} failed initial validation`).toBe(true);
      if (!firstValidation.valid) continue;

      const candidate = verifiedAdvancedConfigToCandidate(firstValidation.config);
      const secondValidation = validateAdvancedConfig(candidate, caps);
      expect(secondValidation.valid, `preset ${preset.id} failed round-trip validation`).toBe(true);
      if (!secondValidation.valid) continue;

      expect(serializeVerifiedAdvancedConfig(secondValidation.config)).toEqual(
        serializeVerifiedAdvancedConfig(firstValidation.config),
      );
    }
  });

  it('A-07: validates DEFAULT_ADVANCED_CANDIDATE', () => {
    const validated = validateAdvancedConfig(DEFAULT_ADVANCED_CANDIDATE, caps);
    expect(validated.valid).toBe(true);
  });
});

describe('M4.4 — Strict advancedValidator.ts checks', () => {
  it('rejects malformed port tokens instead of silently dropping them', () => {
    for (const badPorts of ['80abc', 'foo', '99999', '80-10', '80-90-100', '0']) {
      const tcpRes = validateAdvancedConfig({
        methods: ['fake'],
        tcpPorts: badPorts,
        udpPorts: '',
        ttlMode: 'default',
        fooling: [],
        passthrough: [],
      }, caps);
      expect(tcpRes.valid, `expected tcpPorts='${badPorts}' to be rejected`).toBe(false);

      const udpRes = validateAdvancedConfig({
        methods: ['fake'],
        tcpPorts: '80,443',
        udpPorts: badPorts,
        ttlMode: 'default',
        fooling: [],
        passthrough: [],
      }, caps);
      expect(udpRes.valid, `expected udpPorts='${badPorts}' to be rejected`).toBe(false);
    }
  });

  it('rejects malformed splitPosition and windowSize values', () => {
    for (const badSplit of ['sniextgarbage', 'sniext+', 'sniext+abc', 'sniext+1+2', '0', '99999']) {
      const res = validateAdvancedConfig({
        methods: ['multisplit'],
        tcpPorts: '80,443',
        udpPorts: '',
        ttlMode: 'default',
        fooling: [],
        splitPosition: badSplit,
        passthrough: [],
      }, caps);
      expect(res.valid, `expected splitPosition='${badSplit}' to be rejected`).toBe(false);
    }

    const badWindow = validateAdvancedConfig({
      methods: ['fake'],
      tcpPorts: '80,443',
      udpPorts: '',
      ttlMode: 'default',
      fooling: [],
      windowSize: '1300abc',
      passthrough: [],
    }, caps);
    expect(badWindow.valid).toBe(false);
  });

  it('accepts valid port ranges, split selectors, and numeric windowSize', () => {
    for (const goodSplit of ['sniext+1', 'host-2', '1']) {
      const res = validateAdvancedConfig({
        methods: ['multisplit'],
        tcpPorts: '80,443,50000-65535',
        udpPorts: '443',
        ttlMode: 'default',
        fooling: [],
        splitPosition: goodSplit,
        windowSize: '1300',
        passthrough: [],
      }, caps);
      expect(res.valid, `expected splitPosition='${goodSplit}' to be accepted`).toBe(true);
    }
  });

  it('enforces zapret v72.12 method matrix, strict phase ordering, repeats guard, and passthrough parity', () => {
    const expandedCaps: AdvancedCapabilities = {
      ...caps,
      methods: {
        ...caps.methods,
        rst: { state: 'supported' },
        split2: { state: 'supported' },
        disorder: { state: 'supported' },
        hostfakesplit: { state: 'supported' },
        fakeddisorder: { state: 'supported' },
      },
    };

    for (const badMethods of [['hostfake'], ['none'], ['fake', 'rst'], ['split', 'disorder']]) {
      const res = validateAdvancedConfig({
        methods: badMethods,
        tcpPorts: '443',
        udpPorts: '',
        ttlMode: 'default',
        fooling: [],
        passthrough: [],
      }, expandedCaps);
      expect(res.valid, `expected methods=${badMethods.join(',')} to be rejected`).toBe(false);
    }

    const danglingRepeats = validateAdvancedConfig({
      methods: [],
      tcpPorts: '443',
      udpPorts: '',
      ttlMode: 'default',
      repeats: 3,
      fooling: [],
      passthrough: [],
    }, expandedCaps);
    expect(danglingRepeats.valid).toBe(false);

    for (const badPassthrough of [
      '--qnum=200',
      '--dpi-desync-fwmark=0',
      '--debug2',
      '--unknown=1',
      '--dpi-desync-split-seqovl=32768',
      '--dpi-desync-badseq-increment=0',
      '--dpi-desync-cutoff="d3"',
      '--dpi-desync-cutoff=d3\n',
    ]) {
      const res = validateAdvancedConfig({
        methods: ['fake'],
        tcpPorts: '443',
        udpPorts: '',
        ttlMode: 'auto',
        fooling: [],
        passthrough: [badPassthrough],
      }, expandedCaps);
      expect(res.valid, `expected passthrough='${badPassthrough}' to be rejected`).toBe(false);
    }

    const tooManyArgs = validateAdvancedConfig({
      methods: ['fake'],
      tcpPorts: '443',
      udpPorts: '',
      ttlMode: 'auto',
      fooling: [],
      passthrough: Array.from({ length: 28 }, () => '--dpi-desync-any-protocol'),
    }, expandedCaps);
    expect(tooManyArgs.valid).toBe(false);

    for (const splitMethod of ['hostfakesplit', 'fakeddisorder']) {
      const res = validateAdvancedConfig({
        methods: ['fake', splitMethod],
        tcpPorts: '443',
        udpPorts: '',
        ttlMode: 'auto',
        fooling: ['badseq'],
        splitPosition: '1',
        passthrough: [
          '--dpi-desync-any-protocol',
          '--debug',
          '--dpi-desync-cutoff=d3',
          '--dpi-desync-split-seqovl=32767',
          '--dpi-desync-badseq-increment=-1000',
          '--filter-tcp=80,443',
        ],
      }, expandedCaps);
      expect(res.valid, `expected ${splitMethod} + valid passthrough to be accepted`).toBe(true);
    }
  });
});
