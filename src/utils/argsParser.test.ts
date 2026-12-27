import { describe, expect, it } from 'vitest';
import { DEFAULT_ADVANCED_CANDIDATE } from '../types/advanced';
import { serializeVerifiedAdvancedConfig } from './advancedSerializer';
import { validateAdvancedConfig } from './advancedValidator';
import {
  getPassthroughFlagValue,
  hasPassthroughFlag,
  parseAdvancedArguments,
  setPassthroughBooleanFlag,
  setPassthroughFlagValue,
  verifiedAdvancedConfigToCandidate,
} from './argsParser';
import type { AdvancedCapabilities } from '../types/advanced';

const CAPS: AdvancedCapabilities = {
  platform: 'windows',
  methods: {
    fake: { state: 'supported' },
    multisplit: { state: 'supported' },
    multidisorder: { state: 'supported' },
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

describe('Single-contract advanced argument parsing & passthrough helpers (ARCH-03)', () => {
  it('validates and serializes DEFAULT_ADVANCED_CANDIDATE canonically', () => {
    const validated = validateAdvancedConfig(DEFAULT_ADVANCED_CANDIDATE, CAPS);
    expect(validated.valid).toBe(true);
    if (validated.valid) {
      expect(serializeVerifiedAdvancedConfig(validated.config)).toEqual([
        '--wf-tcp=80,443',
        '--wf-udp=443',
        '--dpi-desync=fake,multidisorder',
        '--dpi-desync-autottl',
        '--dpi-desync-fooling=badseq',
        '--dpi-desync-split-pos=1',
        '--dpi-desync-any-protocol',
        '--dpi-desync-cutoff=d3',
      ]);
      expect(verifiedAdvancedConfigToCandidate(validated.config)).toEqual(DEFAULT_ADVANCED_CANDIDATE);
    }
  });

  it('rejects unsupported phantom flags with UNSUPPORTED_ARGUMENT diagnostics', () => {
    const parsed = parseAdvancedArguments([
      '--wf-tcp=80,443',
      '--bind-addr=127.0.0.1',
      '--ipset=C:/outside.txt',
      '--socks=127.0.0.1:1080',
      '--dpi-desync-http=fake',
    ], CAPS);

    expect(parsed.lossless).toBe(false);
    expect(parsed.diagnostics.map((d) => d.code)).toEqual([
      'UNSUPPORTED_ARGUMENT',
      'UNSUPPORTED_ARGUMENT',
      'UNSUPPORTED_ARGUMENT',
      'UNSUPPORTED_ARGUMENT',
    ]);
    expect(parsed.candidate.passthrough).toEqual([]);
  });

  it('records MALFORMED_INTEGER diagnostics for invalid integers and selectors', () => {
    const parsed = parseAdvancedArguments([
      '--dpi-desync-split-pos=2.5',
      '--dpi-desync-split-pos=sniextgarbage',
      '--dpi-desync-repeats=Infinity',
      '--dpi-desync-ttl=not-a-number',
    ], CAPS);

    expect(parsed.lossless).toBe(false);
    expect(parsed.diagnostics).toHaveLength(4);
    expect(parsed.diagnostics.every((d) => d.code === 'MALFORMED_INTEGER')).toBe(true);
  });

  it('preserves valid selectors and updates passthrough helpers immutably', () => {
    const parsed = parseAdvancedArguments([
      '--dpi-desync=multisplit',
      '--dpi-desync-split-pos=sniext+1',
      '--dpi-desync-any-protocol',
      '--dpi-desync-cutoff=d3',
    ], CAPS);
    expect(parsed.lossless).toBe(true);
    expect(parsed.candidate.splitPosition).toBe('sniext+1');

    const base = parsed.candidate.passthrough;
    expect(hasPassthroughFlag(base, '--dpi-desync-any-protocol')).toBe(true);
    expect(getPassthroughFlagValue(base, '--dpi-desync-cutoff=')).toBe('d3');
    expect(setPassthroughBooleanFlag(base, '--dpi-desync-any-protocol', false)).toEqual([
      '--dpi-desync-cutoff=d3',
    ]);
    expect(setPassthroughFlagValue(base, '--dpi-desync-cutoff=', 'd5')).toEqual([
      '--dpi-desync-any-protocol',
      '--dpi-desync-cutoff=d5',
    ]);
  });
});
