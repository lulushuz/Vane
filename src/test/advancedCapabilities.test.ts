if (typeof window === 'undefined') {
  (globalThis as any).window = globalThis;
}
if (!(globalThis as any).window.__TAURI_INTERNALS__) {
  (globalThis as any).window.__TAURI_INTERNALS__ = {
    invoke: () => Promise.resolve(null),
    plugins: {},
  };
}

import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';

vi.mock('framer-motion', () => ({
  motion: new Proxy(
    {},
    {
      get: (_target, tag: string) =>
        ({
          children,
          layout: _l,
          transition: _t,
          ...props
        }: { children?: ReactNode; [k: string]: unknown }) =>
          createElement(tag, props, children),
    },
  ),
}));

import { parseAdvancedArguments } from '../utils/argsParser';
import { formatPortRanges, parsePortRanges, validateAdvancedConfig } from '../utils/advancedValidator';
import { serializeVerifiedAdvancedConfig } from '../utils/advancedSerializer';
import {
  DEFAULT_ADVANCED_CANDIDATE,
  type AdvancedCapabilities,
  type AdvancedConfigCandidate,
} from '../types/advanced';
import { DpiDesyncCard } from '../components/advanced/cards/DpiDesyncCard';
import { PacketTrafficCard } from '../components/advanced/cards/PacketTrafficCard';
import { ProtocolPortsCard } from '../components/advanced/cards/ProtocolPortsCard';
import { EvasionFoolingCard } from '../components/advanced/cards/EvasionFoolingCard';

const mockCapabilities: AdvancedCapabilities = {
  platform: 'windows',
  methods: {
    syndata: { state: 'supported' },
    fake: { state: 'supported' },
    split: { state: 'supported' },
    multisplit: { state: 'supported' },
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
    mss: { state: 'unsupported', reason: 'Not supported' },
    fakePayload: { state: 'unsupported', reason: 'Not supported' },
    fakeTlsSni: { state: 'unsupported', reason: 'Not supported' },
    bindAddress: { state: 'unsupported', reason: 'Not supported' },
    ipset: { state: 'unsupported', reason: 'Not supported' },
    tpws: { state: 'unsupported', reason: 'Not supported' },
  },
};

describe('P09 Typed Advanced Configuration Contract & BR-06 Resolution', () => {
  it('BR-06 resolved: non-443 UDP port ranges survive Advanced parse and serialization', () => {
    const inputArgs = ['--wf-udp=50000-65535', '--dpi-desync=fake'];
    const parseResult = parseAdvancedArguments(inputArgs, mockCapabilities);

    expect(parseResult.candidate.udpPorts).toBe('50000-65535');
    const validated = validateAdvancedConfig(parseResult.candidate, mockCapabilities);
    expect(validated.valid).toBe(true);

    if (validated.valid) {
      const outputArgs = serializeVerifiedAdvancedConfig(validated.config);
      expect(outputArgs).toEqual(['--wf-udp=50000-65535', '--dpi-desync=fake']);
    }
  });

  it('parses and formats single and multi-range port specifications', () => {
    const parsed = parsePortRanges('80, 443, 50000-65535');
    expect(parsed).toEqual([
      { start: 80, end: 80 },
      { start: 443, end: 443 },
      { start: 50000, end: 65535 },
    ]);
    expect(formatPortRanges(parsed)).toBe('80,443,50000-65535');
  });

  it('rejects invalid port range specifications', () => {
    expect(parsePortRanges('0')).toEqual([]);
    expect(parsePortRanges('65536')).toEqual([]);
    expect(parsePortRanges('443-80')).toEqual([]);
    expect(parsePortRanges('80,,443')).toEqual([
      { start: 80, end: 80 },
      { start: 443, end: 443 },
    ]);
  });

  it('validates desync strategy phase ordering and rejects descending phases', () => {
    const candidate: AdvancedConfigCandidate = {
      methods: ['fake', 'syndata'], // Phase 1 then Phase 0 (invalid)
      tcpPorts: '80,443',
      udpPorts: '',
      ttlMode: 'default',
      fooling: [],
      passthrough: [],
    };
    const result = validateAdvancedConfig(candidate, mockCapabilities);
    expect(result.valid).toBe(false);
  });

  it('validates TTL discriminated union and rejects invalid fixed TTL value', () => {
    const candidate: AdvancedConfigCandidate = {
      methods: ['fake'],
      tcpPorts: '443',
      udpPorts: '',
      ttlMode: 'fixed',
      ttlValue: 300, // Invalid > 255
      fooling: [],
      passthrough: [],
    };
    const result = validateAdvancedConfig(candidate, mockCapabilities);
    expect(result.valid).toBe(false);
  });

  it('rejects dangling split position without split method', () => {
    const candidate: AdvancedConfigCandidate = {
      methods: ['fake'],
      tcpPorts: '443',
      udpPorts: '',
      ttlMode: 'default',
      fooling: [],
      splitPosition: '2',
      passthrough: [],
    };
    const result = validateAdvancedConfig(candidate, mockCapabilities);
    expect(result.valid).toBe(false);
  });

  it('filters out unsupported phantom fields during parse and serialization', () => {
    const inputArgs = ['--wf-tcp=443', '--dpi-desync=fake', '--mss=1400', '--ipset=blocklist'];
    const parseResult = parseAdvancedArguments(inputArgs, mockCapabilities);

    expect(parseResult.diagnostics).toHaveLength(2);
    expect(parseResult.diagnostics[0].code).toBe('UNSUPPORTED_ARGUMENT');

    const validated = validateAdvancedConfig(parseResult.candidate, mockCapabilities);
    expect(validated.valid).toBe(true);

    if (validated.valid) {
      const outputArgs = serializeVerifiedAdvancedConfig(validated.config);
      expect(outputArgs).toEqual(['--wf-tcp=443', '--dpi-desync=fake']);
    }
  });

  it('verifies round-trip for built-in TR-1 preset', () => {
    const tr1 = ['--wf-tcp=80,443', '--dpi-desync=fake,split', '--dpi-desync-repeats=2', '--dpi-desync-fooling=md5sig'];
    const parseResult = parseAdvancedArguments(tr1, mockCapabilities);
    const validated = validateAdvancedConfig(parseResult.candidate, mockCapabilities);
    expect(validated.valid).toBe(true);

    if (validated.valid) {
      const output = serializeVerifiedAdvancedConfig(validated.config);
      expect(output).toEqual(tr1);
    }
  });
});

describe('M6.1 — Capability-Driven Advanced UI & Legacy Contract Removal (ARCH-03)', () => {
  it('removes legacy dual config files and phantom cards from the repository', () => {
    const repoRoot = path.resolve(__dirname, '../..');
    expect(fs.existsSync(path.join(repoRoot, 'src/utils/advancedUiContract.ts'))).toBe(false);
    expect(fs.existsSync(path.join(repoRoot, 'src/components/advanced/cards/PayloadsCard.tsx'))).toBe(false);
    expect(fs.existsSync(path.join(repoRoot, 'src/components/advanced/cards/TProxyCard.tsx'))).toBe(false);

    const argsParserSrc = fs.readFileSync(path.join(repoRoot, 'src/utils/argsParser.ts'), 'utf8');
    expect(argsParserSrc).not.toContain('parseArgsToConfig');
    expect(argsParserSrc).not.toContain('serializeConfigToArgs');

    const advancedTypesSrc = fs.readFileSync(path.join(repoRoot, 'src/types/advanced.ts'), 'utf8');
    expect(advancedTypesSrc).not.toMatch(/export interface AdvancedConfig\s*\{/);
  });

  it('renders zero disabled phantom controls and hides unsupported options dynamically', () => {
    const restrictedCaps: AdvancedCapabilities = {
      ...mockCapabilities,
      platform: 'linux',
      traffic: {
        tcpFiltering: { state: 'experimental', reason: 'Pending live acceptance' },
        udpFiltering: { state: 'experimental', reason: 'Pending live acceptance' },
        customTcpPorts: { state: 'experimental', reason: 'Pending live acceptance' },
        customUdpPorts: { state: 'experimental', reason: 'Pending live acceptance' },
      },
      options: {
        ...mockCapabilities.options,
        splitPosition: { state: 'unsupported', reason: 'Disabled in test' },
        repeats: { state: 'unsupported', reason: 'Disabled in test' },
        fooling: { state: 'unsupported', reason: 'Disabled in test' },
      },
    };

    const desyncHtml = renderToStaticMarkup(
      createElement(DpiDesyncCard, {
        config: DEFAULT_ADVANCED_CANDIDATE,
        capabilities: restrictedCaps,
        update: () => {},
      }),
    );
    expect(desyncHtml).not.toContain('disabled=""');
    expect(desyncHtml).not.toContain('--dpi-desync-split-pos');
    expect(desyncHtml).not.toContain('HTTP Specific Strategy');

    const packetHtml = renderToStaticMarkup(
      createElement(PacketTrafficCard, {
        config: DEFAULT_ADVANCED_CANDIDATE,
        capabilities: restrictedCaps,
        update: () => {},
      }),
    );
    expect(packetHtml).not.toContain('disabled=""');
    expect(packetHtml).not.toContain('--dpi-desync-repeats');
    expect(packetHtml).not.toContain('--mss');

    const portsHtml = renderToStaticMarkup(
      createElement(ProtocolPortsCard, {
        config: DEFAULT_ADVANCED_CANDIDATE,
        capabilities: restrictedCaps,
        update: () => {},
      }),
    );
    expect(portsHtml).not.toContain('disabled=""');
    expect(portsHtml).not.toContain('--bind-addr');
    expect(portsHtml).toMatch(/Experimental|Deneysel/);

    const foolingHtml = renderToStaticMarkup(
      createElement(EvasionFoolingCard, {
        config: DEFAULT_ADVANCED_CANDIDATE,
        capabilities: restrictedCaps,
        update: () => {},
      }),
    );
    expect(foolingHtml).toBe('');
  });

  it('matches all cross-language fixtures in src-tauri/fixtures/advanced/*.json', () => {
    const fixturesDir = path.resolve(__dirname, '../../src-tauri/fixtures/advanced');
    const files = fs.readdirSync(fixturesDir).filter((name) => name.endsWith('.json')).sort();
    expect(files.length).toBeGreaterThanOrEqual(8);

    for (const file of files) {
      const spec = JSON.parse(fs.readFileSync(path.join(fixturesDir, file), 'utf8')) as {
        name: string;
        platform: string;
        inputArgs: string[];
        valid: boolean;
        expectedCanonicalArgs: string[];
      };
      const parsed = parseAdvancedArguments(spec.inputArgs, mockCapabilities);
      const validated = validateAdvancedConfig(parsed.candidate, mockCapabilities);
      const accepted = validated.valid && parsed.diagnostics.length === 0;
      expect(accepted, `Fixture ${spec.name} validity mismatch`).toBe(spec.valid);
      if (spec.valid && validated.valid) {
        const serialized = serializeVerifiedAdvancedConfig(validated.config);
        expect([...serialized].sort(), `Fixture ${spec.name} canonical args mismatch`).toEqual(
          [...spec.expectedCanonicalArgs].sort(),
        );
      }
    }
  });
});
