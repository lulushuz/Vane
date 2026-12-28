import type {
  AdvancedCapabilities,
  AdvancedConfigCandidate,
  AdvancedParseDiagnostic,
  AdvancedParseResult,
  ValidatedPassthroughArg,
  VerifiedAdvancedConfig,
} from '../types/advanced';
import { formatPortRanges } from './advancedValidator';

const FORBIDDEN_UNSUPPORTED_FLAGS = new Set([
  '--mss',
  '--dpi-desync-fake-tls-sni',
  '--bind-addr',
  '--ipset',
  '--socks',
  '--dpi-desync-fake-http',
  '--dpi-desync-fake-tls',
  '--dpi-desync-fake-quic',
  '--dpi-desync-http',
  '--dpi-desync-https',
  '--dpi-desync-quic',
  '--dpi-desync2',
  '--dpi-desync-ttl-ext',
  '--dpi-desync-split-pos-http-req',
  '--dpi-desync-split-pos-tls',
  '--tcp-window-size',
]);

const SPLIT_SELECTOR_PATTERN = /^(?:method|host|endhost|sld|endsld|midsld|sniext)(?:[+-]\d+)?$/;

const valueAfterEquals = (arg: string): string => {
  const separator = arg.indexOf('=');
  return separator >= 0 ? arg.slice(separator + 1) : '';
};

const parseIntegerStrict = (val: string): number | null => {
  const trimmed = val.trim();
  if (!/^-?\d+$/.test(trimmed)) return null;
  const num = Number(trimmed);
  return Number.isSafeInteger(num) ? num : null;
};

export function hasPassthroughFlag(passthrough: readonly string[], flag: string): boolean {
  return passthrough.includes(flag);
}

export function setPassthroughBooleanFlag(
  passthrough: readonly string[],
  flag: string,
  enabled: boolean,
): string[] {
  const filtered = passthrough.filter((item) => item !== flag);
  return enabled ? [...filtered, flag] : filtered;
}

export function getPassthroughFlagValue(passthrough: readonly string[], prefix: string): string {
  const match = passthrough.find((item) => item.startsWith(prefix));
  return match ? match.slice(prefix.length) : '';
}

export function setPassthroughFlagValue(
  passthrough: readonly string[],
  prefix: string,
  value: string,
): string[] {
  const filtered = passthrough.filter((item) => !item.startsWith(prefix));
  const trimmed = value.trim();
  return trimmed ? [...filtered, `${prefix}${trimmed}`] : filtered;
}

export function formatSplitPosition(
  split: VerifiedAdvancedConfig['split'],
): string | undefined {
  const pos = split?.position;
  if (!pos) return undefined;
  if (pos.kind === 'absolute') return String(pos.value);
  if (pos.offset > 0) return `${pos.selector}+${pos.offset}`;
  if (pos.offset < 0) return `${pos.selector}${pos.offset}`;
  return pos.selector;
}

export function verifiedAdvancedConfigToCandidate(
  config: VerifiedAdvancedConfig,
): AdvancedConfigCandidate {
  return {
    methods: [...config.methods],
    tcpPorts: formatPortRanges(config.traffic.tcp),
    udpPorts: formatPortRanges(config.traffic.udp),
    ttlMode: config.ttl.mode,
    ttlValue: config.ttl.mode === 'fixed' ? config.ttl.value : undefined,
    repeats: config.repeats,
    fooling: [...config.fooling],
    splitPosition: formatSplitPosition(config.split),
    windowSize: config.windowSize ? String(config.windowSize.value) : undefined,
    passthrough: config.passthrough.map(String),
  };
}

export function parseAdvancedArguments(
  args: readonly string[],
  _capabilities?: AdvancedCapabilities,
): AdvancedParseResult {
  const diagnostics: AdvancedParseDiagnostic[] = [];
  const passthrough: ValidatedPassthroughArg[] = [];

  let methods: string[] = [];
  let tcpPorts = '';
  let udpPorts = '';
  let ttlMode: 'default' | 'auto' | 'fixed' = 'default';
  let ttlValue: number | undefined;
  let repeats: number | undefined;
  let fooling: string[] = [];
  let splitPosition: string | undefined;
  let windowSize: string | undefined;

  for (const arg of args) {
    const trimmed = arg.trim();
    if (!trimmed) continue;

    const prefix = trimmed.split('=')[0];
    if (FORBIDDEN_UNSUPPORTED_FLAGS.has(prefix)) {
      diagnostics.push({
        argument: trimmed,
        code: 'UNSUPPORTED_ARGUMENT',
        message: `Argument ${prefix} is not supported by the bundled DPI engine and was removed`,
        severity: 'warning',
      });
      continue;
    }

    if (trimmed.startsWith('--wf-tcp=')) {
      tcpPorts = valueAfterEquals(trimmed);
    } else if (trimmed.startsWith('--wf-udp=')) {
      udpPorts = valueAfterEquals(trimmed);
    } else if (trimmed.startsWith('--wssize=')) {
      windowSize = valueAfterEquals(trimmed);
    } else if (trimmed.startsWith('--dpi-desync=')) {
      const rawVal = valueAfterEquals(trimmed);
      methods = rawVal
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    } else if (trimmed === '--dpi-desync-autottl') {
      if (ttlMode === 'fixed') {
        diagnostics.push({
          argument: trimmed,
          code: 'CONFLICTING_TTL',
          message: 'Auto TTL (--dpi-desync-autottl) cannot be combined with fixed TTL (--dpi-desync-ttl).',
          severity: 'error',
        });
      }
      ttlMode = 'auto';
      ttlValue = undefined;
    } else if (trimmed.startsWith('--dpi-desync-ttl=')) {
      if (ttlMode === 'auto') {
        diagnostics.push({
          argument: trimmed,
          code: 'CONFLICTING_TTL',
          message: 'Fixed TTL (--dpi-desync-ttl) cannot be combined with auto TTL (--dpi-desync-autottl).',
          severity: 'error',
        });
      }
      const parsed = parseIntegerStrict(valueAfterEquals(trimmed));
      if (parsed === null) {
        diagnostics.push({
          argument: trimmed,
          code: 'MALFORMED_INTEGER',
          message: `Malformed TTL integer: ${trimmed}`,
          severity: 'error',
        });
      } else {
        ttlMode = 'fixed';
        ttlValue = parsed;
      }
    } else if (trimmed.startsWith('--dpi-desync-repeats=')) {
      const parsed = parseIntegerStrict(valueAfterEquals(trimmed));
      if (parsed === null) {
        diagnostics.push({
          argument: trimmed,
          code: 'MALFORMED_INTEGER',
          message: `Malformed repeats integer: ${trimmed}`,
          severity: 'error',
        });
      } else {
        repeats = parsed;
      }
    } else if (trimmed.startsWith('--dpi-desync-fooling=')) {
      fooling = valueAfterEquals(trimmed)
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    } else if (trimmed.startsWith('--dpi-desync-split-pos=')) {
      const val = valueAfterEquals(trimmed);
      if (!/^-?\d+$/.test(val) && !SPLIT_SELECTOR_PATTERN.test(val)) {
        diagnostics.push({
          argument: trimmed,
          code: 'MALFORMED_INTEGER',
          message: `Malformed split position: ${trimmed}`,
          severity: 'error',
        });
      } else {
        splitPosition = val;
      }
    } else {
      passthrough.push(trimmed as ValidatedPassthroughArg);
    }
  }

  const candidate: AdvancedConfigCandidate = {
    methods,
    tcpPorts,
    udpPorts,
    ttlMode,
    ttlValue,
    repeats,
    fooling,
    splitPosition,
    windowSize,
    passthrough: passthrough.map((p) => String(p)),
  };

  const lossless = diagnostics.length === 0;

  return {
    candidate,
    passthrough,
    diagnostics,
    lossless,
  };
}
