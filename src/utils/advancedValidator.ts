import type {
  AdvancedCapabilities,
  AdvancedConfigCandidate,
  AdvancedValidationIssue,
  AdvancedValidationResult,
  CapabilityStatus,
  DesyncMethod,
  FoolingMethod,
  PortRange,
  VerifiedAdvancedConfig,
  VerifiedTrafficFilter,
  VerifiedTtl,
  ValidatedPassthroughArg,
} from '../types/advanced';

const PHASE_MAP: Record<string, number> = {
  syndata: 0,
  fake: 1,
  fakeknown: 1,
  rst: 1,
  rstack: 1,
  destopt: 1,
  ipfrag1: 1,
  split: 2,
  split2: 2,
  multisplit: 2,
  disorder: 2,
  multidisorder: 2,
  hostfakesplit: 2,
  fakedsplit: 2,
  fakeddisorder: 2,
  ipfrag2: 2,
  udplen: 2,
  tamper: 2,
};

const VALID_DESYNC_METHODS = new Set<string>(Object.keys(PHASE_MAP));
const VALID_FOOLING_METHODS = new Set<string>([
  'badseq',
  'badsum',
  'md5sig',
  'datanoack',
  'ts',
]);

const FORBIDDEN_SHELL_CHARS = /[&;|`$()<>'"\\/\n\r\0]/;
const MAX_ARG_COUNT = 30;
const MAX_ARG_LEN = 128;
const ALLOWED_EXACT_PASSTHROUGH = new Set<string>(['--dpi-desync-any-protocol', '--debug']);
const CUTOFF_RE = /^[nds]([1-9]\d*)$/;
const SPLIT_INT_RE = /^-?\d+$/;
const SINGLE_PORT_RE = /^\d+$/;
const PORT_RANGE_RE = /^\d+-\d+$/;
const SPLIT_SELECTOR_RE = /^(method|host|endhost|sld|endsld|midsld|sniext)(?:([+-])(\d+))?$/;

function isValidPassthroughPortSpec(val: string): boolean {
  if (!val) return false;
  if (val.split(',').some((token) => token.length === 0 || token !== token.trim())) {
    return false;
  }
  const parsed = parsePortRangesStrict(val);
  return parsed.invalidTokens.length === 0 && parsed.ranges.length > 0;
}

function validatePassthroughArg(arg: string): string | null {
  if (arg.length > MAX_ARG_LEN) {
    return `Passthrough argument exceeds ${MAX_ARG_LEN} characters: ${arg.slice(0, 32)}…`;
  }
  if (FORBIDDEN_SHELL_CHARS.test(arg)) {
    return `Forbidden shell character in passthrough argument: ${arg}`;
  }
  if (arg.startsWith('--hostlist=') || arg.startsWith('--hostlist-exclude=')) {
    return `Hostlist path injection in passthrough argument is forbidden: ${arg}`;
  }
  if (arg.startsWith('--qnum=') || arg.startsWith('--dpi-desync-fwmark=')) {
    return `Internal-only engine argument is forbidden in presets: ${arg}`;
  }
  if (ALLOWED_EXACT_PASSTHROUGH.has(arg)) {
    return null;
  }
  if (arg.startsWith('--filter-tcp=') || arg.startsWith('--filter-udp=')) {
    const val = arg.slice(arg.indexOf('=') + 1);
    return isValidPassthroughPortSpec(val)
      ? null
      : `Invalid port specification in passthrough argument: ${arg}`;
  }
  if (arg.startsWith('--dpi-desync-cutoff=')) {
    const val = arg.slice('--dpi-desync-cutoff='.length);
    const match = CUTOFF_RE.exec(val);
    if (!match) {
      return `Desync cutoff must match [nds]<1..1000000>: ${arg}`;
    }
    const count = Number(match[1]);
    return Number.isInteger(count) && count >= 1 && count <= 1_000_000
      ? null
      : `Desync cutoff must be between 1 and 1000000: ${arg}`;
  }
  if (arg.startsWith('--dpi-desync-split-http-req=')) {
    const val = arg.slice('--dpi-desync-split-http-req='.length);
    return val === 'method' || val === 'host'
      ? null
      : `Unsupported HTTP split selector in passthrough argument: ${arg}`;
  }
  if (arg.startsWith('--dpi-desync-split-tls=')) {
    const val = arg.slice('--dpi-desync-split-tls='.length);
    return val === 'sni' || val === 'sniext'
      ? null
      : `Unsupported TLS split selector in passthrough argument: ${arg}`;
  }
  if (arg.startsWith('--dpi-desync-split-seqovl=')) {
    const val = arg.slice('--dpi-desync-split-seqovl='.length);
    if (!SINGLE_PORT_RE.test(val)) {
      return `Split seqovl must be an integer between 1 and 32767: ${arg}`;
    }
    const n = Number(val);
    return Number.isInteger(n) && n >= 1 && n <= 32767
      ? null
      : `Split seqovl must be between 1 and 32767: ${arg}`;
  }
  if (arg.startsWith('--dpi-desync-badseq-increment=')) {
    const val = arg.slice('--dpi-desync-badseq-increment='.length);
    if (!SPLIT_INT_RE.test(val)) {
      return `badseq-increment must be a non-zero 32-bit integer: ${arg}`;
    }
    const n = Number(val);
    return Number.isInteger(n) && n !== 0 && n >= -2_147_483_648 && n <= 2_147_483_647
      ? null
      : `badseq-increment must be a non-zero 32-bit integer: ${arg}`;
  }
  return `Unknown or unsupported passthrough argument: ${arg}`;
}

export interface ParsedPortRangesResult {
  ranges: PortRange[];
  invalidTokens: string[];
}

export function parsePortRangesStrict(input: string): ParsedPortRangesResult {
  if (!input || !input.trim()) {
    return { ranges: [], invalidTokens: [] };
  }
  const tokens = input
    .split(',')
    .map((t) => t.trim())
    .filter(Boolean);
  const ranges: PortRange[] = [];
  const invalidTokens: string[] = [];

  for (const token of tokens) {
    if (PORT_RANGE_RE.test(token)) {
      const [startRaw, endRaw] = token.split('-');
      const start = Number(startRaw);
      const end = Number(endRaw);
      if (
        Number.isInteger(start) &&
        Number.isInteger(end) &&
        start >= 1 &&
        end <= 65535 &&
        start <= end
      ) {
        ranges.push({ start, end });
      } else {
        invalidTokens.push(token);
      }
    } else if (SINGLE_PORT_RE.test(token)) {
      const port = Number(token);
      if (Number.isInteger(port) && port >= 1 && port <= 65535) {
        ranges.push({ start: port, end: port });
      } else {
        invalidTokens.push(token);
      }
    } else {
      invalidTokens.push(token);
    }
  }
  return { ranges, invalidTokens };
}

export function parsePortRanges(input: string): PortRange[] {
  return parsePortRangesStrict(input).ranges;
}

export function formatPortRanges(ranges: PortRange[]): string {
  return ranges
    .map((r) => (r.start === r.end ? `${r.start}` : `${r.start}-${r.end}`))
    .join(',');
}

export function validateAdvancedConfig(
  candidate: AdvancedConfigCandidate,
  capabilities: AdvancedCapabilities,
): AdvancedValidationResult {
  const errors: AdvancedValidationIssue[] = [];
  const warnings: AdvancedValidationIssue[] = [];

  // 1. Methods & Phase Sequence
  const methods: DesyncMethod[] = [];
  const seenMethods = new Set<string>();
  let lastPhase = -1;

  for (const rawMethod of candidate.methods) {
    const method = rawMethod.trim().toLowerCase();
    if (!method) continue;

    if (!VALID_DESYNC_METHODS.has(method)) {
      errors.push({
        field: 'methods',
        message: `Unknown desync method: ${method}`,
      });
      continue;
    }

    if (seenMethods.has(method)) {
      errors.push({
        field: 'methods',
        message: `Duplicate desync method: ${method}`,
      });
      continue;
    }
    seenMethods.add(method);

    const phase = PHASE_MAP[method];
    if (phase <= lastPhase) {
      errors.push({
        field: 'methods',
        message: `Invalid desync phase sequence: ${method} (Phase ${phase}) follows an equal or higher phase (Phase ${lastPhase})`,
      });
    }
    lastPhase = phase;
    methods.push(method as DesyncMethod);
  }

  if (methods.length > 3) {
    errors.push({
      field: 'methods',
      message: `Maximum 3 desync methods allowed per strategy (got ${methods.length})`,
    });
  }

  // 2. Traffic Ports (strict validation — never silently drop malformed tokens)
  const parsedTcp = parsePortRangesStrict(candidate.tcpPorts);
  const parsedUdp = parsePortRangesStrict(candidate.udpPorts);

  for (const invalidToken of parsedTcp.invalidTokens) {
    errors.push({
      field: 'tcpPorts',
      message: `Invalid TCP port or range: ${invalidToken}`,
    });
  }
  for (const invalidToken of parsedUdp.invalidTokens) {
    errors.push({
      field: 'udpPorts',
      message: `Invalid UDP port or range: ${invalidToken}`,
    });
  }

  const tcpRanges = parsedTcp.ranges;
  const udpRanges = parsedUdp.ranges;

  const traffic: VerifiedTrafficFilter = {
    tcp: tcpRanges,
    udp: udpRanges,
  };

  if (
    capabilities.platform === 'linux' &&
    udpRanges.length > 0 &&
    capabilities.traffic.udpFiltering.state === 'unsupported'
  ) {
    warnings.push({
      field: 'udpPorts',
      message: capabilities.traffic.udpFiltering.reason || 'UDP filtering is unsupported on Linux',
    });
  }

  // 3. TTL
  let ttl: VerifiedTtl = { mode: 'default' };
  if (candidate.ttlMode === 'auto') {
    ttl = { mode: 'auto' };
  } else if (candidate.ttlMode === 'fixed') {
    const val = candidate.ttlValue;
    if (val === undefined || !Number.isInteger(val) || val < 1 || val > 255) {
      errors.push({
        field: 'ttlValue',
        message: 'Fixed TTL value must be an integer between 1 and 255',
      });
    } else {
      ttl = { mode: 'fixed', value: val };
    }
  }

  // 4. Repeats
  let repeats: number | undefined;
  if (candidate.repeats !== undefined && candidate.repeats !== null) {
    if (
      !Number.isInteger(candidate.repeats) ||
      candidate.repeats < 1 ||
      candidate.repeats > 20
    ) {
      errors.push({
        field: 'repeats',
        message: 'Desync repeats must be an integer between 1 and 20',
      });
    } else if (methods.length === 0) {
      errors.push({
        field: 'repeats',
        message: 'Desync repeats requires at least one desync method',
      });
    } else {
      repeats = candidate.repeats;
    }
  }

  // 5. Fooling
  const fooling: FoolingMethod[] = [];
  const seenFooling = new Set<string>();
  for (const rawF of candidate.fooling) {
    const f = rawF.trim().toLowerCase();
    if (!f) continue;
    if (!VALID_FOOLING_METHODS.has(f)) {
      errors.push({
        field: 'fooling',
        message: `Unknown fooling method: ${f}`,
      });
      continue;
    }
    if (!seenFooling.has(f)) {
      seenFooling.add(f);
      fooling.push(f as FoolingMethod);
    }
  }

  // 6. Split Position
  let split: VerifiedAdvancedConfig['split'];
  if (candidate.splitPosition && candidate.splitPosition.trim()) {
    const isSplitMethodPresent = methods.some((m) =>
      [
        'split',
        'split2',
        'multisplit',
        'disorder',
        'multidisorder',
        'hostfakesplit',
        'fakedsplit',
        'fakeddisorder',
      ].includes(m),
    );

    if (!isSplitMethodPresent) {
      errors.push({
        field: 'splitPosition',
        message: 'Split position argument requires a split-based desync method (e.g. split, multisplit, disorder)',
      });
    }

    const rawPos = candidate.splitPosition.trim();
    if (SPLIT_INT_RE.test(rawPos)) {
      const val = Number(rawPos);
      if (!Number.isInteger(val) || val === 0 || val < -65535 || val > 65535) {
        errors.push({
          field: 'splitPosition',
          message: `Numeric split position must be between -65535 and 65535, excluding zero (got ${rawPos})`,
        });
      } else {
        split = { position: { kind: 'absolute', value: val } };
      }
    } else {
      const selectorMatch = rawPos.match(SPLIT_SELECTOR_RE);
      if (!selectorMatch) {
        errors.push({
          field: 'splitPosition',
          message: `Invalid split position format: ${rawPos}`,
        });
      } else {
        const [, selector, sign, offsetDigits] = selectorMatch;
        let offset = 0;
        if (offsetDigits !== undefined) {
          const magnitude = Number(offsetDigits);
          if (!Number.isInteger(magnitude) || magnitude > 65535) {
            errors.push({
              field: 'splitPosition',
              message: `Split selector offset must be between 0 and 65535 (got ${rawPos})`,
            });
          } else {
            offset = sign === '-' ? -magnitude : magnitude;
            split = { position: { kind: 'selector', selector, offset } };
          }
        } else {
          split = { position: { kind: 'selector', selector, offset: 0 } };
        }
      }
    }
  }

  // 7. Window Size
  let windowSize: VerifiedAdvancedConfig['windowSize'];
  if (candidate.windowSize && candidate.windowSize.trim()) {
    const rawWindow = candidate.windowSize.trim();
    if (!SINGLE_PORT_RE.test(rawWindow)) {
      errors.push({
        field: 'windowSize',
        message: 'Window size must be an integer between 1 and 65535',
      });
    } else {
      const val = Number(rawWindow);
      if (!Number.isInteger(val) || val < 1 || val > 65535) {
        errors.push({
          field: 'windowSize',
          message: 'Window size must be an integer between 1 and 65535',
        });
      } else {
        windowSize = { kind: 'bytes', value: val };
      }
    }
  }

  // 8. Passthrough (1:1 allowlist parity with Rust sanitizer.rs)
  const passthrough: ValidatedPassthroughArg[] = [];
  for (const rawArg of candidate.passthrough) {
    if (/[\n\r\0]/.test(rawArg)) {
      errors.push({
        field: 'passthrough',
        message: `Forbidden control character in passthrough argument: ${rawArg.replace(/[\n\r\0]/g, '?')}`,
      });
      continue;
    }
    const arg = rawArg.trim();
    if (!arg) continue;
    const err = validatePassthroughArg(arg);
    if (err) {
      errors.push({
        field: 'passthrough',
        message: err,
      });
      continue;
    }
    passthrough.push(arg as ValidatedPassthroughArg);
  }

  // 8b. Serialized argument count and length bounds
  const serializedEntries: Array<{ field: string; value: string }> = [];
  if (traffic.tcp.length > 0) {
    serializedEntries.push({ field: 'tcpPorts', value: `--wf-tcp=${formatPortRanges(traffic.tcp)}` });
  }
  if (traffic.udp.length > 0) {
    serializedEntries.push({ field: 'udpPorts', value: `--wf-udp=${formatPortRanges(traffic.udp)}` });
  }
  if (windowSize) {
    serializedEntries.push({ field: 'windowSize', value: `--wssize=${windowSize.value}` });
  }
  if (methods.length > 0) {
    serializedEntries.push({ field: 'methods', value: `--dpi-desync=${methods.join(',')}` });
  }
  if (ttl.mode === 'auto') {
    serializedEntries.push({ field: 'ttlMode', value: '--dpi-desync-autottl' });
  } else if (ttl.mode === 'fixed') {
    serializedEntries.push({ field: 'ttlValue', value: `--dpi-desync-ttl=${ttl.value}` });
  }
  if (repeats !== undefined) {
    serializedEntries.push({ field: 'repeats', value: `--dpi-desync-repeats=${repeats}` });
  }
  if (fooling.length > 0) {
    serializedEntries.push({ field: 'fooling', value: `--dpi-desync-fooling=${fooling.join(',')}` });
  }
  if (split?.position) {
    const pos = split.position;
    const formatted = pos.kind === 'absolute'
      ? `${pos.value}`
      : (pos.offset > 0 ? `${pos.selector}+${pos.offset}` : (pos.offset < 0 ? `${pos.selector}${pos.offset}` : pos.selector));
    serializedEntries.push({ field: 'splitPosition', value: `--dpi-desync-split-pos=${formatted}` });
  }
  const totalSerializedArgs = serializedEntries.length + passthrough.length;
  if (totalSerializedArgs > MAX_ARG_COUNT) {
    errors.push({
      field: 'passthrough',
      message: `Total argument count exceeds limit (${totalSerializedArgs} > ${MAX_ARG_COUNT})`,
    });
  }
  for (const entry of serializedEntries) {
    if (entry.value.length > MAX_ARG_LEN) {
      errors.push({
        field: entry.field,
        message: `Serialized argument exceeds ${MAX_ARG_LEN} characters: ${entry.value.slice(0, 32)}…`,
      });
    }
  }

  const rejectUnsupported = (field: string, state: CapabilityStatus, active: boolean) => {
    if (active && state.state === 'unsupported') {
      errors.push({ field, message: state.reason || `${field} is unsupported on this platform` });
    }
  };

  for (const method of methods) {
    const capability = capabilities.methods[method];
    if (capability) rejectUnsupported('methods', capability, true);
  }
  rejectUnsupported('tcpPorts', capabilities.traffic.tcpFiltering, traffic.tcp.length > 0);
  rejectUnsupported('tcpPorts', capabilities.traffic.customTcpPorts, traffic.tcp.length > 0);
  rejectUnsupported('udpPorts', capabilities.traffic.udpFiltering, traffic.udp.length > 0);
  rejectUnsupported('udpPorts', capabilities.traffic.customUdpPorts, traffic.udp.length > 0);
  rejectUnsupported('ttlMode', capabilities.options.autoTtl, ttl.mode === 'auto');
  rejectUnsupported('ttlValue', capabilities.options.fixedTtl, ttl.mode === 'fixed');
  rejectUnsupported('repeats', capabilities.options.repeats, repeats !== undefined);
  rejectUnsupported('fooling', capabilities.options.fooling, fooling.length > 0);
  rejectUnsupported('splitPosition', capabilities.options.splitPosition, split !== undefined);
  rejectUnsupported('windowSize', capabilities.options.windowSize, windowSize !== undefined);

  if (errors.length > 0) {
    return { valid: false, errors, warnings };
  }

  const verifiedConfig: VerifiedAdvancedConfig = {
    methods,
    traffic,
    ttl,
    repeats,
    fooling,
    split,
    windowSize,
    passthrough,
  };

  return { valid: true, config: verifiedConfig, warnings };
}

export const validateAdvancedCandidate = validateAdvancedConfig;
