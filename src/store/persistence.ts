export type PersistedState = Record<string, unknown>;

export const PERSIST_SCHEMA_VERSION = 2;

export const PHANTOM_ADVANCED_KEYS = [
  'mssFix',
  'customPayload',
  'fakeTlsSni',
  'bindAddress',
  'ipset',
  'tpws',
  'desyncHttp',
  'desyncHttps',
  'desyncQuic',
  'desync2',
  'splitPosHttpReq',
  'splitPosTls',
  'fakeTtlExt',
  'bindInterface',
  'fakeHttpPayload',
  'fakeTlsPayload',
  'fakeQuicPayload',
] as const;

const PROXY_SCHEME_RE = /^(socks5h?:\/\/)(.*)$/i;

export function stripProxyCredentials(proxy: string): string {
  const trimmed = proxy.trim();
  if (!trimmed) return '';
  const schemeMatch = trimmed.match(PROXY_SCHEME_RE);
  const scheme = schemeMatch ? schemeMatch[1] : '';
  const rest = schemeMatch ? schemeMatch[2] : trimmed;
  const atIndex = rest.lastIndexOf('@');
  if (atIndex < 0) return trimmed;
  return `${scheme}${rest.slice(atIndex + 1)}`;
}

export function maskProxyForLog(proxy: string): string {
  const trimmed = proxy.trim();
  if (!trimmed) return '';
  const schemeMatch = trimmed.match(PROXY_SCHEME_RE);
  const scheme = schemeMatch ? schemeMatch[1] : '';
  const rest = schemeMatch ? schemeMatch[2] : trimmed;
  const atIndex = rest.lastIndexOf('@');
  if (atIndex < 0) return trimmed;
  return `${scheme}[REDACTED]@${rest.slice(atIndex + 1)}`;
}

export function maskProxyCredentialsInText(text: string): string {
  const withSchemesMasked = text.replace(/(socks5h?:\/\/)([^\s"'<>]+)/gi, (full, scheme: string, rest: string) => {
    const atIndex = rest.lastIndexOf('@');
    if (atIndex < 0) return full;
    return `${scheme}[REDACTED]@${rest.slice(atIndex + 1)}`;
  });
  return withSchemesMasked.replace(/([^\s:@"'<>]+:[^\s"'<>]*)@([a-zA-Z0-9._\-[\]:]+:\d{1,5})/g, (full, userinfo: string, hostPort: string) => {
    if (userinfo === '[REDACTED]' || userinfo.endsWith('://[REDACTED]')) return full;
    return `[REDACTED]@${hostPort}`;
  });
}

export function normalizePersistedDomains(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value.filter((item): item is string => typeof item === 'string');
  }
  if (typeof value === 'string') {
    return value
      .split('\n')
      .map((item) => item.trim())
      .filter(Boolean);
  }
  return [];
}

function stripPhantomKeys(target: PersistedState): void {
  for (const key of PHANTOM_ADVANCED_KEYS) {
    delete target[key];
  }
}

function normalizeLegacyAdvancedConfig(raw: PersistedState): PersistedState {
  const isLegacyShape =
    'httpPorts' in raw ||
    'desyncMethod' in raw ||
    'desyncFooling' in raw ||
    'autoTtl' in raw ||
    'quicUdpHandling' in raw ||
    'passthroughArgs' in raw;

  if (!isLegacyShape) {
    return raw;
  }

  const rawMethod =
    raw.desyncMethod === 'custom'
      ? (typeof raw.customDesyncMethod === 'string' ? raw.customDesyncMethod : '')
      : (typeof raw.desyncMethod === 'string' ? raw.desyncMethod : '');
  const methods = rawMethod
    .split(',')
    .map((m) => m.trim())
    .filter(Boolean);

  const tcpPorts = typeof raw.httpPorts === 'string'
    ? raw.httpPorts.replace(/\s+/g, '')
    : (typeof raw.tcpPorts === 'string' ? raw.tcpPorts : '');
  const udpPorts = typeof raw.udpPorts === 'string' && raw.udpPorts.trim()
    ? raw.udpPorts.replace(/\s+/g, '')
    : (raw.quicUdpHandling ? '443' : '');

  const fakeTtl = typeof raw.fakeTtl === 'number' && Number.isFinite(raw.fakeTtl) ? raw.fakeTtl : 0;
  const ttlMode = raw.autoTtl ? 'auto' : (fakeTtl > 0 ? 'fixed' : 'default');
  const repeats =
    typeof raw.desyncRepeats === 'number' && Number.isInteger(raw.desyncRepeats) && raw.desyncRepeats > 0
      ? raw.desyncRepeats
      : undefined;
  const fooling = Array.isArray(raw.desyncFooling)
    ? raw.desyncFooling.filter((item): item is string => typeof item === 'string')
    : [];
  const splitPosition =
    typeof raw.splitPosition === 'number' && Number.isInteger(raw.splitPosition) && raw.splitPosition !== 0
      ? String(raw.splitPosition)
      : (typeof raw.splitPosition === 'string' && raw.splitPosition.trim() ? raw.splitPosition.trim() : undefined);
  const windowSize =
    typeof raw.tcpWindowSize === 'number' && Number.isInteger(raw.tcpWindowSize) && raw.tcpWindowSize > 0
      ? String(raw.tcpWindowSize)
      : undefined;

  const passthrough: string[] = Array.isArray(raw.passthroughArgs)
    ? raw.passthroughArgs.filter((item): item is string => typeof item === 'string')
    : [];
  if (raw.anyProtocol && !passthrough.includes('--dpi-desync-any-protocol')) {
    passthrough.push('--dpi-desync-any-protocol');
  }
  if (typeof raw.desyncCutoff === 'string' && raw.desyncCutoff.trim()) {
    const flag = `--dpi-desync-cutoff=${raw.desyncCutoff.trim()}`;
    if (!passthrough.some((item) => item.startsWith('--dpi-desync-cutoff='))) {
      passthrough.push(flag);
    }
  }
  if (typeof raw.splitHttpReq === 'string' && raw.splitHttpReq.trim()) {
    const flag = `--dpi-desync-split-http-req=${raw.splitHttpReq.trim()}`;
    if (!passthrough.some((item) => item.startsWith('--dpi-desync-split-http-req='))) {
      passthrough.push(flag);
    }
  }
  if (typeof raw.splitTls === 'string' && raw.splitTls.trim()) {
    const flag = `--dpi-desync-split-tls=${raw.splitTls.trim()}`;
    if (!passthrough.some((item) => item.startsWith('--dpi-desync-split-tls='))) {
      passthrough.push(flag);
    }
  }

  return {
    methods,
    tcpPorts,
    udpPorts,
    ttlMode,
    ...(ttlMode === 'fixed' ? { ttlValue: fakeTtl } : {}),
    ...(repeats !== undefined ? { repeats } : {}),
    fooling,
    ...(splitPosition !== undefined ? { splitPosition } : {}),
    ...(windowSize !== undefined ? { windowSize } : {}),
    passthrough,
  };
}

export function migratePersistedEngineState(persistedState: unknown): PersistedState {
  if (!persistedState || typeof persistedState !== 'object' || Array.isArray(persistedState)) {
    throw new Error('Persisted settings schema is not an object.');
  }

  const state: PersistedState = { ...(persistedState as PersistedState) };
  const dnsProtocol = state.dnsProtocol === 'doq' ? 'doh' : (state.dnsProtocol === 'dot' ? 'dot' : 'doh');

  // Remove unsupported phantom Advanced fields from both root and nested advancedConfig.
  stripPhantomKeys(state);
  if (state.advancedConfig && typeof state.advancedConfig === 'object' && !Array.isArray(state.advancedConfig)) {
    const advancedCopy: PersistedState = { ...(state.advancedConfig as PersistedState) };
    stripPhantomKeys(advancedCopy);
    state.advancedConfig = normalizeLegacyAdvancedConfig(advancedCopy);
  }

  // Forwarder running state is ephemeral session state; never persist across restarts.
  delete state.dnsForwarderEnabled;

  if (typeof state.proxySocks5 === 'string') {
    state.proxySocks5 = stripProxyCredentials(state.proxySocks5);
  }

  return {
    ...state,
    advancedConfigSchemaVersion: PERSIST_SCHEMA_VERSION,
    whitelistDomains: normalizePersistedDomains(state.whitelistDomains),
    blacklistDomains: normalizePersistedDomains(state.blacklistDomains),
    dnsProtocol,
  };
}

export function activePatternDomains(
  mode: 'all' | 'whitelist' | 'blacklist',
  whitelistDomains: unknown,
  blacklistDomains: unknown,
): string[] {
  if (mode === 'all') return [];
  return normalizePersistedDomains(
    mode === 'whitelist' ? whitelistDomains : blacklistDomains,
  );
}
