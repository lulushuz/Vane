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
    state.advancedConfig = advancedCopy;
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
