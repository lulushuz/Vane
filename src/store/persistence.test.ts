import { describe, expect, it } from 'vitest';
import {
  PERSIST_SCHEMA_VERSION,
  PHANTOM_ADVANCED_KEYS,
  activePatternDomains,
  maskProxyCredentialsInText,
  maskProxyForLog,
  migratePersistedEngineState,
  normalizePersistedDomains,
  stripProxyCredentials,
} from './persistence';

describe('persisted settings migration', () => {
  it('rejects missing, scalar, and array schemas', () => {
    for (const invalid of [null, undefined, 'state', 1, []]) {
      expect(() => migratePersistedEngineState(invalid)).toThrow(
        'Persisted settings schema is not an object.',
      );
    }
  });

  it('migrates legacy domain lists, drops dnsForwarderEnabled, and preserves valid settings', () => {
    const migrated = migratePersistedEngineState({
      activePresetId: 'general-alt4',
      bypassMode: 'whitelist',
      whitelistDomains: ' example.com\n\napi.example.org ',
      blacklistDomains: null,
      dnsCache: false,
      watchdog: true,
      killSwitch: true,
      advancedConfig: { splitPosition: 2 },
      dnsForwarderEnabled: true,
    });

    expect(migrated).toMatchObject({
      activePresetId: 'general-alt4',
      bypassMode: 'whitelist',
      whitelistDomains: ['example.com', 'api.example.org'],
      blacklistDomains: [],
      dnsCache: false,
      watchdog: true,
      killSwitch: true,
      advancedConfig: { splitPosition: 2 },
      advancedConfigSchemaVersion: PERSIST_SCHEMA_VERSION,
    });
    expect(migrated.dnsForwarderEnabled).toBeUndefined();
    expect('dnsForwarderEnabled' in migrated).toBe(false);
  });

  it('strips all 17 phantom advanced keys from both root state and nested advancedConfig', () => {
    const phantomFixture: Record<string, unknown> = {};
    for (const key of PHANTOM_ADVANCED_KEYS) {
      phantomFixture[key] = 'legacy-value';
    }
    const migrated = migratePersistedEngineState({
      ...phantomFixture,
      advancedConfig: {
        splitPosition: 3,
        ...phantomFixture,
      },
    });
    const migratedAdvanced = migrated.advancedConfig as Record<string, unknown>;
    expect(PHANTOM_ADVANCED_KEYS).toHaveLength(17);
    for (const key of PHANTOM_ADVANCED_KEYS) {
      expect(key in migrated).toBe(false);
      expect(key in migratedAdvanced).toBe(false);
    }
    expect(migratedAdvanced.splitPosition).toBe(3);
  });

  it('strips legacy user:pass@ credentials (including / and @ in password) and masks logs', () => {
    const migrated = migratePersistedEngineState({
      proxySocks5: 'socks5h://u:p/a@s@127.0.0.1:9050',
    });
    expect(migrated.proxySocks5).toBe('socks5h://127.0.0.1:9050');
    expect(stripProxyCredentials('user:p/a@ss@127.0.0.1:1080')).toBe('127.0.0.1:1080');
    expect(maskProxyForLog('socks5h://alice:p/a@ss@127.0.0.1:9050')).toBe('socks5h://[REDACTED]@127.0.0.1:9050');
    expect(maskProxyCredentialsInText('connect socks5h://alice:p/a@ss@127.0.0.1:9050 failed')).toBe(
      'connect socks5h://[REDACTED]@127.0.0.1:9050 failed',
    );
    expect(maskProxyCredentialsInText('proxy bob:s/e@c@127.0.0.1:1080 rejected')).toBe(
      'proxy [REDACTED]@127.0.0.1:1080 rejected',
    );
  });
});

describe('Pattern domain selection', () => {
  const whitelist = ['allowed.example'];
  const blacklist = ['blocked.example'];

  it('uses only the whitelist in whitelist mode', () => {
    expect(activePatternDomains('whitelist', whitelist, blacklist)).toEqual(whitelist);
  });

  it('uses only the blacklist in blacklist mode', () => {
    expect(activePatternDomains('blacklist', whitelist, blacklist)).toEqual(blacklist);
  });

  it('returns no hostlist in all-sites mode', () => {
    expect(activePatternDomains('all', whitelist, blacklist)).toEqual([]);
  });

  it('normalizes legacy strings and ignores invalid values', () => {
    expect(normalizePersistedDomains(' one.example\n two.example ')).toEqual([
      'one.example',
      'two.example',
    ]);
    expect(normalizePersistedDomains({ domain: 'invalid.example' })).toEqual([]);
  });
});
