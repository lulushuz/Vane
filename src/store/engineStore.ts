import { create } from 'zustand';
import { createJSONStorage, persist } from 'zustand/middleware';
import {
  PERSIST_SCHEMA_VERSION,
  migratePersistedEngineState,
} from './persistence';
import { createBypassSlice } from './slices/bypassSlice';
import { createDnsSlice } from './slices/dnsSlice';
import { createEngineSlice } from './slices/engineSlice';
import { createUiSlice } from './slices/uiSlice';
import { createTauriStorage, primeCachedValue } from './storageAdapter';
import type { AppTab, DnsProvider, EngineStore, LogLine } from './types';

export { DEFAULT_ADVANCED_CANDIDATE } from '../types/advanced';
export type { AdvancedConfigCandidate } from '../types/advanced';
export type { AppTab, DnsProvider, EngineStore, LogLine };

export const SETTINGS_STORAGE_KEY = 'vane-settings';

// Session fields (logs, status, dnsForwarderEnabled, etc.) are intentionally excluded.
export function partializeEngineStore(state: EngineStore) {
  return {
    activePresetId: state.activePresetId,
    selectedDnsId: state.selectedDnsId,
    dnsCustomPrimary: state.dnsCustomPrimary,
    dnsCustomSecondary: state.dnsCustomSecondary,
    advancedConfig: state.advancedConfig,
    advancedConfigSchemaVersion: state.advancedConfigSchemaVersion,
    healthCheckTargets: state.healthCheckTargets,
    bypassMode: state.bypassMode,
    domainList: state.domainList,
    whitelistDomains: state.whitelistDomains,
    blacklistDomains: state.blacklistDomains,
    dnsProtocol: state.dnsProtocol,
    dnsAdBlock: state.dnsAdBlock,
    dnsCache: state.dnsCache,
    proxySocks5: state.proxySocks5,
    killSwitch: state.killSwitch,
    watchdog: state.watchdog,
    language: state.language,
  };
}

export const useEngineStore = create<EngineStore>()(
  persist(
    (...args) => ({
      ...createUiSlice(...args),
      ...createBypassSlice(...args),
      ...createDnsSlice(...args),
      ...createEngineSlice(...args),
    }),
    {
      name: SETTINGS_STORAGE_KEY,
      storage: createJSONStorage(createTauriStorage),
      version: PERSIST_SCHEMA_VERSION,
      migrate: (persistedState: unknown) =>
        migratePersistedEngineState(persistedState) as unknown as EngineStore,
      onRehydrateStorage: () => (state, error) => {
        if (error) {
          useEngineStore.setState({
            hasHydrated: true,
            persistenceError: String(error),
          });
          return;
        }
        if (state) {
          let dirty = false;
          let wl = state.whitelistDomains;
          let bl = state.blacklistDomains;

          if (typeof wl === 'string') {
            wl = (wl as string).split('\n').map((d) => d.trim()).filter((d) => d.length > 0);
            dirty = true;
          } else if (!Array.isArray(wl)) {
            wl = [];
            dirty = true;
          }

          if (typeof bl === 'string') {
            bl = (bl as string).split('\n').map((d) => d.trim()).filter((d) => d.length > 0);
            dirty = true;
          } else if (!Array.isArray(bl)) {
            bl = [];
            dirty = true;
          }

          if (dirty) {
            state.whitelistDomains = wl;
            state.blacklistDomains = bl;
          }

          // Ephemeral session flag: never auto-start the local DNS forwarder from persisted state.
          state.dnsForwarderEnabled = false;
          state.setHasHydrated(true);
          state.syncBypassToBackend();
          state.syncDnsToBackend();
        }
      },
      partialize: partializeEngineStore,
    },
  ),
);

/**
 * Applies an incoming cross-window sync update without triggering a redundant
 * settings_set IPC write back to Rust (BUG-13 ping-pong prevention).
 */
export function applyExternalStoreSync(partial: Partial<EngineStore>): void {
  const nextState = { ...useEngineStore.getState(), ...partial };
  const serialized = JSON.stringify({
    state: partializeEngineStore(nextState),
    version: PERSIST_SCHEMA_VERSION,
  });
  primeCachedValue(SETTINGS_STORAGE_KEY, serialized);
  useEngineStore.setState(partial);
}
