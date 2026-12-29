import { create } from 'zustand';
import { createJSONStorage, persist } from 'zustand/middleware';
import {
  PERSIST_SCHEMA_VERSION,
  activePatternDomains,
  migratePersistedEngineState,
} from './persistence';
import { MonotonicRevisionGate } from './revisionGate';
import { createBypassSlice } from './slices/bypassSlice';
import { createDnsSlice } from './slices/dnsSlice';
import { createEngineSlice } from './slices/engineSlice';
import { createUiSlice } from './slices/uiSlice';
import { createTauriStorage, primeCachedValue } from './storageAdapter';
import type { RuntimeSnapshot } from '../types/ipc';
import type { DnsProvider, EngineStore, LogLine } from './types';

export { DEFAULT_ADVANCED_CANDIDATE } from '../types/advanced';
export type { AdvancedConfigCandidate } from '../types/advanced';
export type { DnsProvider, EngineStore, LogLine };

export const SETTINGS_STORAGE_KEY = 'vane-settings';

const runtimeRevisionGate = new MonotonicRevisionGate();

export function resetRuntimeRevisionGate(): void {
  runtimeRevisionGate.reset();
}

// Runtime fields are owned exclusively by Rust RuntimeCoordinator.
// Only UI-only preferences are persisted by the frontend storage adapter.
export function partializeEngineStore(state: EngineStore) {
  return {
    advancedConfigSchemaVersion: state.advancedConfigSchemaVersion,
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
      merge: (persistedState, currentState) => {
        if (!persistedState || typeof persistedState !== 'object') {
          return currentState;
        }
        const persisted = persistedState as Partial<EngineStore>;
        return {
          ...currentState,
          ...(persisted.language === 'tr' || persisted.language === 'en'
            ? { language: persisted.language }
            : {}),
          ...(typeof persisted.advancedConfigSchemaVersion === 'number'
            ? { advancedConfigSchemaVersion: persisted.advancedConfigSchemaVersion }
            : {}),
        };
      },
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

          // Ephemeral session flag: never auto-start the local DNS forwarder from persisted state,
          // and never clobber a live RuntimeSnapshot that already arrived from Rust.
          if (!runtimeRevisionGate.hasAccepted()) {
            state.dnsForwarderEnabled = false;
          }
          state.setHasHydrated(true);
        }
      },
      partialize: partializeEngineStore,
    },
  ),
);

/**
 * Applies a cross-window UI language update without triggering a redundant
 * settings_set IPC write back to Rust.
 */
export function applyExternalLanguage(language: 'tr' | 'en'): void {
  const nextState = { ...useEngineStore.getState(), language };
  const serialized = JSON.stringify({
    state: partializeEngineStore(nextState),
    version: PERSIST_SCHEMA_VERSION,
  });
  primeCachedValue(SETTINGS_STORAGE_KEY, serialized);
  useEngineStore.setState({ language });
}

/**
 * Projects a Rust-authoritative RuntimeSnapshot onto the passive UI store.
 * Because runtime fields are excluded from partializeEngineStore, this triggers
 * zero settings_set IPC writes.
 */
export function applyRuntimeSnapshot(snapshot: RuntimeSnapshot): void {
  if (!runtimeRevisionGate.accept(snapshot.stateRevision)) {
    return;
  }
  const bypassMode = snapshot.bypassMode === 'whitelist' || snapshot.bypassMode === 'blacklist'
    ? snapshot.bypassMode
    : 'all';
  const whitelistDomains = Array.isArray(snapshot.whitelistDomains) ? snapshot.whitelistDomains : [];
  const blacklistDomains = Array.isArray(snapshot.blacklistDomains) ? snapshot.blacklistDomains : [];
  const activeDomains = activePatternDomains(bypassMode, whitelistDomains, blacklistDomains);
  const dnsProtocol = snapshot.dnsProtocol === 'dot' ? 'dot' : 'doh';

  useEngineStore.setState({
    status: snapshot.engineStatus,
    activePresetId: snapshot.activePresetId || 'default',
    bypassMode,
    whitelistDomains,
    blacklistDomains,
    domainList: activeDomains.join('\n'),
    dnsProtocol,
    dnsAdBlock: Boolean(snapshot.dnsAdBlock),
    dnsCache: Boolean(snapshot.dnsCache),
    proxySocks5: snapshot.proxySocks5 ?? '',
    killSwitch: Boolean(snapshot.killSwitch),
    watchdog: Boolean(snapshot.watchdog),
    dnsForwarderEnabled: Boolean(snapshot.dnsForwarderEnabled),
    healthCheckTargets: Array.isArray(snapshot.healthCheckTargets) ? snapshot.healthCheckTargets : [],
    selectedDnsId: snapshot.selectedDnsId ?? '',
    dnsCustomPrimary: snapshot.dnsCustomPrimary ?? '',
    dnsCustomSecondary: snapshot.dnsCustomSecondary ?? '',
  });
}
