import { invoke } from '@tauri-apps/api/core';
import type { StateStorage } from 'zustand/middleware';

/*
   Rust-owned settings adapter with per-window deduplication cache.
   Zustand remains the UI state model, while Rust serializes multi-window updates
   and atomically replaces settings.json with a last-known-good backup so a crash
   cannot silently reset user preferences.
*/

let storeWriteQueue: Promise<void> = Promise.resolve();
const lastPersistedValueByKey = new Map<string, string>();

const enqueueStoreWrite = (operation: () => Promise<void>): Promise<void> => {
  const queued = storeWriteQueue.then(operation, operation);
  storeWriteQueue = queued.catch(() => undefined);
  return queued;
};

export function primeCachedValue(key: string, value: string): void {
  lastPersistedValueByKey.set(key, value);
}

export function resetStorageAdapterCache(): void {
  lastPersistedValueByKey.clear();
}

export function createTauriStorage(): StateStorage {
  return {
    getItem: async (key: string): Promise<string | null> => {
      await storeWriteQueue;
      const value = await invoke<string | null>('settings_get', { key });
      if (value !== null) {
        lastPersistedValueByKey.set(key, value);
      }
      return value;
    },
    setItem: async (key: string, value: string): Promise<void> => {
      if (lastPersistedValueByKey.get(key) === value) {
        return;
      }
      return enqueueStoreWrite(async () => {
        if (lastPersistedValueByKey.get(key) === value) {
          return;
        }
        await invoke('settings_set', { key, value });
        lastPersistedValueByKey.set(key, value);
      });
    },
    removeItem: async (key: string): Promise<void> => {
      return enqueueStoreWrite(async () => {
        await invoke('settings_remove', { key });
        lastPersistedValueByKey.delete(key);
      });
    },
  };
}
