import { invoke } from '@tauri-apps/api/core';
import type { StateStorage } from 'zustand/middleware';

/*
   Rust-owned settings adapter with per-window deduplication cache.
   Zustand remains the UI state model, while Rust serializes multi-window updates
   and atomically replaces settings.json with a last-known-good backup so a crash
   cannot silently reset user preferences.
*/

let storeWriteQueue: Promise<void> = Promise.resolve();
let cacheGeneration = 0;
const lastPersistedValueByKey = new Map<string, string>();

function enqueueStoreOp<T>(operation: () => Promise<T>): Promise<T> {
  const queued = storeWriteQueue.then(operation, operation);
  storeWriteQueue = queued.then(() => undefined, () => undefined);
  return queued;
}

export function primeCachedValue(key: string, value: string): void {
  const generation = cacheGeneration;
  void enqueueStoreOp(async () => {
    if (generation !== cacheGeneration) {
      return;
    }
    lastPersistedValueByKey.set(key, value);
  });
}

export function resetStorageAdapterCache(): void {
  cacheGeneration += 1;
  lastPersistedValueByKey.clear();
  storeWriteQueue = Promise.resolve();
}

export function createTauriStorage(): StateStorage {
  return {
    getItem: async (key: string): Promise<string | null> => {
      const generation = cacheGeneration;
      return enqueueStoreOp(async () => {
        const value = await invoke<string | null>('settings_get', { key });
        if (value !== null && generation === cacheGeneration) {
          lastPersistedValueByKey.set(key, value);
        }
        return value;
      });
    },
    setItem: async (key: string, value: string): Promise<void> => {
      const generation = cacheGeneration;
      return enqueueStoreOp(async () => {
        if (generation !== cacheGeneration) {
          return;
        }
        if (lastPersistedValueByKey.get(key) === value) {
          return;
        }
        await invoke('settings_set', { key, value });
        if (generation === cacheGeneration) {
          lastPersistedValueByKey.set(key, value);
        }
      });
    },
    removeItem: async (key: string): Promise<void> => {
      const generation = cacheGeneration;
      return enqueueStoreOp(async () => {
        if (generation !== cacheGeneration) {
          return;
        }
        await invoke('settings_remove', { key });
        if (generation === cacheGeneration) {
          lastPersistedValueByKey.delete(key);
        }
      });
    },
  };
}
