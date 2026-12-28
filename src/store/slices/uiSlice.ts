import { invoke } from '@tauri-apps/api/core';
import { emit } from '@tauri-apps/api/event';
import type { StateCreator } from 'zustand';
import { ipcSyncCoordinator } from '../../services/ipcSyncCoordinator';
import { IPC_EVENTS } from '../../types/ipc';
import type { EngineStore, LogLine, UiSlice } from '../types';

export const createUiSlice: StateCreator<EngineStore, [], [], UiSlice> = (set) => ({
  logs: [],
  language: 'en',
  hasHydrated: false,
  persistenceError: null,

  setHasHydrated: (hasHydrated) => set({ hasHydrated }),
  setLanguage: async (language) => {
    set({ language });
    try {
      await emit(IPC_EVENTS.SYNC_LANGUAGE, language);
    } catch {
      /* ignore in dev */
    }
  },
  clearLogs: () => {
    set({ logs: [] });
    invoke('clear_recent_logs').catch(() => {});
  },
  appendLog: (content, level = 'info') => set((state) => {
    const newLine: LogLine = {
      id: ipcSyncCoordinator.nextLogId(),
      timestamp: new Date(),
      content,
      level,
    };
    return { logs: [newLine, ...state.logs].slice(0, 500) };
  }),
  appendLogs: (entries) => set((state) => {
    const newLines = entries.map((e) => ({
      id: ipcSyncCoordinator.nextLogId(),
      timestamp: new Date(),
      content: e.content,
      level: e.level,
    })).reverse();
    return { logs: [...newLines, ...state.logs].slice(0, 500) };
  }),
  hydrateLogs: (entries) => set((state) => {
    if (entries.length === 0) return {};
    if (state.logs.length === 0) {
      return { logs: entries.slice(0, 500) };
    }
    const existingKeys = new Set(
      state.logs.map((line) => `${line.timestamp.getTime()}|${line.content}`),
    );
    const missing = entries.filter(
      (line) => !existingKeys.has(`${line.timestamp.getTime()}|${line.content}`),
    );
    if (missing.length === 0) return {};
    return { logs: [...state.logs, ...missing].slice(0, 500) };
  }),
});
