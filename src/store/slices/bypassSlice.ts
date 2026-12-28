import { invoke } from '@tauri-apps/api/core';
import { emit } from '@tauri-apps/api/event';
import type { StateCreator } from 'zustand';
import { ipcSyncCoordinator } from '../../services/ipcSyncCoordinator';
import {
  IPC_EVENTS,
  normalizeIpcError,
  type BypassConfigStatus,
} from '../../types/ipc';
import { activePatternDomains } from '../persistence';
import type { BypassSlice, EngineStore } from '../types';

export const createBypassSlice: StateCreator<EngineStore, [], [], BypassSlice> = (set, get) => ({
  bypassMode: 'all',
  domainList: '',
  whitelistDomains: [],
  blacklistDomains: [],
  killSwitch: false,

  setBypassMode: (bypassMode) => {
    ipcSyncCoordinator.rememberBypassRollback('bypassMode', get().bypassMode);
    set({ bypassMode });
    get().syncBypassToBackend();
  },
  setDomainList: (domainList) => {
    ipcSyncCoordinator.rememberBypassRollback('domainList', get().domainList);
    set({ domainList });
    get().syncBypassToBackend();
  },
  setWhitelistDomains: (whitelistDomains) => {
    ipcSyncCoordinator.rememberBypassRollback('whitelistDomains', get().whitelistDomains);
    set({ whitelistDomains });
    get().syncBypassToBackend();
  },
  setBlacklistDomains: (blacklistDomains) => {
    ipcSyncCoordinator.rememberBypassRollback('blacklistDomains', get().blacklistDomains);
    set({ blacklistDomains });
    get().syncBypassToBackend();
  },

  setKillSwitch: (killSwitch) => {
    const revision = ipcSyncCoordinator.claimImmediateBypassRevision();
    const state = get();
    const wl = Array.isArray(state.whitelistDomains) ? state.whitelistDomains : [];
    const bl = Array.isArray(state.blacklistDomains) ? state.blacklistDomains : [];
    const activeDomains = activePatternDomains(state.bypassMode, wl, bl);
    return invoke<BypassConfigStatus>('sync_bypass_config', {
      mode: state.bypassMode,
      list: activeDomains.join('\n'),
      proxy: state.proxySocks5,
      killSwitch,
      whitelistDomains: wl,
      blacklistDomains: bl,
      activePresetId: state.activePresetId || 'default',
    }).then((verified) => {
      if (!ipcSyncCoordinator.isCurrentBypassRevision(revision)) return false;
      if (verified.stage === 'superseded' || verified.superseded) return false;
      if (verified.stage === 'rolled_back' || verified.rollbackPerformed) {
        ipcSyncCoordinator.commitBypassRevision(revision);
        const restoredActiveDomains = activePatternDomains(
          verified.mode,
          verified.whitelistDomains,
          verified.blacklistDomains,
        );
        set({
          bypassMode: verified.mode,
          whitelistDomains: verified.whitelistDomains,
          blacklistDomains: verified.blacklistDomains,
          domainList: restoredActiveDomains.join('\n'),
        });
        get().appendLog(
          get().language === 'tr'
            ? '[ERROR] DNS Kill Switch değişikliği geri alındı; önceki ayar korundu.'
            : '[ERROR] DNS Kill Switch change was rolled back; the previous setting was preserved.',
          'error',
        );
        return false;
      }
      ipcSyncCoordinator.commitBypassRevision(revision);
      set({ killSwitch });
      emit(IPC_EVENTS.SYNC_KILL_SWITCH, killSwitch).catch(() => {});
      get().appendLog(
        get().language === 'tr'
          ? `[SECURITY] DNS Kill Switch ${killSwitch ? 'açık' : 'kapalı'} olarak doğrulandı; motor ${verified.engineRunning ? 'çalışıyor' : 'kapalı'}.`
          : `[SECURITY] DNS Kill Switch was verified ${killSwitch ? 'on' : 'off'}; engine is ${verified.engineRunning ? 'running' : 'stopped'}.`,
        'info',
      );
      return true;
    }).catch((cause) => {
      if (!ipcSyncCoordinator.isCurrentBypassRevision(revision)) return false;
      const rollback = ipcSyncCoordinator.rollbackBypassRevision(revision);
      if (rollback) set(rollback);
      const error = normalizeIpcError(cause);
      get().appendLog(
        get().language === 'tr'
          ? `[ERROR] DNS Kill Switch değiştirilemedi; önceki ayar korundu: ${error.message} (${error.code})`
          : `[ERROR] DNS Kill Switch could not be changed; the previous setting was preserved: ${error.message} (${error.code})`,
        'error',
      );
      return false;
    });
  },

  syncBypassToBackend: () => {
    ipcSyncCoordinator.scheduleBypassSync(100, (revision) => {
      ipcSyncCoordinator.dispatchBypassRevision(revision);
      const state = get();
      const wl = Array.isArray(state.whitelistDomains) ? state.whitelistDomains : [];
      const bl = Array.isArray(state.blacklistDomains) ? state.blacklistDomains : [];
      const activeDomains = activePatternDomains(state.bypassMode, wl, bl);

      invoke<BypassConfigStatus>('sync_bypass_config', {
        mode: state.bypassMode,
        list: activeDomains.join('\n'),
        proxy: state.proxySocks5,
        killSwitch: state.killSwitch,
        whitelistDomains: wl,
        blacklistDomains: bl,
        activePresetId: state.activePresetId || 'default',
      }).then((verified) => {
        ipcSyncCoordinator.commitBypassRevision(revision);
        if (!ipcSyncCoordinator.isCurrentBypassRevision(revision)) return;
        if (verified.stage === 'superseded' || verified.superseded) return;
        const verifiedActiveDomains = activePatternDomains(
          verified.mode,
          verified.whitelistDomains,
          verified.blacklistDomains,
        );
        const tr = get().language === 'tr';
        const modeKey = (verified.mode || 'all') as 'all' | 'whitelist' | 'blacklist';
        const modeText = tr
          ? ({ all: 'tüm siteler', whitelist: 'yalnızca beyaz liste', blacklist: 'kara liste hariç' } as const)[modeKey]
          : ({ all: 'all sites', whitelist: 'whitelist only', blacklist: 'except blacklist' } as const)[modeKey];
        if (verified.stage === 'rolled_back' || verified.rollbackPerformed) {
          set({
            bypassMode: verified.mode,
            whitelistDomains: verified.whitelistDomains,
            blacklistDomains: verified.blacklistDomains,
            domainList: verifiedActiveDomains.join('\n'),
          });
          get().appendLog(
            tr
              ? `[ERROR] Yapılandırma #${verified.configRevision} başlatılamadı ve önceki ayara geri alındı (${modeText}; ${verified.domainCount} alan adı).`
              : `[ERROR] Configuration #${verified.configRevision} failed to start and was rolled back (${modeText}; ${verified.domainCount} domains).`,
            'error',
          );
          return;
        }
        set({
          whitelistDomains: verified.whitelistDomains,
          blacklistDomains: verified.blacklistDomains,
          domainList: verifiedActiveDomains.join('\n'),
        });
        const applyText = verified.stage === 'process_started'
          ? (tr ? 'Yeni kurallarla motor prosesi başlatıldı; trafik sağlığı ayrıca izlenecek.' : 'The engine process started with the new rules; traffic health is monitored separately.')
          : (tr ? 'Kural motora hazırlandı ve bir sonraki başlangıçta kullanılacak.' : 'The rule was prepared for the engine and will be used on its next start.');
        get().appendLog(
          tr
            ? `[PATTERN] Yapılandırma #${verified.configRevision} kabul edildi: ${modeText}; ${verified.domainCount} alan adı. ${applyText}`
            : `[PATTERN] Configuration #${verified.configRevision} accepted: ${modeText}; ${verified.domainCount} domains. ${applyText}`,
          'info',
        );
      }).catch((cause) => {
        if (!ipcSyncCoordinator.isCurrentBypassRevision(revision)) return;
        const rollback = ipcSyncCoordinator.rollbackBypassRevision(revision);
        if (rollback) set(rollback);
        const tr = get().language === 'tr';
        const error = normalizeIpcError(cause);
        get().appendLog(
          tr
            ? `[ERROR] Desen ayarı uygulanamadı: ${error.message} (${error.code})`
            : `[ERROR] Pattern setting could not be applied: ${error.message} (${error.code})`,
          'error',
        );
      });
    });
  },
});
