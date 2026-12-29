import { invoke } from '@tauri-apps/api/core';
import type { StateCreator } from 'zustand';
import { ipcSyncCoordinator } from '../../services/ipcSyncCoordinator';
import { DEFAULT_ADVANCED_CANDIDATE } from '../../types/advanced';
import type { EngineStatus, Preset } from '../../types/engine';
import {
  normalizeIpcError,
  type BypassConfigStatus,
  type DnsConfigStatus,
  type RuntimeSnapshot,
} from '../../types/ipc';
import { PERSIST_SCHEMA_VERSION, activePatternDomains } from '../persistence';
import type { EngineSlice, EngineStore } from '../types';

export const createEngineSlice: StateCreator<EngineStore, [], [], EngineSlice> = (set, get) => ({
  activePresetId: 'default',
  advancedConfig: DEFAULT_ADVANCED_CANDIDATE,
  advancedConfigSchemaVersion: PERSIST_SCHEMA_VERSION,
  status: { variant: 'stopped' },
  presets: [],
  advancedDirty: false,

  setStatus: (status) => set({ status }),
  setActivePreset: async (presetId) => {
    set({ activePresetId: presetId });
    try {
      await invoke<RuntimeSnapshot>('set_active_preset', { presetId });
    } catch {
      /* ignore in dev */
    }
  },
  setPresets: (presets) => set({ presets }),
  upsertPreset: (preset) => set((state) => {
    const exists = state.presets.some((p) => p.id === preset.id);
    return {
      presets: exists
        ? state.presets.map((p) => (p.id === preset.id ? preset : p))
        : [...state.presets, preset],
    };
  }),
  setAdvancedConfig: (partial) => set((state) => ({
    advancedConfig: { ...state.advancedConfig, ...partial },
  })),
  resetAdvancedConfig: () => set({ advancedConfig: DEFAULT_ADVANCED_CANDIDATE }),
  setAdvancedDirty: (advancedDirty) => set({ advancedDirty }),

  refreshPresets: async () => {
    const token = ipcSyncCoordinator.nextRefreshPresetsToken();
    try {
      const fetched = await invoke<Preset[]>('list_presets');
      if (!ipcSyncCoordinator.isCurrentRefreshPresetsToken(token)) return;
      set({ presets: fetched });
    } catch (err) {
      if (!ipcSyncCoordinator.isCurrentRefreshPresetsToken(token)) return;
      console.error('Preset listesi çekilemedi:', err);
    }
  },

  deletePreset: async (presetId: string) => {
    try {
      const activeVariant = get().status.variant;
      const isEngineActive =
        activeVariant === 'ready'
        || activeVariant === 'starting'
        || activeVariant === 'waitingForReadiness'
        || activeVariant === 'recovering'
        || activeVariant === 'running';
      if (get().activePresetId === presetId && isEngineActive) {
        await get().stopEngine();
      }
      await invoke('delete_custom_preset', { presetId });
      await get().refreshPresets();
      if (get().activePresetId === presetId) {
        await get().setActivePreset('default');
      }
    } catch (err) {
      const normalized = normalizeIpcError(err);
      console.error('Preset silinemedi:', normalized.message);
      get().appendLog(`[ERROR] Preset deletion failed: ${normalized.message}`, 'error');
      throw new Error(normalized.message);
    }
  },

  startEngine: async (presetId) => {
    const token = ipcSyncCoordinator.nextLifecycleToken();
    const id = presetId || get().activePresetId;
    if (!id) return;

    set({ activePresetId: id, status: { variant: 'starting' } });
    get().appendLog(
      get().language === 'tr'
        ? `[ENGINE] “${id}” profiliyle DPI bypass başlatılıyor...`
        : `[ENGINE] Starting DPI bypass with profile “${id}”...`,
      'info',
    );

    const bypassRevision = ipcSyncCoordinator.claimImmediateBypassRevision();
    const dnsRevision = ipcSyncCoordinator.claimImmediateDnsRevision();

    try {
      await invoke<RuntimeSnapshot>('set_active_preset', { presetId: id }).catch(() => {});
      const current = get();
      const wl = Array.isArray(current.whitelistDomains) ? current.whitelistDomains : [];
      const bl = Array.isArray(current.blacklistDomains) ? current.blacklistDomains : [];
      const activeDomains = activePatternDomains(current.bypassMode, wl, bl);
      const bypassResult = await invoke<BypassConfigStatus>('sync_bypass_config', {
        mode: current.bypassMode,
        list: activeDomains.join('\n'),
        proxy: current.proxySocks5,
        killSwitch: current.killSwitch,
        whitelistDomains: wl,
        blacklistDomains: bl,
        activePresetId: current.activePresetId || 'default',
      });
      if (bypassResult?.stage === 'superseded' || bypassResult?.superseded) {
        return;
      }
      if (bypassResult?.stage === 'rolled_back' || bypassResult?.rollbackPerformed) {
        ipcSyncCoordinator.commitBypassRevision(bypassRevision);
        ipcSyncCoordinator.commitDnsRevision(dnsRevision);
        set({
          status: {
            variant: 'error',
            message: get().language === 'tr'
              ? 'Bypass yapılandırması uygulanamadı ve geri alındı.'
              : 'Bypass configuration failed to apply and was rolled back.',
          },
        });
        return;
      }
      ipcSyncCoordinator.commitBypassRevision(bypassRevision);
      const dnsResult = await invoke<DnsConfigStatus>('sync_dns_settings', {
        protocol: current.dnsProtocol,
        adblock: current.dnsAdBlock,
        cache: current.dnsCache,
        socks5Proxy: current.proxySocks5,
        healthCheckTargets: current.healthCheckTargets,
        emitEvent: true,
        provider: current.selectedDnsId === 'google' ? 'google' : 'cloudflare',
        killSwitch: current.killSwitch,
      });
      if (dnsResult?.stage === 'superseded' || dnsResult?.superseded) {
        return;
      }
      if (dnsResult?.stage === 'rolled_back' || dnsResult?.rollbackPerformed) {
        ipcSyncCoordinator.commitDnsRevision(dnsRevision);
        set({
          status: {
            variant: 'error',
            message: get().language === 'tr'
              ? 'DNS yapılandırması uygulanamadı ve geri alındı.'
              : 'DNS configuration failed to apply and was rolled back.',
          },
        });
        return;
      }
      ipcSyncCoordinator.commitDnsRevision(dnsRevision);
      if (current.dnsForwarderEnabled) {
        const forwarder = await invoke<{ active: boolean }>('get_doh_forwarder_status');
        if (!forwarder.active) {
          await invoke('start_doh_forwarder', { watchdog: current.watchdog });
        }
      }
      const result = await invoke<EngineStatus>('start_engine_with_dns_guard', { presetId: id });
      if (!ipcSyncCoordinator.isCurrentLifecycle(token)) return;
      set({ status: result });

      if (result.variant === 'ready') {
        get().appendLog(
          get().language === 'tr'
            ? `[ENGINE] DPI bypass etkin ve çalışıyor (işlem ${result.pid}).`
            : `[ENGINE] DPI bypass is active and running (process ${result.pid}).`,
          'info',
        );
      } else if (result.variant === 'error') {
        get().appendLog(
          get().language === 'tr'
            ? `[ERROR] DPI motoru hatası: ${result.message}`
            : `[ERROR] DPI engine error: ${result.message}`,
          'error',
        );
      }
    } catch (err) {
      if (!ipcSyncCoordinator.isCurrentLifecycle(token)) return;
      const bypassRollback = ipcSyncCoordinator.rollbackBypassRevision(bypassRevision);
      const dnsRollback = ipcSyncCoordinator.rollbackDnsRevision(dnsRevision);
      if (bypassRollback || dnsRollback) {
        set({ ...(bypassRollback ?? {}), ...(dnsRollback ?? {}) });
      }
      const error = normalizeIpcError(err);
      set({ status: { variant: 'error', message: error.message, code: error.code } });
      get().appendLog(
        get().language === 'tr'
          ? `[ERROR] DPI bypass başlatılamadı: ${error.message}`
          : `[ERROR] DPI bypass could not start: ${error.message}`,
        'error',
      );
    }
  },

  stopEngine: async () => {
    const token = ipcSyncCoordinator.nextLifecycleToken();
    try {
      await invoke('stop_engine');
      if (!ipcSyncCoordinator.isCurrentLifecycle(token)) return;
      set({ status: { variant: 'stopped' } });
      get().appendLog(
        get().language === 'tr'
          ? '[ENGINE] DPI bypass durduruldu.'
          : '[ENGINE] DPI bypass stopped.',
        'warn',
      );
    } catch (err) {
      if (!ipcSyncCoordinator.isCurrentLifecycle(token)) return;
      const error = normalizeIpcError(err);
      console.error('Durdurma hatası:', err);
      set({ status: { variant: 'error', message: error.message, code: error.code } });
      get().appendLog(
        get().language === 'tr'
          ? `[ERROR] DPI bypass durdurulamadı: ${error.message}`
          : `[ERROR] DPI bypass could not stop: ${error.message}`,
        'error',
      );
    }
  },
});
