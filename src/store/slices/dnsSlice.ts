import { invoke } from '@tauri-apps/api/core';
import { emit } from '@tauri-apps/api/event';
import type { StateCreator } from 'zustand';
import { ipcSyncCoordinator } from '../../services/ipcSyncCoordinator';
import {
  DEFAULT_HEALTH_CHECK_TARGET,
  IPC_EVENTS,
  normalizeIpcError,
  type BypassConfigStatus,
  type DnsConfigStatus,
} from '../../types/ipc';
import type { NetworkAdapter } from '../../types/network';
import {
  activePatternDomains,
  maskProxyCredentialsInText,
  maskProxyForLog,
} from '../persistence';
import type { DnsProvider, DnsSlice, EngineStore } from '../types';

function resolveForwarderProvider(selectedDnsId: string): 'google' | 'cloudflare' {
  return selectedDnsId === 'google' ? 'google' : 'cloudflare';
}

export const createDnsSlice: StateCreator<EngineStore, [], [], DnsSlice> = (set, get) => ({
  selectedDnsId: '',
  dnsCustomPrimary: '',
  dnsCustomSecondary: '',
  dnsProtocol: 'doh',
  dnsAdBlock: false,
  dnsCache: true,
  proxySocks5: '',
  watchdog: true,
  dnsForwarderEnabled: false,
  healthCheckTargets: [DEFAULT_HEALTH_CHECK_TARGET],
  dnsProviders: [],
  dnsSynced: false,

  setDnsProviders: (dnsProviders) => set({ dnsProviders }),
  setSelectedDnsId: (selectedDnsId) => {
    set({ selectedDnsId });
    const state = get();
    emit(IPC_EVENTS.SYNC_DNS_PROVIDER, {
      selectedDnsId,
      dnsCustomPrimary: state.dnsCustomPrimary,
      dnsCustomSecondary: state.dnsCustomSecondary,
    }).catch(() => {});
  },
  setDnsCustom: (dnsCustomPrimary, dnsCustomSecondary) => {
    set({ dnsCustomPrimary, dnsCustomSecondary });
    const state = get();
    emit(IPC_EVENTS.SYNC_DNS_PROVIDER, {
      selectedDnsId: state.selectedDnsId,
      dnsCustomPrimary,
      dnsCustomSecondary,
    }).catch(() => {});
  },
  setDnsSynced: (dnsSynced) => set({ dnsSynced }),

  setHealthCheckTargets: (healthCheckTargets) => {
    ipcSyncCoordinator.rememberDnsRollback('healthCheckTargets', get().healthCheckTargets);
    set({ healthCheckTargets });
    get().syncDnsToBackend();
  },
  setDnsProtocol: (dnsProtocol) => {
    if (dnsProtocol === get().dnsProtocol) {
      return true;
    }
    if (dnsProtocol === 'dot' && get().proxySocks5) {
      get().appendLog(
        get().language === 'tr'
          ? '[ERROR] SOCKS5 proxy etkinken DoT seçilemez; DNS sızıntısını önlemek için değişiklik uygulanmadı.'
          : '[ERROR] DoT cannot be selected while SOCKS5 is configured; the change was rejected to prevent a DNS leak.',
        'error',
      );
      return false;
    }
    ipcSyncCoordinator.rememberDnsRollback('dnsProtocol', get().dnsProtocol);
    set({ dnsProtocol });
    get().syncDnsToBackend();
    return true;
  },
  setDnsAdBlock: (dnsAdBlock) => {
    ipcSyncCoordinator.rememberDnsRollback('dnsAdBlock', get().dnsAdBlock);
    set({ dnsAdBlock });
    get().syncDnsToBackend();
  },
  setDnsCache: (dnsCache) => {
    ipcSyncCoordinator.rememberDnsRollback('dnsCache', get().dnsCache);
    set({ dnsCache });
    get().syncDnsToBackend();
  },

  setProxySocks5: (proxySocks5) => {
    if (proxySocks5 && get().dnsProtocol === 'dot') {
      get().appendLog(
        get().language === 'tr'
          ? '[ERROR] DoT etkinken SOCKS5 proxy kaydedilemez; önce DoH seçin.'
          : '[ERROR] SOCKS5 cannot be saved while DoT is active; select DoH first.',
        'error',
      );
      return Promise.resolve(false);
    }
    const dnsRevision = ipcSyncCoordinator.claimImmediateDnsRevision();
    const bypassRevision = ipcSyncCoordinator.claimImmediateBypassRevision();
    const previous = get().proxySocks5;
    const state = get();
    const wl = Array.isArray(state.whitelistDomains) ? state.whitelistDomains : [];
    const bl = Array.isArray(state.blacklistDomains) ? state.blacklistDomains : [];
    const activeDomains = activePatternDomains(state.bypassMode, wl, bl);
    return (async () => {
      try {
        const verified = await invoke<DnsConfigStatus>('sync_dns_settings', {
          protocol: state.dnsProtocol,
          adblock: state.dnsAdBlock,
          cache: state.dnsCache,
          socks5Proxy: proxySocks5,
          healthCheckTargets: state.healthCheckTargets,
          emitEvent: false,
          provider: resolveForwarderProvider(state.selectedDnsId),
          killSwitch: state.killSwitch,
        });
        if (!ipcSyncCoordinator.isCurrentDnsRevision(dnsRevision)
          || !ipcSyncCoordinator.isCurrentBypassRevision(bypassRevision)) {
          return false;
        }
        if (verified?.stage === 'rolled_back' || verified?.rollbackPerformed) {
          ipcSyncCoordinator.commitDnsRevision(dnsRevision);
          ipcSyncCoordinator.commitBypassRevision(bypassRevision);
          set({
            dnsProtocol: verified.protocol,
            dnsAdBlock: verified.adblock,
            dnsCache: verified.cache,
            proxySocks5: verified.socks5Proxy,
            dnsForwarderEnabled: verified.forwarderActive,
          });
          get().appendLog(
            get().language === 'tr'
              ? '[ERROR] SOCKS5 proxy uygulanamadı ve önceki DNS yapılandırmasına geri dönüldü.'
              : '[ERROR] SOCKS5 proxy could not be applied and DNS configuration was rolled back.',
            'error',
          );
          return false;
        }
        const bypassVerified = await invoke<BypassConfigStatus>('sync_bypass_config', {
          mode: state.bypassMode,
          list: activeDomains.join('\n'),
          proxy: proxySocks5,
          killSwitch: state.killSwitch,
          whitelistDomains: wl,
          blacklistDomains: bl,
          activePresetId: state.activePresetId || 'default',
        });
        if (!ipcSyncCoordinator.isCurrentDnsRevision(dnsRevision)
          || !ipcSyncCoordinator.isCurrentBypassRevision(bypassRevision)) {
          return false;
        }
        if (bypassVerified?.stage === 'superseded' || bypassVerified?.superseded) {
          return false;
        }
        if (bypassVerified?.stage === 'rolled_back' || bypassVerified?.rollbackPerformed) {
          await invoke('sync_dns_settings', {
            protocol: state.dnsProtocol,
            adblock: state.dnsAdBlock,
            cache: state.dnsCache,
            socks5Proxy: previous,
            healthCheckTargets: state.healthCheckTargets,
            emitEvent: false,
            provider: resolveForwarderProvider(state.selectedDnsId),
            killSwitch: state.killSwitch,
          }).catch(() => {});
          ipcSyncCoordinator.commitDnsRevision(dnsRevision);
          ipcSyncCoordinator.commitBypassRevision(bypassRevision);
          set({ proxySocks5: previous });
          get().appendLog(
            get().language === 'tr'
              ? '[ERROR] SOCKS5 proxy bypass katmanında geri alındı; önceki ayar korundu.'
              : '[ERROR] SOCKS5 proxy was rolled back in the bypass layer; the previous setting was preserved.',
            'error',
          );
          return false;
        }
        ipcSyncCoordinator.commitDnsRevision(dnsRevision);
        ipcSyncCoordinator.commitBypassRevision(bypassRevision);
        set({ proxySocks5 });
        emit(IPC_EVENTS.SYNC_PROXY_SOCKS5, proxySocks5).catch(() => {});
        const maskedProxy = maskProxyForLog(proxySocks5);
        get().appendLog(
          get().language === 'tr'
            ? `[DNS] SOCKS5H proxy iki çalışma katmanında doğrulandı: ${maskedProxy || 'doğrudan bağlantı'}.`
            : `[DNS] SOCKS5H proxy was verified in both runtime layers: ${maskedProxy || 'direct connection'}.`,
          'info',
        );
        return true;
      } catch (error) {
        if (!ipcSyncCoordinator.isCurrentDnsRevision(dnsRevision)
          || !ipcSyncCoordinator.isCurrentBypassRevision(bypassRevision)) {
          return false;
        }
        const ipcError = normalizeIpcError(error);
        const safeMessage = maskProxyCredentialsInText(ipcError.message);
        const dnsRollback = ipcSyncCoordinator.rollbackDnsRevision(dnsRevision);
        const bypassRollback = ipcSyncCoordinator.rollbackBypassRevision(bypassRevision);
        const restoredProtocol = dnsRollback?.dnsProtocol ?? state.dnsProtocol;
        const restoredAdBlock = dnsRollback?.dnsAdBlock ?? state.dnsAdBlock;
        const restoredCache = dnsRollback?.dnsCache ?? state.dnsCache;
        const restoredTargets = dnsRollback?.healthCheckTargets ?? state.healthCheckTargets;
        const restoredMode = bypassRollback?.bypassMode ?? state.bypassMode;
        const restoredWhitelist = bypassRollback?.whitelistDomains ?? wl;
        const restoredBlacklist = bypassRollback?.blacklistDomains ?? bl;
        const restoredKillSwitch = bypassRollback?.killSwitch ?? state.killSwitch;
        const restoredActiveDomains = activePatternDomains(
          restoredMode,
          restoredWhitelist,
          restoredBlacklist,
        );
        try {
          await invoke('sync_dns_settings', {
            protocol: restoredProtocol,
            adblock: restoredAdBlock,
            cache: restoredCache,
            socks5Proxy: previous,
            healthCheckTargets: restoredTargets,
            emitEvent: false,
            provider: resolveForwarderProvider(state.selectedDnsId),
            killSwitch: restoredKillSwitch,
          });
          await invoke('sync_bypass_config', {
            mode: restoredMode,
            list: restoredActiveDomains.join('\n'),
            proxy: previous,
            killSwitch: restoredKillSwitch,
            whitelistDomains: restoredWhitelist,
            blacklistDomains: restoredBlacklist,
            activePresetId: state.activePresetId || 'default',
          });
        } catch {
          /* backend logs contain rollback details */
        }
        if (dnsRollback) set(dnsRollback);
        if (bypassRollback) set(bypassRollback);
        get().appendLog(
          get().language === 'tr'
            ? `[ERROR] SOCKS5 proxy doğrulanamadı; önceki ayar korundu: ${safeMessage} (${ipcError.code})`
            : `[ERROR] SOCKS5 proxy could not be verified; the previous setting was preserved: ${safeMessage} (${ipcError.code})`,
          'error',
        );
        return false;
      }
    })();
  },

  setWatchdog: (watchdog) => {
    const revision = ipcSyncCoordinator.nextWatchdogRevision();
    return invoke<{ active: boolean; watchdogEnabled: boolean }>('set_dns_watchdog', { enabled: watchdog })
      .then((status) => {
        if (!ipcSyncCoordinator.isCurrentWatchdogRevision(revision)) return false;
        const resolved = status.active ? status.watchdogEnabled : watchdog;
        set({ watchdog: resolved });
        emit(IPC_EVENTS.SYNC_WATCHDOG, resolved).catch(() => {});
        const tr = get().language === 'tr';
        get().appendLog(status.active
          ? (tr
            ? `[DNS] Bağlantı gözlemcisi çalışma sırasında doğrulandı: ${status.watchdogEnabled ? 'açık' : 'kapalı'}.`
            : `[DNS] Connection watchdog runtime state verified: ${status.watchdogEnabled ? 'on' : 'off'}.`)
          : (tr
            ? '[DNS] Bağlantı gözlemcisi ayarı kaydedildi; DNS yönlendiricisi başladığında uygulanacak.'
            : '[DNS] Connection watchdog setting saved; it will apply when the DNS forwarder starts.'), 'info');
        return true;
      })
      .catch((error) => {
        if (!ipcSyncCoordinator.isCurrentWatchdogRevision(revision)) return false;
        get().appendLog(
          get().language === 'tr'
            ? `[ERROR] Bağlantı gözlemcisi değiştirilemedi: ${error}`
            : `[ERROR] Connection watchdog could not be changed: ${error}`,
          'error',
        );
        return false;
      });
  },

  setDnsForwarderEnabled: (dnsForwarderEnabled) => {
    // Only clear a pending DNS sync timer when there are no uncommitted draft edits.
    ipcSyncCoordinator.clearDnsTimerIfClean();
    set({ dnsForwarderEnabled });
    emit(IPC_EVENTS.SYNC_DNS_FORWARDER_ENABLED, dnsForwarderEnabled).catch(() => {});
  },

  syncDnsToBackend: () => {
    ipcSyncCoordinator.scheduleDnsSync(100, (revision) => {
      ipcSyncCoordinator.dispatchDnsRevision(revision);
      const state = get();
      const protocol = state.dnsProtocol;
      const targets = state.healthCheckTargets;
      invoke<DnsConfigStatus>('sync_dns_settings', {
        protocol,
        adblock: state.dnsAdBlock,
        cache: state.dnsCache,
        socks5Proxy: state.proxySocks5,
        healthCheckTargets: targets,
        emitEvent: true,
        provider: resolveForwarderProvider(state.selectedDnsId),
        killSwitch: state.killSwitch,
      }).then((verified) => {
        ipcSyncCoordinator.commitDnsRevision(revision);
        if (!ipcSyncCoordinator.isCurrentDnsRevision(revision)
          || verified.stage === 'superseded'
          || verified.superseded) {
          return;
        }
        const tr = get().language === 'tr';
        if (verified.stage === 'rolled_back' || verified.rollbackPerformed) {
          set({
            dnsProtocol: verified.protocol,
            dnsAdBlock: verified.adblock,
            dnsCache: verified.cache,
            proxySocks5: verified.socks5Proxy,
            dnsForwarderEnabled: verified.forwarderActive,
          });
          get().appendLog(
            tr
              ? `[ERROR] DNS yapılandırması #${verified.configRevision} başlatılamadı ve önceki ayara geri alındı.`
              : `[ERROR] DNS configuration #${verified.configRevision} failed to apply and was rolled back.`,
            'error',
          );
          return;
        }
        emit(IPC_EVENTS.SYNC_HEALTH_CHECK_TARGETS, targets).catch(() => {});
        const activeText = verified.stage === 'applied'
          ? (tr ? 'Çalışan yönlendirici yeni ayarı kullanıyor.' : 'The running forwarder is using the new setting.')
          : (tr ? 'Ayar kaydedildi; yönlendirici başlatıldığında kullanılacak.' : 'Saved; it will be used when the forwarder starts.');
        get().appendLog(
          tr
            ? `[DNS] Yapılandırma #${verified.configRevision} kabul edildi: ${verified.protocol.toUpperCase()}, önbellek ${verified.cache ? 'açık' : 'kapalı'}, reklam filtresi ${verified.adblock ? 'açık' : 'kapalı'}. ${activeText}`
            : `[DNS] Configuration #${verified.configRevision} accepted: ${verified.protocol.toUpperCase()}, cache ${verified.cache ? 'on' : 'off'}, ad filter ${verified.adblock ? 'on' : 'off'}. ${activeText}`,
          'info',
        );
      }).catch((cause) => {
        if (!ipcSyncCoordinator.isCurrentDnsRevision(revision)) return;
        const rollback = ipcSyncCoordinator.rollbackDnsRevision(revision);
        if (rollback) set(rollback);
        const error = normalizeIpcError(cause);
        const tr = get().language === 'tr';
        get().appendLog(
          tr
            ? `[ERROR] DNS ayarı doğrulanamadı; arayüz son doğrulanmış değere geri döndü: ${error.message} (${error.code})`
            : `[ERROR] DNS setting could not be verified; the UI reverted to the last verified value: ${error.message} (${error.code})`,
          'error',
        );
      });
    });
  },

  refreshDnsStatus: async () => {
    const token = ipcSyncCoordinator.nextRefreshDnsToken();
    try {
      const [provs, forwarder] = await Promise.all([
        invoke<DnsProvider[]>('list_dns_providers'),
        invoke<{ active: boolean }>('get_doh_forwarder_status'),
      ]);
      if (!ipcSyncCoordinator.isCurrentRefreshDnsToken(token)) return;

      set({ dnsProviders: provs, dnsForwarderEnabled: forwarder.active });
      if (forwarder.active) {
        set({ dnsSynced: true });
        return;
      }

      const adaps = await invoke<NetworkAdapter[]>('get_network_adapters').catch(() => []);
      if (!ipcSyncCoordinator.isCurrentRefreshDnsToken(token)) return;

      const staticAdapter = adaps.find((a) => !a.isDhcp);
      const activeDns = staticAdapter?.currentPrimaryDns ?? adaps[0]?.currentPrimaryDns;
      const desiredId = get().selectedDnsId;
      if (desiredId) {
        const desiredPrimary = desiredId === 'custom'
          ? get().dnsCustomPrimary
          : provs.find((provider) => provider.id === desiredId)?.primary;
        set({ dnsSynced: Boolean(activeDns && desiredPrimary && activeDns === desiredPrimary) });
        return;
      }

      if (activeDns) {
        const match = provs.find((p) => p.primary === activeDns);
        if (match) {
          set({ selectedDnsId: match.id, dnsSynced: true });
        } else {
          const secondaryAdapter = adaps.find((a) => a.currentPrimaryDns === activeDns);
          set({
            selectedDnsId: 'custom',
            dnsCustomPrimary: activeDns,
            dnsCustomSecondary: secondaryAdapter?.currentSecondaryDns ?? '',
            dnsSynced: true,
          });
        }
      } else {
        set({ dnsSynced: true });
      }
    } catch (err) {
      if (!ipcSyncCoordinator.isCurrentRefreshDnsToken(token)) return;
      console.error('DNS Sync Hatası:', err);
    }
  },
});
