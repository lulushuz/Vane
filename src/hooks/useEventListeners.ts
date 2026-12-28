import { useEffect } from 'react';
import { listen } from '@tauri-apps/api/event';
import { useShallow } from 'zustand/react/shallow';
import { applyExternalStoreSync, useEngineStore } from '../store/engineStore';
import type { EngineStatus } from '../types/engine';
import {
  DNS_WATCHDOG_ROLLBACK_CODE,
  IPC_EVENTS,
  type BypassConfigStatus,
  type DnsConfigStatus,
  type StructuredLogEvent,
  type SyncDnsProviderPayload,
} from '../types/ipc';
import { formatStructuredLog } from '../utils/logFormatter';
import { MonotonicRevisionGate } from '../store/revisionGate';

const bypassRevisionGate = new MonotonicRevisionGate();
const dnsRevisionGate = new MonotonicRevisionGate();

/* 
   Central hook that registers all Tauri backend event listeners.
   Each window (Widget + Settings) sets up its own listener instance.
   The cleanup function unregisters all listeners on unmount to prevent leaks. 
*/
export function useEventListeners(): void {
  const { appendLog, appendLogs, setStatus, refreshDnsStatus, refreshPresets } = useEngineStore(
    useShallow((s) => ({
      appendLog: s.appendLog,
      appendLogs: s.appendLogs,
      setStatus: s.setStatus,
      refreshDnsStatus: s.refreshDnsStatus,
      refreshPresets: s.refreshPresets,
    })),
  );

  useEffect(() => {
    let isMounted = true;
    const cleanupFns: Array<() => void> = [];

    const register = async <T>(
      event: string,
      handler: (payload: T) => void,
    ) => {
      const unlisten = await listen<T>(event, (e) => handler(e.payload));
      if (!isMounted) {
        unlisten();
      } else {
        cleanupFns.push(unlisten);
      }
    };

    // Raw engine stdout/stderr lines forwarded from the backend in batches
    register<string[]>(IPC_EVENTS.LOG_BATCH, (lines) => {
      if (lines.length === 0) return;
      const entries = lines.map((line) => {
        const clean = line.replace(/^\[([^\]]+)]\s*"(.*)"$/, '[$1] $2');
        return {
          content: clean,
          level: classifyLogLevel(clean),
        };
      });
      appendLogs(entries);
    });

    // Structured runtime events localized strictly from stable backend codes
    register<StructuredLogEvent>(IPC_EVENTS.LOG_STRUCTURED, (event) => {
      const language = useEngineStore.getState().language;
      const formatted = formatStructuredLog(event, language);
      appendLog(formatted.content, formatted.level);
    });

    // Engine lifecycle changes (stopped / starting / running / error)
    register<EngineStatus>(IPC_EVENTS.ENGINE_STATUS, (status) => {
      setStatus(status);
    });

    // Emitted by apply_dns_settings, reset_dns_settings, start_engine_with_dns_guard
    register<void>(IPC_EVENTS.DNS_STATUS_CHANGED, () => {
      refreshDnsStatus();
    });

    // Emitted when DNS Guard auto-applies Cloudflare on engine start or watchdog rolls back
    register<string>(IPC_EVENTS.DNS_AUTO_APPLIED, (message) => {
      if (message === DNS_WATCHDOG_ROLLBACK_CODE) {
        // Watchdog already emits DNS_WATCHDOG_ROLLBACK_COMPLETED via LOG_STRUCTURED.
        return;
      }
      appendLog(`[DNS] ${message}`, 'warn');
    });

    // WM_DEVICECHANGE fired by network/watcher.rs on adapter changes
    register<void>(IPC_EVENTS.NETWORK_CHANGED, () => {
      const language = useEngineStore.getState().language;
      const formatted = formatStructuredLog(
        {
          code: 'NETWORK_CHANGED',
          category: 'SYSTEM',
          level: 'warn',
          timestampMs: Date.now(),
          params: {},
        },
        language,
      );
      appendLog(formatted.content, formatted.level);
      refreshDnsStatus();
    });

    // Keeps activePresetId in sync across the Widget and Settings windows
    register<string>(IPC_EVENTS.SYNC_ACTIVE_PRESET, (presetId) => {
      applyExternalStoreSync({ activePresetId: presetId });
    });

    // Keeps language in sync across windows
    register<'tr' | 'en'>(IPC_EVENTS.SYNC_LANGUAGE, (lang) => {
      applyExternalStoreSync({ language: lang });
    });

    // Keeps Kill Switch, SOCKS5 proxy, Watchdog, and health check targets in sync across windows
    register<boolean>(IPC_EVENTS.SYNC_KILL_SWITCH, (killSwitch) => {
      applyExternalStoreSync({ killSwitch });
    });

    register<string>(IPC_EVENTS.SYNC_PROXY_SOCKS5, (proxySocks5) => {
      applyExternalStoreSync({ proxySocks5 });
    });

    register<boolean>(IPC_EVENTS.SYNC_WATCHDOG, (watchdog) => {
      applyExternalStoreSync({ watchdog });
    });

    register<string[]>(IPC_EVENTS.SYNC_HEALTH_CHECK_TARGETS, (healthCheckTargets) => {
      applyExternalStoreSync({ healthCheckTargets });
    });

    // Keep persisted settings identical in both the widget and settings windows.
    register<BypassConfigStatus>(IPC_EVENTS.BYPASS_CONFIG_SYNCED, (config) => {
      if (config.stage === 'superseded' || config.superseded) return;
      if (!bypassRevisionGate.accept(config.configRevision)) return;
      const activeList = config.mode === 'whitelist'
        ? config.whitelistDomains
        : config.mode === 'blacklist'
          ? config.blacklistDomains
          : [];
      applyExternalStoreSync({
        bypassMode: config.mode,
        whitelistDomains: config.whitelistDomains,
        blacklistDomains: config.blacklistDomains,
        domainList: activeList.join('\n'),
        activePresetId: config.activePresetId || useEngineStore.getState().activePresetId,
      });
    });

    // Keeps DNS forwarder state in sync across windows
    register<boolean>(IPC_EVENTS.SYNC_DNS_FORWARDER_ENABLED, (enabled) => {
      applyExternalStoreSync({ dnsForwarderEnabled: enabled });
    });

    register<SyncDnsProviderPayload>(IPC_EVENTS.SYNC_DNS_PROVIDER, (payload) => {
      applyExternalStoreSync({
        selectedDnsId: payload.selectedDnsId,
        dnsCustomPrimary: payload.dnsCustomPrimary,
        dnsCustomSecondary: payload.dnsCustomSecondary,
      });
    });

    register<void>(IPC_EVENTS.PRESETS_CHANGED, () => {
      void refreshPresets();
    });

    register<string>(IPC_EVENTS.REMOTE_PRESETS_UPDATED, () => {
      void refreshPresets();
    });

    register<DnsConfigStatus>(IPC_EVENTS.DNS_CONFIG_SYNCED, (config) => {
      if (config.stage === 'superseded' || config.superseded) return;
      if (!dnsRevisionGate.accept(config.configRevision)) return;
      applyExternalStoreSync({
        dnsProtocol: config.protocol,
        dnsAdBlock: config.adblock,
        dnsCache: config.cache,
        proxySocks5: config.socks5Proxy,
        dnsForwarderEnabled: config.forwarderActive,
      });
    });

    return () => {
      isMounted = false;
      cleanupFns.forEach((fn) => fn());
    };
  // Zustand action references are stable — safe to list as deps.
  // Note: startEngine is intentionally excluded; it is never used inside this hook.
  }, [appendLog, appendLogs, setStatus, refreshDnsStatus, refreshPresets]);
}

// Infers a log level from raw log line content.
export function classifyLogLevel(content: string): 'info' | 'warn' | 'error' {
  if (/^\[(HATA|ERROR)\]/i.test(content)) return 'error';
  if (/^\[(UYARI|WARN|WARNING)\]/i.test(content)) return 'warn';

  const normalized = content
    .toLowerCase()
    .replace(/\bnoerror\b/g, '')
    .replace(/\b0\s+errors?\b/g, '');

  if (/\b(error|failed|fatal|panic|hata|başarısız)\b/i.test(normalized)) return 'error';
  if (/\b(warn|warning|stderr|uyarı|could not|çözemedi|timed out)\b/i.test(normalized)) return 'warn';
  return 'info';
}
