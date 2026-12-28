import { useEffect } from 'react';
import { listen } from '@tauri-apps/api/event';
import { useShallow } from 'zustand/react/shallow';
import {
  applyExternalLanguage,
  applyRuntimeSnapshot,
  useEngineStore,
} from '../store/engineStore';
import type { EngineStatus } from '../types/engine';
import {
  DNS_WATCHDOG_ROLLBACK_CODE,
  IPC_EVENTS,
  type RuntimeSnapshot,
  type StructuredLogEvent,
} from '../types/ipc';
import { formatStructuredLog } from '../utils/logFormatter';

/*
   Central hook that registers all Tauri backend event listeners.
   Each window (Widget + Settings) sets up its own listener instance.
   Widget passes subscribeLogs=false so it does not buffer 500 unused log lines.
*/
export function useEventListeners(subscribeLogs = true): void {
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

    if (subscribeLogs) {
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
    }

    // Engine lifecycle changes (stopped / starting / running / error)
    register<EngineStatus>(IPC_EVENTS.ENGINE_STATUS, (status) => {
      setStatus(status);
    });

    // Single authoritative runtime state projection from Rust RuntimeCoordinator
    register<RuntimeSnapshot>(IPC_EVENTS.RUNTIME_STATE_CHANGED, (snapshot) => {
      applyRuntimeSnapshot(snapshot);
    });

    // Emitted by apply_dns_settings, start_engine_with_dns_guard, stop_doh_forwarder
    register<void>(IPC_EVENTS.DNS_STATUS_CHANGED, () => {
      refreshDnsStatus();
    });

    // Emitted when DNS Guard auto-applies Cloudflare on engine start or watchdog rolls back
    register<string>(IPC_EVENTS.DNS_AUTO_APPLIED, (message) => {
      if (message === DNS_WATCHDOG_ROLLBACK_CODE) {
        // Watchdog already emits DNS_WATCHDOG_ROLLBACK_COMPLETED via LOG_STRUCTURED.
        return;
      }
      if (subscribeLogs) {
        appendLog(`[DNS] ${message}`, 'warn');
      }
    });

    // WM_DEVICECHANGE fired by network/watcher.rs on adapter changes
    register<void>(IPC_EVENTS.NETWORK_CHANGED, () => {
      if (subscribeLogs) {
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
      }
      refreshDnsStatus();
    });

    // Keeps UI-only language preference in sync across windows without ping-pong writes
    register<'tr' | 'en'>(IPC_EVENTS.SYNC_LANGUAGE, (lang) => {
      applyExternalLanguage(lang);
    });

    register<void>(IPC_EVENTS.PRESETS_CHANGED, () => {
      void refreshPresets();
    });

    register<string>(IPC_EVENTS.REMOTE_PRESETS_UPDATED, () => {
      void refreshPresets();
    });

    return () => {
      isMounted = false;
      cleanupFns.forEach((fn) => fn());
    };
  }, [appendLog, appendLogs, setStatus, refreshDnsStatus, refreshPresets, subscribeLogs]);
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
