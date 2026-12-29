import { useEffect } from 'react';
import { getCurrentWindow } from '@tauri-apps/api/window';
import { invoke } from '@tauri-apps/api/core';
import { WidgetView } from './views/WidgetView';
import { SettingsWindow } from './views/SettingsWindow';
import { useEventListeners, classifyLogLevel } from './hooks/useEventListeners';
import { useShallow } from 'zustand/react/shallow';
import { applyRuntimeSnapshot, useEngineStore } from './store/engineStore';
import { ipcSyncCoordinator } from './services/ipcSyncCoordinator';
import type { EngineStatus, LogLine } from './types/engine';
import type { ReplayLogEntry, RuntimeSnapshot } from './types/ipc';
import { formatStructuredLog } from './utils/logFormatter';

/* 
   Resolve the label synchronously at module load time — it is a static
   property on the window object and never changes during the lifetime of the
   WebView. This sidesteps the blank-frame race condition caused by the
   previous useState('') pattern where the first render always returned null. 
*/
const WINDOW_LABEL = getCurrentWindow().label;

export default function App() {
  const { setStatus, refreshPresets, refreshDnsStatus, hydrateLogs, hasHydrated, persistenceError, language } = useEngineStore(
    useShallow((s) => ({
      setStatus: s.setStatus,
      refreshPresets: s.refreshPresets,
      refreshDnsStatus: s.refreshDnsStatus,
      hydrateLogs: s.hydrateLogs,
      hasHydrated: s.hasHydrated,
      persistenceError: s.persistenceError,
      language: s.language,
    })),
  );

  useEffect(() => {
    const bootstrap = async () => {
      if (!hasHydrated || persistenceError) return;
      try {
        const snapshot = await invoke<RuntimeSnapshot>('get_runtime_snapshot');
        if (snapshot && typeof snapshot.stateRevision === 'number') {
          applyRuntimeSnapshot(snapshot);
        } else {
          const currentStatus = await invoke<EngineStatus>('get_engine_status');
          setStatus(currentStatus);
        }
      } catch (e) {
        console.error('Failed to get runtime snapshot:', e);
        try {
          const currentStatus = await invoke<EngineStatus>('get_engine_status');
          setStatus(currentStatus);
        } catch (inner) {
          console.error('Failed to get engine status:', inner);
        }
      }

      await refreshPresets();
      await refreshDnsStatus();

      if (WINDOW_LABEL === 'settings') {
        try {
          const replay = await invoke<ReplayLogEntry[]>('get_recent_logs');
          if (Array.isArray(replay) && replay.length > 0) {
            const currentLang = useEngineStore.getState().language;
            const entries: LogLine[] = replay
              .map((entry) => {
                if (entry.kind === 'raw') {
                  const clean = entry.line.replace(/^\[([^\]]+)]\s*"(.*)"$/, '[$1] $2');
                  return {
                    id: ipcSyncCoordinator.nextLogId(),
                    timestamp: new Date(entry.timestampMs),
                    content: clean,
                    level: classifyLogLevel(clean),
                  };
                }
                const formatted = formatStructuredLog(entry, currentLang);
                return {
                  id: ipcSyncCoordinator.nextLogId(),
                  timestamp: new Date(entry.timestampMs),
                  content: formatted.content,
                  level: formatted.level,
                };
              })
              .reverse();
            hydrateLogs(entries);
          }
        } catch (e) {
          console.error('Failed to replay recent logs:', e);
        }
      }
    };

    bootstrap();
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hasHydrated, persistenceError]);

  // Register global event listeners for this window (only Settings buffers logs).
  useEventListeners(WINDOW_LABEL === 'settings');

  if (!hasHydrated) return null;
  if (persistenceError) {
    return (
      <div style={{ padding: 20, color: '#fff', background: '#15171c', minHeight: '100vh' }}>
        {language === 'tr'
          ? 'Ayarlar güvenli biçimde okunamadı. Vane, kayıtlı ayarlarınızı varsayılanlarla ezmemek için başlatmayı durdurdu.'
          : 'Settings could not be read safely. Vane stopped startup to avoid overwriting your saved settings with defaults.'}
      </div>
    );
  }

  if (WINDOW_LABEL === 'settings') return <SettingsWindow />;
  return <WidgetView />;
}
