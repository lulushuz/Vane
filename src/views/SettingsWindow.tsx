import { useEffect, useMemo, useRef, useState } from 'react';
import { getCurrentWebviewWindow } from '@tauri-apps/api/webviewWindow';
import { LayoutDashboard, Scroll, DatabaseZap, FlaskConical, LifeBuoy, Layers } from 'lucide-react';
import { HomeView } from './HomeView';
import { LogView } from './LogView';
import { AdvancedView } from './AdvancedView';
import { DnsView } from './DnsView';
import { FeedbackView } from './FeedbackView';
import { PatternView } from './PatternView';
import { ConfirmDialog } from '../components/ConfirmDialog/ConfirmDialog';
import { Toast } from '../components/Toast/Toast';
import { useShallow } from 'zustand/react/shallow';
import { useEngineStore } from '../store/engineStore';
import { ipcSyncCoordinator } from '../services/ipcSyncCoordinator';
import { translations } from '../utils/translations';
import styles from './SettingsWindow.module.css';

type SettingsTab = 'general' | 'connection' | 'dns' | 'advanced' | 'pattern' | 'feedback';

export function SettingsWindow() {
  const [activeTab, setActiveTab] = useState<SettingsTab>('general');
  const [visitedTabs, setVisitedTabs] = useState<Set<SettingsTab>>(new Set(['general']));
  const [showCloseConfirm, setShowCloseConfirm] = useState(false);
  const [unsavedNotice, setUnsavedNotice] = useState<string | null>(null);
  const { advancedDirty, language } = useEngineStore(
    useShallow((s) => ({
      advancedDirty: s.advancedDirty,
      language: s.language,
    })),
  );

  const appWindow = useMemo(() => getCurrentWebviewWindow(), []);
  const advancedDirtyRef = useRef(advancedDirty);
  const forceCloseRef = useRef(false);
  advancedDirtyRef.current = advancedDirty;

  useEffect(() => {
    let active = true;
    let unlistenFn: (() => void) | null = null;
    appWindow
      .onCloseRequested((event) => {
        if (advancedDirtyRef.current && !forceCloseRef.current) {
          event.preventDefault();
          setShowCloseConfirm(true);
          return;
        }
        ipcSyncCoordinator.flushPendingSyncs();
      })
      .then((unlisten) => {
        if (!active) {
          unlisten();
        } else {
          unlistenFn = unlisten;
        }
      })
      .catch(() => {});
    return () => {
      active = false;
      if (unlistenFn) unlistenFn();
    };
  }, [appWindow]);

  const closeWindow = async () => {
    if (advancedDirty) {
      setShowCloseConfirm(true);
      return;
    }
    try {
      ipcSyncCoordinator.flushPendingSyncs();
      forceCloseRef.current = true;
      await appWindow.close();
    } catch (err) {
      forceCloseRef.current = false;
      console.error('Failed to close settings window:', err);
    }
  };
  const confirmCloseWindow = async () => {
    setShowCloseConfirm(false);
    try {
      ipcSyncCoordinator.flushPendingSyncs();
      forceCloseRef.current = true;
      await appWindow.close();
    } catch (err) {
      forceCloseRef.current = false;
      console.error('Failed to close settings window:', err);
    }
  };
  const minimizeWindow = () => {
    appWindow.minimize().catch((err) => console.error('Failed to minimize settings window:', err));
  };
  const toggleMaximize = () => {
    appWindow.toggleMaximize().catch((err) => console.error('Failed to maximize settings window:', err));
  };

  const t = translations[language];

  const topTabs = [
    { id: 'general', label: t.general, icon: LayoutDashboard },
    { id: 'dns', label: t.dns, icon: DatabaseZap },
    { id: 'advanced', label: t.advanced, icon: FlaskConical },
    { id: 'pattern', label: t.pattern, icon: Layers },
  ];

  const bottomTabs = [
    { id: 'connection', label: t.logs, icon: Scroll },
    { id: 'feedback', label: t.feedback, icon: LifeBuoy },
  ];

  const handleTabChange = (tabId: SettingsTab) => {
    if (advancedDirty && activeTab === 'advanced' && tabId !== 'advanced') {
      setUnsavedNotice(
        language === 'tr'
          ? 'Kaydedilmemiş Gelişmiş değişiklikleriniz arka planda korunuyor; kaydetmeden pencereyi kapatmayın.'
          : 'Unsaved Advanced changes are kept in the background until saved or discarded.',
      );
    }
    setVisitedTabs((prev) => {
      if (prev.has(tabId)) return prev;
      const next = new Set(prev);
      next.add(tabId);
      return next;
    });
    setActiveTab(tabId);
  };

  return (
    <div className={styles.container}>
      <header className={styles.header}>
        <div
          className={styles.dragRegion}
          data-tauri-drag-region="true"
          onPointerDown={() => {
            appWindow.startDragging().catch(() => {});
          }}
        >
          <span className={styles.windowTitle}>{t.settingsTitle}</span>
        </div>

        <div className={styles.windowControls}>
          <button
            type="button"
            className={styles.controlBtn}
            onClick={minimizeWindow}
            aria-label={t.minimize}
            title={t.minimize}
          >
            <svg width="10" height="1" viewBox="0 0 10 1" aria-hidden="true"><rect width="10" height="1" fill="white" /></svg>
          </button>
          <button
            type="button"
            className={styles.controlBtn}
            onClick={toggleMaximize}
            aria-label={t.maximize}
            title={t.maximize}
          >
            <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true"><rect x="0.5" y="0.5" width="9" height="9" stroke="white" fill="none" /></svg>
          </button>
          <button
            type="button"
            className={`${styles.controlBtn} ${styles.closeBtn}`}
            onClick={() => void closeWindow()}
            aria-label={t.close}
            title={t.close}
          >
            <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true">
              <path d="M1 1L9 9M9 1L1 9" stroke="white" strokeWidth="1.2" />
            </svg>
          </button>
        </div>
      </header>

      <div className={styles.mainLayout}>
        <nav className={styles.sideBar}>
          {/* ─ Üst Grup ─ */}
          {topTabs.map((tab) => {
            const IconComponent = tab.icon;
            const isAdvanced = tab.id === 'advanced';
            return (
              <button
                type="button"
                key={tab.id}
                className={`${styles.navItem} ${activeTab === tab.id ? styles.active : ''}`}
                aria-current={activeTab === tab.id ? 'page' : undefined}
                onClick={() => handleTabChange(tab.id as SettingsTab)}
              >
                <div className={styles.activeIndicator} />
                <div className={styles.navIconWrap}>
                  <IconComponent className={styles.icon} size={22} strokeWidth={1.5} />
                  {isAdvanced && advancedDirty && (
                    <div className={styles.dirtyDot} />
                  )}
                </div>
                <span className={styles.label}>{tab.label}</span>
              </button>
            );
          })}

          {/* Esnek Boşluk */}
          <div className={styles.sidebarSpacer} />

          {/* ─ Alt Grup ─ */}
          {bottomTabs.map((tab) => {
            const IconComponent = tab.icon;
            return (
              <button
                type="button"
                key={tab.id}
                className={`${styles.navItem} ${activeTab === tab.id ? styles.active : ''}`}
                aria-current={activeTab === tab.id ? 'page' : undefined}
                onClick={() => handleTabChange(tab.id as SettingsTab)}
              >
                <div className={styles.activeIndicator} />
                <IconComponent className={styles.icon} size={22} strokeWidth={1.5} />
                <span className={styles.label}>{tab.label}</span>
              </button>
            );
          })}
        </nav>

        <main className={styles.contentWrapper}>
          <div className={styles.viewWrapper}>
            {visitedTabs.has('general') && (
              <div style={{ display: activeTab === 'general' ? 'contents' : 'none' }}>
                <HomeView />
              </div>
            )}
            {visitedTabs.has('connection') && (
              <div style={{ display: activeTab === 'connection' ? 'contents' : 'none' }}>
                <LogView isActive={activeTab === 'connection'} />
              </div>
            )}
            {visitedTabs.has('dns') && (
              <div style={{ display: activeTab === 'dns' ? 'contents' : 'none' }}>
                <DnsView />
              </div>
            )}
            {visitedTabs.has('advanced') && (
              <div style={{ display: activeTab === 'advanced' ? 'contents' : 'none' }}>
                <AdvancedView />
              </div>
            )}
            {visitedTabs.has('pattern') && (
              <div style={{ display: activeTab === 'pattern' ? 'contents' : 'none' }}>
                <PatternView />
              </div>
            )}
            {visitedTabs.has('feedback') && (
              <div style={{ display: activeTab === 'feedback' ? 'contents' : 'none' }}>
                <FeedbackView />
              </div>
            )}
          </div>
        </main>
      </div>

      <ConfirmDialog
        open={showCloseConfirm}
        title={language === 'tr' ? 'Kaydedilmemiş Değişiklikler' : 'Unsaved Changes'}
        message={
          language === 'tr'
            ? 'Gelişmiş sekmesinde kaydedilmemiş değişiklikler var. Pencereyi kapatırsanız bu değişiklikler kaybolacaktır.'
            : 'There are unsaved changes in the Advanced tab. Closing the window will discard them.'
        }
        confirmLabel={language === 'tr' ? 'Kaydetmeden Kapat' : 'Close Without Saving'}
        cancelLabel={language === 'tr' ? 'Geri Dön' : 'Cancel'}
        variant="danger"
        onConfirm={confirmCloseWindow}
        onCancel={() => setShowCloseConfirm(false)}
      />

      <Toast
        floating
        message={unsavedNotice}
        type="warning"
        onDismiss={() => setUnsavedNotice(null)}
      />
    </div>
  );
}