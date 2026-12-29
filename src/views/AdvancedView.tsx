import { useState, useEffect, useRef } from 'react';
import { useShallow } from 'zustand/react/shallow';
import { motion } from 'framer-motion';
import { invoke } from '@tauri-apps/api/core';
import { save } from '@tauri-apps/plugin-dialog';
import { Trash2, RotateCcw, RefreshCw, HardDriveDownload, HardDriveUpload } from 'lucide-react';
import styles from './AdvancedView.module.css';

import {
  useEngineStore,
  type AdvancedConfigCandidate,
  DEFAULT_ADVANCED_CANDIDATE,
} from '../store/engineStore';
import { parseAdvancedArguments, verifiedAdvancedConfigToCandidate } from '../utils/argsParser';
import { serializeVerifiedAdvancedConfig } from '../utils/advancedSerializer';
import { validateAdvancedCandidate } from '../utils/advancedValidator';
import type { AdvancedCapabilities, VerifiedAdvancedConfig } from '../types/advanced';
import { prepareImportedPreset, resolveSafeCustomPresetId } from '../utils/presetHelpers';
import type { Preset } from '../types/engine';
import { translations } from '../utils/translations';
import { normalizeIpcError } from '../types/ipc';
import { ConfirmDialog } from '../components/ConfirmDialog/ConfirmDialog';
import { Toast } from '../components/Toast/Toast';

import { PresetDropdown } from '../components/advanced/bars/PresetDropdown';
import { UnsavedBanner } from '../components/advanced/bars/UnsavedBanner';
import { DpiDesyncCard } from '../components/advanced/cards/DpiDesyncCard';
import { PacketTrafficCard } from '../components/advanced/cards/PacketTrafficCard';
import { ProtocolPortsCard } from '../components/advanced/cards/ProtocolPortsCard';
import { SafetyCard } from '../components/advanced/cards/SafetyCard';
import { ProxyCard } from '../components/advanced/cards/ProxyCard';
import { EvasionFoolingCard } from '../components/advanced/cards/EvasionFoolingCard';

export function AdvancedView() {
  const {
    status,
    activePresetId,
    presets,
    advancedConfig,
    setActivePreset,
    setAdvancedConfig,
    resetAdvancedConfig,
    setAdvancedDirty,
    upsertPreset,
    deletePreset,
    startEngine,
    stopEngine,
    appendLog,
    language,
  } = useEngineStore(
    useShallow((s) => ({
      status: s.status,
      activePresetId: s.activePresetId,
      presets: s.presets,
      advancedConfig: s.advancedConfig,
      setActivePreset: s.setActivePreset,
      setAdvancedConfig: s.setAdvancedConfig,
      resetAdvancedConfig: s.resetAdvancedConfig,
      setAdvancedDirty: s.setAdvancedDirty,
      upsertPreset: s.upsertPreset,
      deletePreset: s.deletePreset,
      startEngine: s.startEngine,
      stopEngine: s.stopEngine,
      appendLog: s.appendLog,
      language: s.language,
    })),
  );

  const fileInputRef = useRef<HTMLInputElement>(null);
  const t = translations[language];

  const shouldRestartEngine =
    status.variant === 'ready'
    || status.variant === 'running'
    || status.variant === 'starting'
    || status.variant === 'waitingForReadiness';
  const defaultCustomLabel = language === 'tr' ? 'Özel Profilim' : 'My Custom Preset';
  const defaultPresetLabel = language === 'tr' ? 'Varsayılan' : 'Default';
  const [isApplying, setIsApplying] = useState(false);
  const [isDirty, setIsDirty] = useState(false);
  const [isReset, setIsReset] = useState(false);
  const [profileName, setProfileName] = useState(defaultCustomLabel);

  const [snapshot, setSnapshot] = useState<AdvancedConfigCandidate>(advancedConfig);
  const [capabilities, setCapabilities] = useState<AdvancedCapabilities | null>(null);
  const [pendingDeletePreset, setPendingDeletePreset] = useState<Preset | null>(null);
  const [pendingDiscardAction, setPendingDiscardAction] = useState<
    { kind: 'switch'; presetId: string } | { kind: 'import' } | null
  >(null);
  const [toast, setToast] = useState<{ message: string | null; type: 'error' | 'success' | 'warning' }>({
    message: null,
    type: 'error',
  });
  const isDirtyRef = useRef(isDirty);
  const loadedPresetKeyRef = useRef<string | null>(null);
  const languageRef = useRef(language);
  isDirtyRef.current = isDirty;
  languageRef.current = language;

  const activePreset = presets.find((p) => p.id === activePresetId);

  useEffect(() => {
    invoke<AdvancedCapabilities>('get_advanced_capabilities')
      .then(setCapabilities)
      .catch((error) => appendLog(`[ADVANCED] Capability discovery failed: ${error}`, 'error'));
  }, [appendLog]);

  const applyPresetSwitch = async (newId: string) => {
    if (isApplying) return;
    setIsApplying(true);
    try {
      await setActivePreset(newId);
      if (shouldRestartEngine) {
        await stopEngine();
        if (useEngineStore.getState().status.variant === 'error') {
          setToast({
            message: language === 'tr'
              ? 'Motor durdurulamadığı için yeni profil başlatılmadı.'
              : 'Could not stop the engine; the new preset was not started.',
            type: 'error',
          });
          return;
        }
        await startEngine(newId);
      }
    } finally {
      setIsApplying(false);
    }
  };

  const handlePresetSelect = async (newId: string) => {
    if (newId === activePresetId || isApplying) return;
    if (isDirty) {
      setPendingDiscardAction({ kind: 'switch', presetId: newId });
      return;
    }
    await applyPresetSwitch(newId);
  };

  const confirmDiscardAndProceed = async () => {
    const action = pendingDiscardAction;
    setPendingDiscardAction(null);
    if (!action) return;
    setAdvancedConfig(snapshot);
    setIsDirty(false);
    isDirtyRef.current = false;
    setIsReset(false);
    if (action.kind === 'switch') {
      loadedPresetKeyRef.current = null;
      await applyPresetSwitch(action.presetId);
    } else if (action.kind === 'import') {
      fileInputRef.current?.click();
    }
  };

  useEffect(() => {
    setAdvancedDirty(isDirty);
  }, [isDirty, setAdvancedDirty]);

  useEffect(() => {
    return () => { setAdvancedDirty(false); };
  }, [setAdvancedDirty]);

  useEffect(() => {
    if (!activePresetId || !capabilities) return;
    if (isDirtyRef.current) return;
    const preset = presets.find((p) => p.id === activePresetId);
    if (!preset?.args) return;

    const presetKey = `${activePresetId}:${JSON.stringify(preset.args)}`;
    if (loadedPresetKeyRef.current === presetKey) return;

    const parseResult = parseAdvancedArguments(preset.args, capabilities);
    const validation = validateAdvancedCandidate(parseResult.candidate, capabilities);
    if (!validation.valid) {
      appendLog(`[ADVANCED] Preset validation failed: ${validation.errors.map((issue) => issue.message).join('; ')}`, 'error');
      return;
    }
    const candidate = verifiedAdvancedConfigToCandidate(validation.config);
    const invalidArgs = parseResult.diagnostics.map((diagnostic) => diagnostic.argument);
    const isTrNow = languageRef.current === 'tr';
    if (invalidArgs.length > 0) {
      appendLog(
        isTrNow
          ? `[ADVANCED] ${invalidArgs.length} geçersiz veya desteklenmeyen argüman güvenlik için uygulanmadı: ${invalidArgs.join(', ')}`
          : `[ADVANCED] ${invalidArgs.length} invalid or unsupported argument(s) were not applied for safety: ${invalidArgs.join(', ')}`,
        'warn',
      );
    }
    loadedPresetKeyRef.current = presetKey;
    setAdvancedConfig(candidate);
    setSnapshot(candidate);
    setIsDirty(false);
    setProfileName(preset.isCustom ? preset.label : (isTrNow ? 'Özel Profilim' : 'My Custom Preset'));
  }, [activePresetId, presets, setAdvancedConfig, appendLog, capabilities]);

  const update = <K extends keyof AdvancedConfigCandidate>(key: K, value: AdvancedConfigCandidate[K]) => {
    setAdvancedConfig({ [key]: value } as Partial<AdvancedConfigCandidate>);
    if (!isDirty) {
      setIsDirty(true);
      if (!activePreset?.isCustom) setProfileName(defaultCustomLabel);
    }
    setIsReset(false);
  };

  const handleReset = () => {
    resetAdvancedConfig();
    setIsDirty(true);
    setIsReset(true);
    setProfileName(activePreset?.isCustom ? activePreset.label : defaultPresetLabel);
  };

  const handleCancel = () => {
    setAdvancedConfig(snapshot);
    setIsDirty(false);
    setIsReset(false);
  };

  const validateCurrentConfig = (): VerifiedAdvancedConfig => {
    if (!capabilities) throw new Error('Advanced capabilities are not available');
    const result = validateAdvancedCandidate(advancedConfig, capabilities);
    if (!result.valid) throw new Error(result.errors.map((issue) => issue.message).join('; '));
    return result.config;
  };

  const buildPreset = (name: string): Preset => {
    const trimmed = name.trim();
    const id = activePreset?.isCustom && trimmed === activePreset.label
      ? activePreset.id
      : resolveSafeCustomPresetId(trimmed, presets);
    return {
      id,
      label: trimmed,
      description: 'Custom configuration created from the Advanced tab.',
      icon: 'settings',
      args: serializeVerifiedAdvancedConfig(validateCurrentConfig()),
      isCustom: true,
      priority: 10,
      category: 'custom',
    };
  };

  const handleSave = async () => {
    if (!profileName.trim()) return;
    setIsApplying(true);
    try {
      if (isReset && !activePreset?.isCustom) {
        loadedPresetKeyRef.current = null;
        setIsDirty(false);
        isDirtyRef.current = false;
        setIsReset(false);
        setSnapshot(DEFAULT_ADVANCED_CANDIDATE);
        await setActivePreset('default');
        if (shouldRestartEngine) {
          await stopEngine();
          if (useEngineStore.getState().status.variant !== 'error') {
            await startEngine('default');
          }
        }
        appendLog(language === 'tr'
          ? '[ADVANCED] Varsayılan profil geri yüklendi.'
          : '[ADVANCED] Default profile restored.', 'info');
        setToast({
          message: language === 'tr' ? 'Varsayılan profil geri yüklendi.' : 'Default profile restored.',
          type: 'success',
        });
        return;
      }

      const newPreset = isReset && activePreset?.isCustom
        ? {
            ...activePreset,
            args: serializeVerifiedAdvancedConfig(validateCurrentConfig()),
          }
        : buildPreset(profileName.trim());
      await invoke('save_custom_preset', { preset: newPreset });
      loadedPresetKeyRef.current = `${newPreset.id}:${JSON.stringify(newPreset.args)}`;
      upsertPreset(newPreset);
      await setActivePreset(newPreset.id);
      setSnapshot(advancedConfig);
      setIsDirty(false);
      setIsReset(false);
      if (shouldRestartEngine) {
        await stopEngine();
        if (useEngineStore.getState().status.variant !== 'error') {
          await startEngine(newPreset.id);
        }
      }
      appendLog(language === 'tr'
        ? `[ADVANCED] “${newPreset.label}” profili doğrulandı, atomik olarak kaydedildi ve seçildi.`
        : `[ADVANCED] Profile “${newPreset.label}” was validated, saved atomically, and selected.`, 'info');
      setToast({
        message: language === 'tr'
          ? `“${newPreset.label}” kaydedildi.`
          : `Saved “${newPreset.label}”.`,
        type: 'success',
      });
    } catch (e) {
      console.error('Save error:', e);
      const errMsg = normalizeIpcError(e).message;
      appendLog(language === 'tr'
        ? `[ERROR] Gelişmiş ayarlar doğrulanamadı ve motora gönderilmedi: ${errMsg}`
        : `[ERROR] Advanced settings failed validation and were not sent to the engine: ${errMsg}`, 'error');
      setToast({
        message: language === 'tr'
          ? `Ayarlar kaydedilemedi: ${errMsg}`
          : `Could not save settings: ${errMsg}`,
        type: 'error',
      });
    } finally {
      setIsApplying(false);
    }
  };

  const handleDelete = () => {
    if (!activePresetId || !activePreset?.isCustom) return;
    setPendingDeletePreset(activePreset);
  };

  const confirmDelete = async () => {
    const target = pendingDeletePreset;
    setPendingDeletePreset(null);
    if (!target) return;
    setIsApplying(true);
    try {
      await deletePreset(target.id);
      setIsDirty(false);
      setIsReset(false);
    } catch (err) {
      console.error('Delete error:', err);
      const errMsg = normalizeIpcError(err).message;
      setToast({
        message: language === 'tr' ? `Profil silinemedi: ${errMsg}` : `Failed to delete preset: ${errMsg}`,
        type: 'error',
      });
    } finally {
      setIsApplying(false);
    }
  };

  const handleExport = async () => {
    const exportLabel = activePreset?.isCustom
      ? profileName.trim()
      : (activePreset?.label || profileName.trim());
    if (!exportLabel) return;
    try {
      const preset = buildPreset(exportLabel);
      const jsonStr = JSON.stringify(preset, null, 2);
      const filePath = await save({
        filters: [{
          name: 'Vane Preset',
          extensions: ['vane'],
        }],
        defaultPath: `${preset.id}.vane`,
      });

      if (filePath) {
        let finalPath = filePath;
        if (!finalPath.toLowerCase().endsWith('.vane')) {
          finalPath = `${finalPath}.vane`;
        }
        await invoke('export_preset', { filePath: finalPath, content: jsonStr });
        setToast({
          message: language === 'tr'
            ? `“${preset.label}” dışa aktarıldı.`
            : `Exported “${preset.label}”.`,
          type: 'success',
        });
      }
    } catch (e) {
      const errMsg = normalizeIpcError(e).message;
      appendLog(`Export error: ${errMsg}`, 'error');
      setToast({
        message: language === 'tr'
          ? `Dışa aktarma başarısız: ${errMsg}`
          : `Export failed: ${errMsg}`,
        type: 'error',
      });
      console.error('Export error:', e);
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || isApplying) return;

    const reader = new FileReader();
    reader.onerror = () => {
      const failReadMsg = language === 'tr'
        ? 'Dosya okunurken bir hata oluştu.'
        : 'An error occurred while reading the file.';
      appendLog(`[ERROR] ${failReadMsg}`, 'error');
      setToast({ message: failReadMsg, type: 'error' });
    };
    reader.onload = async (event) => {
      setIsApplying(true);
      try {
        if (!capabilities) throw new Error('Advanced capabilities are not available');
        const rawJson = JSON.parse(event.target?.result as string);
        const prepared = prepareImportedPreset(rawJson, capabilities, presets, language);
        if (!prepared.ok) {
          const invalidMsg = language === 'tr'
            ? `Geçersiz veya güvenli olmayan profil: ${prepared.error}`
            : `Invalid or unsafe preset: ${prepared.error}`;
          appendLog(`[ERROR] ${invalidMsg}`, 'error');
          setToast({ message: invalidMsg, type: 'error' });
          return;
        }

        if (prepared.invalidArgs.length > 0) {
          appendLog(
            language === 'tr'
              ? `[ADVANCED] İçe aktarılan profildeki ${prepared.invalidArgs.length} geçersiz veya desteklenmeyen argüman uygulanmadı: ${prepared.invalidArgs.join(', ')}`
              : `[ADVANCED] ${prepared.invalidArgs.length} invalid or unsupported argument(s) in the imported preset were not applied: ${prepared.invalidArgs.join(', ')}`,
            'warn',
          );
        }

        // Persist sanitized canonical args FIRST; mutate UI state only after backend succeeds.
        await invoke('save_custom_preset', { preset: prepared.preset });
        loadedPresetKeyRef.current = `${prepared.preset.id}:${JSON.stringify(prepared.preset.args)}`;
        setAdvancedConfig(prepared.candidate);
        setProfileName(prepared.preset.label);
        upsertPreset(prepared.preset);
        await setActivePreset(prepared.preset.id);
        setSnapshot(prepared.candidate);
        setIsDirty(false);
        setIsReset(false);
        setToast({
          message: language === 'tr'
            ? `“${prepared.preset.label}” profili doğrulandı ve içe aktarıldı.`
            : `Preset “${prepared.preset.label}” validated and imported.`,
          type: 'success',
        });

        if (shouldRestartEngine) {
          await stopEngine();
          if (useEngineStore.getState().status.variant !== 'error') {
            await startEngine(prepared.preset.id);
          }
        }
      } catch (err) {
        console.error('Import error:', err);
        const failReadMsg = language === 'tr'
          ? 'Dosya okunamadı. Lütfen geçerli bir .vane veya JSON profili seçin.'
          : 'Failed to read the file. Please select a valid .vane or JSON preset.';
        appendLog(`[ERROR] ${failReadMsg}`, 'error');
        setToast({ message: failReadMsg, type: 'error' });
      } finally {
        setIsApplying(false);
      }
    };
    reader.readAsText(file);
  };

  const c = advancedConfig;

  return (
    <motion.div
      initial={{ opacity: 0, scale: 0.98 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ duration: 0.2, ease: 'easeOut' }}
      className={styles.view}
    >
      <div className={styles.headerRow}>
        <div className={styles.titleArea}>
          <h2 className={styles.title}>{t.advancedTitle}</h2>
        </div>
        <div className={styles.headerControls}>
          <div className={styles.leftActions}>
            <button
              type="button"
              className={styles.actionBtn}
              disabled={!capabilities || isApplying}
              onClick={() => {
                if (isDirty) {
                  setPendingDiscardAction({ kind: 'import' });
                } else {
                  fileInputRef.current?.click();
                }
              }}
              title={language === 'tr' ? 'Profil İçe Aktar' : 'Import Profile'}
            >
              <HardDriveUpload size={16} />
              <span>{language === 'tr' ? 'İçe Aktar' : 'Import'}</span>
            </button>

            <button
              type="button"
              className={styles.actionBtn}
              onClick={handleExport}
              disabled={!profileName.trim() || !capabilities}
              title={language === 'tr' ? 'Profili Dışa Aktar' : 'Export Profile'}
            >
              <HardDriveDownload size={16} />
              <span>{language === 'tr' ? 'Dışa Aktar' : 'Export'}</span>
            </button>
          </div>

          <input
            type="file"
            accept=".vane,.json"
            ref={fileInputRef}
            style={{ display: 'none' }}
            onChange={(e) => {
              handleFileChange(e);
              if (fileInputRef.current) fileInputRef.current.value = '';
            }}
          />

          <div className={styles.rightActions}>
            {isApplying && <RefreshCw size={18} className={styles.spin} color="var(--color-accent)" />}
            <PresetDropdown activePresetId={activePresetId} presets={presets} onSelect={handlePresetSelect} />
            {activePreset?.isCustom && activePreset.id !== 'default' && !isDirty && (
              <button
                type="button"
                className={`${styles.actionBtn} ${styles.danger}`}
                onClick={handleDelete}
                title={language === 'tr' ? 'Bu profili sil' : 'Delete this profile'}
              >
                <Trash2 size={16} />
              </button>
            )}
            <button type="button" className={styles.actionBtn} onClick={handleReset} title={t.resetDefault}>
              <RotateCcw size={16} />
            </button>
          </div>
        </div>
      </div>

      <div className={styles.groups}>
        <DpiDesyncCard config={c} capabilities={capabilities} update={update} />
        <PacketTrafficCard config={c} capabilities={capabilities} update={update} />
        <ProtocolPortsCard config={c} capabilities={capabilities} update={update} />
        <EvasionFoolingCard config={c} capabilities={capabilities} update={update} />
        <SafetyCard />
        <ProxyCard />
      </div>

      <UnsavedBanner
        isDirty={isDirty}
        isReset={isReset}
        isApplying={isApplying || !capabilities}
        profileName={profileName}
        setProfileName={setProfileName}
        onCancel={handleCancel}
        onSave={handleSave}
      />

      <ConfirmDialog
        open={pendingDeletePreset !== null}
        title={language === 'tr' ? 'Profili Sil' : 'Delete Preset'}
        message={
          pendingDeletePreset
            ? (language === 'tr'
              ? `'${pendingDeletePreset.label}' profilini silmek istediğinize emin misiniz?`
              : `Are you sure you want to delete the profile '${pendingDeletePreset.label}'?`)
            : ''
        }
        confirmLabel={language === 'tr' ? 'Sil' : 'Delete'}
        cancelLabel={language === 'tr' ? 'İptal' : 'Cancel'}
        variant="danger"
        onConfirm={confirmDelete}
        onCancel={() => setPendingDeletePreset(null)}
      />

      <ConfirmDialog
        open={pendingDiscardAction !== null}
        title={language === 'tr' ? 'Kaydedilmemiş Değişiklikler' : 'Unsaved Changes'}
        message={
          language === 'tr'
            ? 'Kaydedilmemiş değişiklikleriniz var. Devam ederseniz bu değişiklikler kaybolacaktır.'
            : 'You have unsaved changes. Continuing will discard them.'
        }
        confirmLabel={language === 'tr' ? 'Vazgeç ve Devam Et' : 'Discard & Continue'}
        cancelLabel={language === 'tr' ? 'İptal' : 'Cancel'}
        variant="danger"
        onConfirm={() => void confirmDiscardAndProceed()}
        onCancel={() => setPendingDiscardAction(null)}
      />

      <Toast
        floating
        message={toast.message}
        type={toast.type}
        onDismiss={() => setToast((prev) => ({ ...prev, message: null }))}
      />
    </motion.div>
  );
}
