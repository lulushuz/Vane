import { useState, useRef, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { ChevronDown, Shield, Settings } from 'lucide-react';
import styles from '../../../views/AdvancedView.module.css';
import type { Preset } from '../../../types/engine';
import { useEngineStore } from '../../../store/engineStore';
import { translations } from '../../../utils/translations';
import { PresetIcons } from '../presetIcons';

interface PresetDropdownProps {
  activePresetId: string | null;
  presets: Preset[];
  onSelect: (id: string) => void;
}

export function PresetDropdown({ activePresetId, presets, onSelect }: PresetDropdownProps) {
  const language = useEngineStore((s) => s.language);
  const t = translations[language];
  const [isOpen, setIsOpen] = useState(false);
  const dropdownRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);

  const activePreset = presets.find((p) => p.id === activePresetId);
  const ActiveIcon = activePreset
    ? (PresetIcons[activePreset.id] || (activePreset.isCustom ? Settings : Shield))
    : Shield;

  useEffect(() => {
    function handleClickOutside(event: MouseEvent) {
      if (dropdownRef.current && !dropdownRef.current.contains(event.target as Node)) {
        setIsOpen(false);
      }
    }
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape' && isOpen) {
        setIsOpen(false);
        triggerRef.current?.focus();
      }
    }
    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen]);

  const handleSelect = (id: string) => {
    onSelect(id);
    setIsOpen(false);
    triggerRef.current?.focus();
  };

  return (
    <div className={styles.dropdownContainer} ref={dropdownRef} style={{ width: 280, marginTop: 0 }}>
      <button
        ref={triggerRef}
        type="button"
        className={styles.presetDropdownBtn}
        onClick={() => setIsOpen((prev) => !prev)}
        aria-haspopup="listbox"
        aria-expanded={isOpen}
        aria-label={t.selectPresetAriaLabel}
        style={{ padding: '8px 12px' }}
      >
        <div className={styles.presetsBtnContent}>
          <ActiveIcon size={16} className={styles.presetIconActive} />
          <span>
            {activePreset
              ? activePreset.label.length > 25
                ? activePreset.label.slice(0, 25) + '…'
                : activePreset.label
              : 'Select...'}
          </span>
        </div>
        <ChevronDown size={14} className={`${styles.dropdownArrow} ${isOpen ? styles.dropdownArrowOpen : ''}`} />
      </button>

      <AnimatePresence>
        {isOpen && (
          <motion.div
            role="listbox"
            aria-label={t.selectPresetAriaLabel}
            initial={{ opacity: 0, y: -10 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -10 }}
            transition={{ duration: 0.15 }}
            className={styles.dropdownMenu}
          >
            {presets.map((p) => {
              const IconComp = PresetIcons[p.id] || (p.isCustom ? Settings : Shield);
              const selected = activePresetId === p.id;
              return (
                <button
                  type="button"
                  role="option"
                  aria-selected={selected}
                  key={p.id}
                  className={`${styles.dropdownItem} ${selected ? styles.dropdownItemActive : ''}`}
                  onClick={() => handleSelect(p.id)}
                >
                  <IconComp size={15} className={styles.dropdownItemIcon} />
                  <div className={styles.dropdownItemTexts}>
                    <span className={styles.dropdownItemLabel}>
                      {p.label.length > 20 ? p.label.slice(0, 20) + '…' : p.label}
                    </span>
                  </div>
                </button>
              );
            })}
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
