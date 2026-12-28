import { Shield, Settings } from 'lucide-react';
import styles from '../../../views/AdvancedView.module.css';
import type { Preset } from '../../../types/engine';
import { useEngineStore } from '../../../store/engineStore';
import { translations } from '../../../utils/translations';
import { CustomSelect, type CustomSelectOption } from '../../CustomSelect/CustomSelect';
import { PresetIcons } from '../presetIcons';

interface PresetDropdownProps {
  activePresetId: string | null;
  presets: Preset[];
  onSelect: (id: string) => void;
}

export function PresetDropdown({ activePresetId, presets, onSelect }: PresetDropdownProps) {
  const language = useEngineStore((s) => s.language);
  const t = translations[language];

  const options: CustomSelectOption<string>[] = presets.map((p) => {
    const IconComp = PresetIcons[p.id] || (p.isCustom ? Settings : Shield);
    return {
      value: p.id,
      label: p.label,
      icon: <IconComp size={15} />,
    };
  });

  return (
    <CustomSelect
      compact
      className={styles.presetSelect}
      value={activePresetId ?? ''}
      options={options}
      ariaLabel={t.selectPresetAriaLabel}
      placeholder={language === 'tr' ? 'Seçin...' : 'Select...'}
      onChange={onSelect}
    />
  );
}
