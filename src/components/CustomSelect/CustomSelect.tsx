import { useEffect, useId, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from 'react';
import { Check, ChevronDown } from 'lucide-react';
import styles from './CustomSelect.module.css';

export interface CustomSelectOption<T extends string> {
  value: T;
  label: string;
  description?: string;
  icon?: ReactNode;
  disabled?: boolean;
}

interface CustomSelectProps<T extends string> {
  value: T;
  options: CustomSelectOption<T>[];
  onChange: (value: T) => void;
  ariaLabel: string;
  disabled?: boolean;
  compact?: boolean;
  className?: string;
  placeholder?: string;
}

function findNextEnabledIndex<T extends string>(
  options: CustomSelectOption<T>[],
  startIndex: number,
  step: 1 | -1,
): number {
  const len = options.length;
  if (len === 0) return -1;
  for (let offset = 1; offset <= len; offset += 1) {
    const idx = (startIndex + step * offset + len) % len;
    if (!options[idx].disabled) return idx;
  }
  return -1;
}

function findEdgeEnabledIndex<T extends string>(
  options: CustomSelectOption<T>[],
  fromEnd: boolean,
): number {
  if (options.length === 0) return -1;
  if (!fromEnd) {
    return options.findIndex((option) => !option.disabled);
  }
  for (let idx = options.length - 1; idx >= 0; idx -= 1) {
    if (!options[idx].disabled) return idx;
  }
  return -1;
}

export function CustomSelect<T extends string>({
  value,
  options,
  onChange,
  ariaLabel,
  disabled = false,
  compact = false,
  className,
  placeholder = '—',
}: CustomSelectProps<T>) {
  const [open, setOpen] = useState(false);
  const [highlightedIndex, setHighlightedIndex] = useState(-1);
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const listboxId = useId();

  const selectedIndex = options.findIndex((option) => option.value === value);
  const selected = selectedIndex >= 0 ? options[selectedIndex] : (options[0] ?? null);
  const isDisabled = disabled || options.length === 0;

  useEffect(() => {
    if (isDisabled && open) {
      setOpen(false);
    }
  }, [isDisabled, open]);

  useEffect(() => {
    const close = (event: MouseEvent) => {
      if (!rootRef.current?.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && open) {
        setOpen(false);
        triggerRef.current?.focus();
      }
    };
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', closeOnEscape);
    return () => {
      document.removeEventListener('mousedown', close);
      document.removeEventListener('keydown', closeOnEscape);
    };
  }, [open]);

  const openMenu = (preferEnd = false) => {
    if (isDisabled) return;
    if (selectedIndex >= 0 && !options[selectedIndex].disabled) {
      setHighlightedIndex(selectedIndex);
    } else {
      setHighlightedIndex(findEdgeEnabledIndex(options, preferEnd));
    }
    setOpen(true);
  };

  const selectIndex = (idx: number) => {
    const option = options[idx];
    if (!option || option.disabled) return;
    onChange(option.value);
    setOpen(false);
    triggerRef.current?.focus();
  };

  const handleKeyDown = (event: ReactKeyboardEvent<HTMLButtonElement>) => {
    if (isDisabled) return;

    if (!open) {
      if (event.key === 'ArrowDown' || event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        openMenu(false);
      } else if (event.key === 'ArrowUp') {
        event.preventDefault();
        openMenu(true);
      }
      return;
    }

    switch (event.key) {
      case 'ArrowDown': {
        event.preventDefault();
        const base = highlightedIndex >= 0 ? highlightedIndex : -1;
        setHighlightedIndex(findNextEnabledIndex(options, base, 1));
        break;
      }
      case 'ArrowUp': {
        event.preventDefault();
        const base = highlightedIndex >= 0 ? highlightedIndex : 0;
        setHighlightedIndex(findNextEnabledIndex(options, base, -1));
        break;
      }
      case 'Home': {
        event.preventDefault();
        setHighlightedIndex(findEdgeEnabledIndex(options, false));
        break;
      }
      case 'End': {
        event.preventDefault();
        setHighlightedIndex(findEdgeEnabledIndex(options, true));
        break;
      }
      case 'Enter':
      case ' ': {
        event.preventDefault();
        if (highlightedIndex >= 0) {
          selectIndex(highlightedIndex);
        }
        break;
      }
      case 'Escape': {
        event.preventDefault();
        event.stopPropagation();
        setOpen(false);
        triggerRef.current?.focus();
        break;
      }
      case 'Tab': {
        setOpen(false);
        break;
      }
      default:
        break;
    }
  };

  const activeDescendant =
    open && highlightedIndex >= 0 && options[highlightedIndex]
      ? `${listboxId}-option-${highlightedIndex}`
      : undefined;

  return (
    <div
      className={`${styles.root} ${compact ? styles.compact : ''} ${className ?? ''}`}
      ref={rootRef}
    >
      <button
        ref={triggerRef}
        type="button"
        className={`${styles.trigger} ${open ? styles.open : ''} ${isDisabled ? styles.disabled : ''}`}
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? listboxId : undefined}
        aria-activedescendant={activeDescendant}
        aria-disabled={isDisabled}
        disabled={isDisabled}
        onClick={() => (open ? setOpen(false) : openMenu(false))}
        onKeyDown={handleKeyDown}
      >
        <span className={styles.triggerMain}>
          {selected?.icon && <span className={styles.optionIcon} aria-hidden="true">{selected.icon}</span>}
          <span className={styles.triggerText}>
            <strong>{selected ? selected.label : placeholder}</strong>
            {selected?.description && <small>{selected.description}</small>}
          </span>
        </span>
        <ChevronDown size={compact ? 14 : 17} className={styles.chevron} />
      </button>
      {open && (
        <div
          id={listboxId}
          className={styles.menu}
          role="listbox"
          aria-label={ariaLabel}
        >
          {options.map((option, idx) => (
            <button
              type="button"
              id={`${listboxId}-option-${idx}`}
              role="option"
              aria-selected={option.value === value}
              key={option.value}
              className={`${styles.option} ${option.value === value ? styles.selected : ''} ${highlightedIndex === idx ? styles.highlighted : ''}`}
              disabled={option.disabled}
              onMouseEnter={() => !option.disabled && setHighlightedIndex(idx)}
              onClick={() => selectIndex(idx)}
            >
              <span className={styles.optionMain}>
                {option.icon && <span className={styles.optionIcon} aria-hidden="true">{option.icon}</span>}
                <span className={styles.optionText}>
                  <strong>{option.label}</strong>
                  {option.description && <small>{option.description}</small>}
                </span>
              </span>
              {option.value === value && <Check size={compact ? 13 : 16} />}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
