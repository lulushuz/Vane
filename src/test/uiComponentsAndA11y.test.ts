if (typeof window === 'undefined') {
  (globalThis as any).window = globalThis;
}
if (!(globalThis as any).window.__TAURI_INTERNALS__) {
  (globalThis as any).window.__TAURI_INTERNALS__ = {
    invoke: () => Promise.resolve(null),
    plugins: {},
  };
}

import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';

vi.mock('framer-motion', () => ({
  AnimatePresence: ({ children }: { children?: ReactNode }) => createElement('div', null, children),
  motion: new Proxy(
    {},
    {
      get: (_target, tag: string) =>
        ({
          children,
          initial: _i,
          animate: _a,
          exit: _e,
          transition: _t,
          layout: _l,
          variants: _v,
          ...props
        }: { children?: ReactNode; [k: string]: unknown }) =>
          createElement(tag, props, children),
    },
  ),
}));

import { translations } from '../utils/translations';
import { formatSpeed } from '../views/LogView';
import { Toggle } from '../components/Toggle/Toggle';
import { SafetyCard } from '../components/advanced/cards/SafetyCard';
import { EvasionFoolingCard } from '../components/advanced/cards/EvasionFoolingCard';
import { HomeView } from '../views/HomeView';
import { DEFAULT_ADVANCED_CANDIDATE } from '../types/advanced';

const SRC_ROOT = path.resolve(__dirname, '..');

function readSrc(relPath: string): string {
  return fs.readFileSync(path.join(SRC_ROOT, relPath), 'utf8');
}

describe('M5.2 — UI Component Bugs, Accessibility, Exit Animations & i18n Parity', () => {
  it('maintains 100% key parity and non-empty strings across tr and en translations', () => {
    const trKeys = Object.keys(translations.tr).sort();
    const enKeys = Object.keys(translations.en).sort();
    expect(trKeys).toEqual(enKeys);

    for (const key of trKeys) {
      const trVal = (translations.tr as Record<string, string>)[key];
      const enVal = (translations.en as Record<string, string>)[key];
      expect(typeof trVal).toBe('string');
      expect(typeof enVal).toBe('string');
      expect(trVal.trim().length, `empty tr.${key}`).toBeGreaterThan(0);
      expect(enVal.trim().length, `empty en.${key}`).toBeGreaterThan(0);
    }
  });

  it('clamps formatSpeed index safely across edge values', () => {
    expect(formatSpeed(0)).toBe('0 B/s');
    expect(formatSpeed(-10)).toBe('0 B/s');
    expect(formatSpeed(Number.NaN)).toBe('0 B/s');
    expect(formatSpeed(Number.POSITIVE_INFINITY)).toBe('0 B/s');
    expect(formatSpeed(0.5)).toBe('0.5 B/s');
    expect(formatSpeed(1024)).toBe('1 KB/s');
    expect(formatSpeed(1024 ** 4)).toBe('1024 GB/s');
    expect(formatSpeed(1024 ** 5)).not.toContain('undefined');
  });

  it('keeps GeoIP lookup strictly opt-in in HomeView (never invoked automatically inside mount effect)', () => {
    const homeSource = readSrc('views/HomeView.tsx');
    const effectMatch = homeSource.match(/useEffect\(\(\) => \{[\s\S]*?\}, \[\]\);/);
    expect(effectMatch).not.toBeNull();
    expect(effectMatch![0]).not.toContain('get_geoip_data');
    expect(homeSource).toContain('handleFetchGeoIp');

    const html = renderToStaticMarkup(createElement(HomeView));
    expect(html).toMatch(/Not checked|Sorgulanmadı/);
    expect(html).toMatch(/Check IP|IP Sorgula/);
  });

  it('scrolls LogViewer to top keyed on latest head id (BUG-05)', () => {
    const source = readSrc('components/LogViewer/LogViewer.tsx');
    expect(source).toContain('el.scrollTop = 0');
    expect(source).toContain('logs[0]?.id');
    expect(source).not.toContain('el.scrollHeight');
  });

  it('removes stale initialKillSwitch and restartEngineWarning from SafetyCard (BUG-10)', () => {
    const source = readSrc('components/advanced/cards/SafetyCard.tsx');
    expect(source).not.toContain('initialKillSwitch');
    expect(source).not.toContain('restartEngineWarning');

    const html = renderToStaticMarkup(createElement(SafetyCard));
    expect(html).toContain('role="switch"');
    expect(html).toContain('aria-checked=');
  });

  it('fixes EngineHealthBadge deps, mount/request guards, and button semantics (BUG-11, BUG-12)', () => {
    const source = readSrc('components/EngineHealthBadge.tsx');
    expect(source).toContain('bypassMode');
    expect(source).toContain('whitelistKey');
    expect(source).toContain('mountedRef');
    expect(source).toContain('requestIdRef');
    expect(source).toContain('<button');
    expect(source).not.toContain('role="button"');
  });

  it('keeps UpdateBanner and WidgetView Toast inside AnimatePresence with clickable Toast pointer-events', () => {
    const updateBanner = readSrc('components/UpdateBanner.tsx');
    expect(updateBanner.indexOf('<AnimatePresence>')).toBeLessThan(
      updateBanner.indexOf('!dismissed && update'),
    );
    expect(updateBanner).toContain('installingRef');
    expect(updateBanner).toContain('mountedRef');

    const widgetView = readSrc('views/WidgetView.tsx');
    expect(widgetView).toContain('<Toast message={authError}');
    expect(widgetView).not.toMatch(/\{authError\s*&&\s*\(\s*<Toast/);

    const widgetCss = readSrc('views/WidgetView.module.css');
    expect(widgetCss).toMatch(/\.toastContainer\s*>\s*\*\s*\{[^}]*pointer-events:\s*auto/);
  });

  it('enforces accessible keyboard/ARIA controls and removes broken EvasionFoolingCard string replace hack', () => {
    const toggleHtml = renderToStaticMarkup(
      createElement(Toggle, {
        checked: true,
        onChange: () => {},
        ariaLabel: 'Sample switch',
      }),
    );
    expect(toggleHtml).toContain('<button');
    expect(toggleHtml).toContain('role="switch"');
    expect(toggleHtml).toContain('aria-checked="true"');
    expect(toggleHtml).toContain('aria-label="Sample switch"');

    const dnsSource = readSrc('views/DnsView.tsx');
    expect(dnsSource).toContain('<Toggle');
    expect(dnsSource).not.toContain('type="checkbox"');

    const globalsCss = readSrc('styles/globals.css');
    expect(globalsCss).toContain('@keyframes spin');

    const settingsSource = readSrc('views/SettingsWindow.tsx');
    expect(settingsSource).not.toMatch(/<div className=\{styles\.controlBtn\}/);
    expect(settingsSource).toContain('aria-current=');

    const customSelectSource = readSrc('components/CustomSelect/CustomSelect.tsx');
    expect(customSelectSource).toContain('role="listbox"');
    expect(customSelectSource).toContain('role="option"');
    expect(customSelectSource).toContain("event.key === 'Escape'");

    const dropdownSource = readSrc('components/advanced/bars/PresetDropdown.tsx');
    expect(dropdownSource).toContain('<CustomSelect');

    const foolingSource = readSrc('components/advanced/cards/EvasionFoolingCard.tsx');
    expect(foolingSource).not.toContain(".replace('Sends'");
    expect(foolingSource).toContain('<Toggle');

    const foolingHtml = renderToStaticMarkup(
      createElement(EvasionFoolingCard, {
        config: { ...DEFAULT_ADVANCED_CANDIDATE, fooling: ['badseq'] },
        capabilities: null,
        update: () => {},
      }),
    );
    expect(foolingHtml).toContain('role="switch"');
    expect(foolingHtml).toContain('aria-checked="true"');
  });
});
