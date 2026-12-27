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

vi.mock('framer-motion', () => ({
  motion: new Proxy(
    {},
    {
      get: (_target, tag: string) =>
        ({ children, initial: _i, animate: _a, transition: _t, ...props }: { children?: ReactNode; [k: string]: unknown }) =>
          createElement(tag, props, children),
    },
  ),
}));

import {
  HomeView,
  canManageAutostartFor,
  shouldShowAutostartAdminWarning,
} from '../views/HomeView';

describe('M1.3 — HomeView Autostart Initialization & Privilege Gating', () => {
  it('locks autostart until system OS resolves and enforces elevation only on Windows', () => {
    expect(canManageAutostartFor('', false)).toBe(false);
    expect(canManageAutostartFor('', true)).toBe(false);
    expect(canManageAutostartFor('windows', false)).toBe(false);
    expect(canManageAutostartFor('windows', true)).toBe(true);
    expect(canManageAutostartFor('linux', false)).toBe(true);
    expect(canManageAutostartFor('linux', true)).toBe(true);
  });

  it('shows admin warning only for non-elevated Windows after OS resolution', () => {
    expect(shouldShowAutostartAdminWarning('', false)).toBe(false);
    expect(shouldShowAutostartAdminWarning('linux', false)).toBe(false);
    expect(shouldShowAutostartAdminWarning('windows', true)).toBe(false);
    expect(shouldShowAutostartAdminWarning('windows', false)).toBe(true);
  });

  it('renders autostart button disabled on initial paint before get_system_info resolves', () => {
    const html = renderToStaticMarkup(createElement(HomeView));
    expect(html).toContain('disabled=""');
    expect(html).not.toContain('Requires administrator privileges');
    expect(html).not.toContain('Yönetici yetkileri gerektirir');
  });
});
