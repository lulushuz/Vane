if (typeof window === 'undefined') {
  (globalThis as any).window = globalThis;
}
if (!(globalThis as any).window.__TAURI_INTERNALS__) {
  (globalThis as any).window.__TAURI_INTERNALS__ = {
    invoke: () => Promise.resolve(null),
    plugins: {},
  };
}

import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { CustomSelect } from '../components/CustomSelect/CustomSelect';

const SRC_ROOT = path.resolve(__dirname, '..');

function walkFiles(dir: string, predicate: (file: string) => boolean, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, predicate, out);
    } else if (predicate(full)) {
      out.push(full);
    }
  }
  return out;
}

describe('M5.1 — Unified Dark Palette, PatternView Tokens & CustomSelect Migration', () => {
  it('defines every var(--*) token referenced across src CSS and TSX files', () => {
    const tokensCss = fs.readFileSync(path.join(SRC_ROOT, 'styles/tokens.css'), 'utf8');
    const defined = new Set<string>();
    for (const match of tokensCss.matchAll(/(--[a-zA-Z0-9-]+)\s*:/g)) {
      defined.add(match[1]);
    }
    expect(defined.size).toBeGreaterThan(0);

    const files = walkFiles(
      SRC_ROOT,
      (file) =>
        (file.endsWith('.css') || file.endsWith('.tsx')) &&
        !file.includes(`${path.sep}test${path.sep}`) &&
        !file.includes('.test.'),
    );
    const undefinedRefs: string[] = [];
    for (const file of files) {
      const content = fs.readFileSync(file, 'utf8');
      for (const match of content.matchAll(/var\(\s*(--[a-zA-Z0-9-]+)\s*(?:,|\))/g)) {
        if (!defined.has(match[1])) {
          undefinedRefs.push(`${path.relative(SRC_ROOT, file)}: ${match[1]}`);
        }
      }
    }

    expect(undefinedRefs).toEqual([]);
  });

  it('contains zero external URLs or font imports in src CSS files', () => {
    const cssFiles = walkFiles(SRC_ROOT, (file) => file.endsWith('.css'));
    const hits: string[] = [];
    for (const file of cssFiles) {
      const content = fs.readFileSync(file, 'utf8');
      if (/https?:\/\/|fonts\.googleapis\.com/i.test(content)) {
        hits.push(path.relative(SRC_ROOT, file));
      }
    }
    expect(hits).toEqual([]);
  });

  it('removes all native <select> elements from live views and components', () => {
    const liveTsxFiles = [
      ...walkFiles(path.join(SRC_ROOT, 'views'), (file) => file.endsWith('.tsx')),
      ...walkFiles(path.join(SRC_ROOT, 'components'), (file) => file.endsWith('.tsx')),
    ];
    const hits: string[] = [];
    for (const file of liveTsxFiles) {
      const content = fs.readFileSync(file, 'utf8');
      if (/<select\b/.test(content)) {
        hits.push(path.relative(SRC_ROOT, file));
      }
    }
    expect(hits).toEqual([]);
  });

  it('removes legacy purple and clashing palette literals from tokens.css and PatternView.module.css', () => {
    const forbidden = ['#8B5CF6', '#8b5cf6', '#a78bfa', '#18182a', '#1a1a28', '#55556a'];
    const tokensCss = fs.readFileSync(path.join(SRC_ROOT, 'styles/tokens.css'), 'utf8');
    const patternCss = fs.readFileSync(path.join(SRC_ROOT, 'views/PatternView.module.css'), 'utf8');

    for (const hex of forbidden) {
      expect(tokensCss).not.toContain(hex);
      expect(patternCss).not.toContain(hex);
    }
    // Dead PatternView banner/select rules should be pruned
    expect(patternCss).not.toContain('.actionBanner');
    expect(patternCss).not.toContain('.toastWrapper');
    expect(patternCss).not.toMatch(/^\.select\s*\{/m);

    // AdvancedView cards must allow CustomSelect dropdowns to overflow visibly
    const advancedCss = fs.readFileSync(path.join(SRC_ROOT, 'views/AdvancedView.module.css'), 'utf8');
    const cardMatch = advancedCss.match(/\.card\s*\{[^}]*\}/);
    expect(cardMatch).not.toBeNull();
    expect(cardMatch![0]).toContain('overflow: visible');
  });

  it('renders CustomSelect safely with empty options, disabled, and compact modes', () => {
    const emptyHtml = renderToStaticMarkup(
      createElement(CustomSelect<string>, {
        value: '',
        options: [],
        ariaLabel: 'Empty select',
        onChange: () => {},
      }),
    );
    expect(emptyHtml).toContain('—');
    expect(emptyHtml).toContain('disabled=""');

    const compactDisabledHtml = renderToStaticMarkup(
      createElement(CustomSelect<string>, {
        value: 'fake',
        options: [{ value: 'fake', label: 'Fake' }],
        ariaLabel: 'Strategy',
        disabled: true,
        compact: true,
        onChange: () => {},
      }),
    );
    expect(compactDisabledHtml).toContain('Fake');
    expect(compactDisabledHtml).toContain('disabled=""');
    expect(compactDisabledHtml).toContain('aria-disabled="true"');
  });
});
