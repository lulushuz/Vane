import { describe, expect, it } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { translations } from '../utils/translations';

const REPO_ROOT = path.resolve(__dirname, '../..');
const SRC_ROOT = path.resolve(__dirname, '..');
const LIB_RS_PATH = path.join(REPO_ROOT, 'src-tauri/src/lib.rs');
const COMMANDS_DIR_PATH = path.join(REPO_ROOT, 'src-tauri/src/commands');

const PRUNED_DEAD_FILES = [
  'src/App.module.css',
  'src/components/MainToggle/MainToggle.tsx',
  'src/components/MainToggle/MainToggle.module.css',
  'src/components/OptimizationModal/OptimizationModal.tsx',
  'src/components/OptimizationModal/OptimizationModal.module.css',
  'src/components/PresetCard/PresetCard.tsx',
  'src/components/PresetCard/PresetCard.module.css',
  'src/components/advanced/bars/ImportExportBar.tsx',
  'src/components/advanced/ui/CheckboxList.tsx',
  'src/hooks/usePresets.ts',
  'src/store/diagnosticsStore.ts',
  'src/views/CustomPresetView.tsx',
  'src/views/CustomPresetView.module.css',
  'src/views/SafetyProxyView.tsx',
  'src/views/SafetyProxyView.module.css',
  'src/views/TestView.tsx',
  'src/views/TestView.module.css',
];

function walkFiles(dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else {
      out.push(full);
    }
  }
  return out;
}

function collectReachableFiles(): { allProductionFiles: string[]; reachable: Set<string> } {
  const allFiles = walkFiles(SRC_ROOT);
  const fileSet = new Set(allFiles);

  const resolveImport = (fromFile: string, specifier: string): string | null => {
    if (!specifier.startsWith('.')) return null;
    const base = path.resolve(path.dirname(fromFile), specifier);
    const candidates = [
      base,
      `${base}.ts`,
      `${base}.tsx`,
      `${base}.css`,
      path.join(base, 'index.ts'),
      path.join(base, 'index.tsx'),
    ];
    for (const candidate of candidates) {
      if (fileSet.has(candidate)) return candidate;
    }
    return null;
  };

  const reachable = new Set<string>();
  const visit = (file: string) => {
    if (reachable.has(file)) return;
    reachable.add(file);
    const content = fs.readFileSync(file, 'utf8');
    const importRe = /(?:from\s+['"]([^'"]+)['"]|import\s+['"]([^'"]+)['"]|@import\s+['"]([^'"]+)['"])/g;
    let match: RegExpExecArray | null;
    while ((match = importRe.exec(content)) !== null) {
      const specifier = match[1] || match[2] || match[3];
      if (!specifier) continue;
      const target = resolveImport(file, specifier);
      if (target) visit(target);
    }
  };

  visit(path.join(SRC_ROOT, 'main.tsx'));

  const allProductionFiles = allFiles.filter(
    (f) => !f.includes('.test.') && !f.includes(`${path.sep}test${path.sep}`) && !f.endsWith('.d.ts'),
  );
  return { allProductionFiles, reachable };
}

function parseRegisteredIpcCommands(): string[] {
  const libRs = fs.readFileSync(LIB_RS_PATH, 'utf8');
  const match = libRs.match(/tauri::generate_handler!\[([\s\S]*?)\]/);
  if (!match) {
    throw new Error('Could not locate tauri::generate_handler![...] in src-tauri/src/lib.rs');
  }
  return match[1]
    .split('\n')
    .map((line) => line.replace(/\/\/.*/, '').trim().replace(/,$/, ''))
    .filter(Boolean)
    .map((entry) => entry.split('::').pop()!)
    .filter(Boolean);
}

describe('M0.1 — Dead Frontend Code & Minimal Tauri IPC Surface', () => {
  it('keeps zero unreachable production files from src/main.tsx', () => {
    const { allProductionFiles, reachable } = collectReachableFiles();
    const unreachable = allProductionFiles
      .filter((file) => !reachable.has(file))
      .map((file) => path.relative(REPO_ROOT, file).replace(/\\/g, '/'))
      .sort();

    expect(unreachable).toEqual([]);
  });

  it('exposes only Tauri IPC commands referenced by live reachable frontend code', () => {
    const { reachable } = collectReachableFiles();
    const liveSources = [...reachable].map((file) => fs.readFileSync(file, 'utf8'));
    const registeredCommands = parseRegisteredIpcCommands();

    const uninvoked = registeredCommands.filter(
      (cmd) => !liveSources.some((src) => src.includes(`'${cmd}'`) || src.includes(`"${cmd}"`)),
    );

    expect(registeredCommands.length).toBeGreaterThan(0);
    expect(uninvoked).toEqual([]);
  });

  it('keeps pruned dead frontend modules absent', () => {
    const existing = PRUNED_DEAD_FILES.filter((relPath) => fs.existsSync(path.join(REPO_ROOT, relPath)));
    expect(existing).toEqual([]);
  });

  it('registers every #[tauri::command] defined in commands/*.rs inside lib.rs generate_handler!', () => {
    const commandFiles = walkFiles(COMMANDS_DIR_PATH).filter((f) => f.endsWith('.rs'));
    const defined = commandFiles.flatMap((file) => {
      const src = fs.readFileSync(file, 'utf8');
      return [
        ...src.matchAll(/#\[tauri::command\](?:\s*#\[[^\]]+\])*\s*pub\s+(?:async\s+)?fn\s+(\w+)/g),
      ].map((match) => match[1]);
    });
    const registered = new Set(parseRegisteredIpcCommands());
    const unregistered = defined.filter((name) => !registered.has(name)).sort();

    expect(commandFiles.length).toBeGreaterThan(0);
    expect(defined.length).toBeGreaterThan(0);
    expect(unregistered).toEqual([]);
  });

  it('keeps zero unused translation keys in translations.tr and translations.en', () => {
    const { reachable } = collectReachableFiles();
    const translationsPath = path.join(SRC_ROOT, 'utils/translations.ts');
    const liveSources = [...reachable]
      .filter((file) => path.resolve(file) !== translationsPath)
      .map((file) => fs.readFileSync(file, 'utf8'));

    const allKeys = [...new Set([...Object.keys(translations.tr), ...Object.keys(translations.en)])].sort();
    const unused = allKeys.filter((key) => {
      const pattern = new RegExp(`\\bt\\.${key}\\b`);
      return !liveSources.some((src) => pattern.test(src));
    });

    expect(allKeys.length).toBeGreaterThan(0);
    expect(unused).toEqual([]);
  });
});
