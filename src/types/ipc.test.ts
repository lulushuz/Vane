import * as fs from 'node:fs';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  BYPASS_APPLY_STAGES,
  DNS_APPLY_STAGES,
  DNS_FORWARDER_STATES,
  DNS_WATCHDOG_ROLLBACK_CODE,
  IPC_EVENTS,
  LOG_CATEGORIES,
  STRUCTURED_LOG_CODES,
  normalizeIpcError,
} from './ipc';
import { formatStructuredLog } from '../utils/logFormatter';

const REPO_ROOT = path.resolve(__dirname, '../..');

function extractSnakeCaseEnumVariants(filePath: string, enumName: string): string[] {
  const src = fs.readFileSync(path.join(REPO_ROOT, filePath), 'utf8');
  const match = src.match(new RegExp(`pub enum ${enumName}\\s*\\{([\\s\\S]*?)\\}`));
  if (!match) throw new Error(`Enum ${enumName} not found in ${filePath}`);
  return match[1]
    .split('\n')
    .map((line) => line.replace(/\/\/.*/, '').trim().replace(/,$/, ''))
    .filter(Boolean)
    .map((variant) => variant.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase());
}

describe('normalizeIpcError', () => {
  it('preserves structured Rust engine errors', () => {
    expect(normalizeIpcError({
      code: 'DNS_FORWARDER_RESTART_FAILED',
      message: 'Forwarder unavailable',
      operation: 'sync_dns_settings',
      retryable: true,
    })).toEqual({
      code: 'DNS_FORWARDER_RESTART_FAILED',
      message: 'Forwarder unavailable',
      operation: 'sync_dns_settings',
      retryable: true,
      configRevision: undefined,
    });
  });

  it('normalizes unstructured command errors', () => {
    expect(normalizeIpcError('Forwarder unavailable')).toEqual({
      code: 'UNKNOWN',
      message: 'Forwarder unavailable',
    });
  });
});

describe('M4.1 — Rust <-> TypeScript IPC contract parity', () => {
  it('matches Rust enum variants 1:1 for BypassApplyStage, DnsApplyStage, and DnsForwarderState', () => {
    expect([...BYPASS_APPLY_STAGES]).toEqual(
      extractSnakeCaseEnumVariants('src-tauri/src/commands/bypass.rs', 'BypassApplyStage'),
    );
    expect([...DNS_APPLY_STAGES]).toEqual(
      extractSnakeCaseEnumVariants('src-tauri/src/dns/transaction.rs', 'DnsApplyStage'),
    );
    expect([...DNS_FORWARDER_STATES]).toEqual(
      extractSnakeCaseEnumVariants('src-tauri/src/dns/forwarder_lifecycle.rs', 'DnsForwarderState'),
    );
  });

  it('matches watchdog rollback code across Rust ipc.rs, watchdog.rs, and useEventListeners.ts', () => {
    const ipcRs = fs.readFileSync(path.join(REPO_ROOT, 'src-tauri/src/ipc.rs'), 'utf8');
    const watchdogRs = fs.readFileSync(path.join(REPO_ROOT, 'src-tauri/src/dns/watchdog.rs'), 'utf8');
    const listenersTs = fs.readFileSync(path.join(REPO_ROOT, 'src/hooks/useEventListeners.ts'), 'utf8');

    expect(ipcRs).toContain(`pub const DNS_WATCHDOG_ROLLBACK_CODE: &str = "${DNS_WATCHDOG_ROLLBACK_CODE}"`);
    expect(watchdogRs).toContain('crate::ipc::DNS_WATCHDOG_ROLLBACK_CODE');
    expect(listenersTs).toContain('DNS_WATCHDOG_ROLLBACK_CODE');
    expect(listenersTs).not.toContain('DNS_WATCHDOG_PREVIOUS_CONFIGURATION_RESTORED');
  });

  it('scopes dialog:default and maximize/minimize permissions strictly to settings window', () => {
    const defaultCap = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'src-tauri/capabilities/default.json'), 'utf8'),
    );
    const settingsCap = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'src-tauri/capabilities/settings.json'), 'utf8'),
    );

    expect(defaultCap.permissions).not.toContain('dialog:default');
    expect(settingsCap.windows).toEqual(['settings']);
    expect(settingsCap.permissions).toContain('dialog:default');
    expect(settingsCap.permissions).toContain('core:window:allow-minimize');
    expect(settingsCap.permissions).toContain('core:window:allow-toggle-maximize');
  });
});

describe('M6.2 — Structured log events & i18n formatting parity', () => {
  it('matches Rust LogCategory, StructuredLogCode, and EVENT_LOG_STRUCTURED 1:1', () => {
    const ipcRs = fs.readFileSync(path.join(REPO_ROOT, 'src-tauri/src/ipc.rs'), 'utf8');
    expect(ipcRs).toContain(`pub const EVENT_LOG_STRUCTURED: &str = "${IPC_EVENTS.LOG_STRUCTURED}"`);
    expect([...LOG_CATEGORIES]).toEqual(
      extractSnakeCaseEnumVariants('src-tauri/src/ipc.rs', 'LogCategory').map((v) => v.toUpperCase()),
    );
    expect([...STRUCTURED_LOG_CODES]).toEqual(
      extractSnakeCaseEnumVariants('src-tauri/src/ipc.rs', 'StructuredLogCode').map((v) => v.toUpperCase()),
    );
  });

  it('formats every StructuredLogCode in tr and en without unresolved placeholders', () => {
    const sampleParams: Record<string, string> = {
      preset: 'default',
      pid: '4242',
      error: 'permission denied',
      protocol: 'DOH',
      target: 'example.com',
      attempt: '2',
      reason: 'damaged',
      mode: 'whitelist',
      count: '5',
      restarted: 'true',
      cache: 'true',
      adblock: 'false',
      proxy: 'direct',
    };

    for (const code of STRUCTURED_LOG_CODES) {
      const trEntry = formatStructuredLog(
        { code, category: 'ENGINE', level: 'info', timestampMs: 1, params: sampleParams },
        'tr',
      );
      const enEntry = formatStructuredLog(
        { code, category: 'ENGINE', level: 'info', timestampMs: 1, params: sampleParams },
        'en',
      );
      expect(trEntry.content).toMatch(/^\[ENGINE\] .+/);
      expect(enEntry.content).toMatch(/^\[ENGINE\] .+/);
      expect(trEntry.content).not.toMatch(/\{[a-zA-Z0-9_]+\}/);
      expect(enEntry.content).not.toMatch(/\{[a-zA-Z0-9_]+\}/);
      expect(trEntry.content).not.toBe(enEntry.content);
    }
  });

  it('removes makeUnderstandable regex parser and raw Turkish log_batch emits in commands/*.rs', () => {
    const listenersTs = fs.readFileSync(path.join(REPO_ROOT, 'src/hooks/useEventListeners.ts'), 'utf8');
    const commandsDir = path.join(REPO_ROOT, 'src-tauri/src/commands');
    const commandsRs = fs
      .readdirSync(commandsDir)
      .filter((name) => name.endsWith('.rs'))
      .map((name) => fs.readFileSync(path.join(commandsDir, name), 'utf8'))
      .join('\n');

    expect(listenersTs).not.toContain('makeUnderstandable');
    expect(listenersTs).toContain('IPC_EVENTS.LOG_STRUCTURED');
    expect(listenersTs).toContain('formatStructuredLog');
    expect(commandsRs).not.toContain('app.emit(\n                    "log_batch"');
    expect(commandsRs).not.toContain('DPI Bypass motoru başarıyla aktifleştirildi');
    expect(commandsRs).not.toContain('ISS varsayılan DNS engellemesi tespit edildi');
    expect(commandsRs).not.toContain("Sistem DNS'i otomatik ayarlanamadı");
  });
});
