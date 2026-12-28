import * as fs from 'node:fs';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  BYPASS_APPLY_STAGES,
  DNS_APPLY_STAGES,
  DNS_FORWARDER_STATES,
  DNS_WATCHDOG_ROLLBACK_CODE,
  normalizeIpcError,
} from './ipc';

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
      extractSnakeCaseEnumVariants('src-tauri/src/commands.rs', 'BypassApplyStage'),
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
