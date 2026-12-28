import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

const REPO_ROOT = path.resolve(__dirname, '../..');
const TAURI_DIR = path.join(REPO_ROOT, 'src-tauri');

const OWNED_REL_PATHS = [
  'usr/local/libexec/vane-net-helper',
  'usr/share/polkit-1/actions/com.vane.dpi.net-helper.policy',
  'etc/polkit-1/rules.d/50-vane-dpi.rules',
  'var/lib/vane/nfqws-x86_64-unknown-linux-gnu',
];

const SIBLING_REL_PATHS = [
  'usr/local/libexec/other-helper',
  'usr/share/polkit-1/actions/com.example.other.policy',
  'etc/polkit-1/rules.d/99-other.rules',
  'var/lib/vane/user-data.keep',
];

const tempDirs: string[] = [];

function makeFakeRoot(): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vane-uninstall-test-'));
  tempDirs.push(root);
  for (const rel of [...OWNED_REL_PATHS, ...SIBLING_REL_PATHS]) {
    const full = path.join(root, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, `fixture:${rel}\n`);
  }
  return root;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('M6.3 — Tray-only low-RAM mode & platform uninstall hooks', () => {
  it('wires verified Tauri v2 uninstall hook paths in tauri.conf.json', () => {
    const conf = JSON.parse(fs.readFileSync(path.join(TAURI_DIR, 'tauri.conf.json'), 'utf8'));
    const hooksNsh = conf.bundle.windows.nsis.installerHooks;
    const debPostrm = conf.bundle.linux.deb.postRemoveScript;
    const rpmPostun = conf.bundle.linux.rpm.postRemoveScript;

    expect(hooksNsh).toBe('packaging/windows/hooks.nsh');
    expect(debPostrm).toBe('packaging/linux/deb-postrm.sh');
    expect(rpmPostun).toBe('packaging/linux/rpm-postun.sh');

    expect(fs.existsSync(path.join(TAURI_DIR, hooksNsh))).toBe(true);
    expect(fs.existsSync(path.join(TAURI_DIR, debPostrm))).toBe(true);
    expect(fs.existsSync(path.join(TAURI_DIR, rpmPostun))).toBe(true);
  });

  it('deb-postrm.sh preserves all files on upgrade and removes only Vane files on remove/purge', () => {
    const script = path.join(TAURI_DIR, 'packaging/linux/deb-postrm.sh');

    const upgradeRoot = makeFakeRoot();
    execFileSync('sh', [script, 'upgrade'], {
      env: { ...process.env, VANE_UNINSTALL_ROOT: upgradeRoot },
    });
    for (const rel of [...OWNED_REL_PATHS, ...SIBLING_REL_PATHS]) {
      expect(fs.existsSync(path.join(upgradeRoot, rel))).toBe(true);
    }

    for (const mode of ['remove', 'purge']) {
      const root = makeFakeRoot();
      execFileSync('sh', [script, mode], {
        env: { ...process.env, VANE_UNINSTALL_ROOT: root },
      });
      for (const rel of OWNED_REL_PATHS) {
        expect(fs.existsSync(path.join(root, rel)), `${mode} should remove ${rel}`).toBe(false);
      }
      for (const rel of SIBLING_REL_PATHS) {
        expect(fs.existsSync(path.join(root, rel)), `${mode} should preserve ${rel}`).toBe(true);
      }
    }
  });

  it('rpm-postun.sh preserves all files on upgrade (1) and removes only Vane files on uninstall (0)', () => {
    const script = path.join(TAURI_DIR, 'packaging/linux/rpm-postun.sh');

    const upgradeRoot = makeFakeRoot();
    execFileSync('sh', [script, '1'], {
      env: { ...process.env, VANE_UNINSTALL_ROOT: upgradeRoot },
    });
    for (const rel of [...OWNED_REL_PATHS, ...SIBLING_REL_PATHS]) {
      expect(fs.existsSync(path.join(upgradeRoot, rel))).toBe(true);
    }

    const uninstallRoot = makeFakeRoot();
    execFileSync('sh', [script, '0'], {
      env: { ...process.env, VANE_UNINSTALL_ROOT: uninstallRoot },
    });
    for (const rel of OWNED_REL_PATHS) {
      expect(fs.existsSync(path.join(uninstallRoot, rel))).toBe(false);
    }
    for (const rel of SIBLING_REL_PATHS) {
      expect(fs.existsSync(path.join(uninstallRoot, rel))).toBe(true);
    }
  });

  it('limits Linux nft cleanup to real Vane-owned prefixes and families', () => {
    for (const rel of ['packaging/linux/deb-postrm.sh', 'packaging/linux/rpm-postun.sh']) {
      const src = fs.readFileSync(path.join(TAURI_DIR, rel), 'utf8');
      expect(src).toContain('ip|ip6|inet');
      expect(src).toContain('vane_tbl_*|vane_ks_*|vane_dns_nat_*');
      expect(src).not.toContain('flush ruleset');
    }
  });

  it('audits Windows NSIS hooks.nsh for absolute $SYSDIR paths, NSIS escaping, and Vane-only scoping', () => {
    const hooks = fs.readFileSync(path.join(TAURI_DIR, 'packaging/windows/hooks.nsh'), 'utf8');
    const releasesYml = fs.readFileSync(path.join(REPO_ROOT, '.github/workflows/releases.yml'), 'utf8');

    expect(hooks).toContain('!macro NSIS_HOOK_PREUNINSTALL');
    expect(hooks).toContain('!macro NSIS_HOOK_POSTUNINSTALL');
    expect(hooks).toContain('$SYSDIR\\taskkill.exe');
    expect(hooks).toContain('$SYSDIR\\schtasks.exe');
    expect(hooks).toContain('$SYSDIR\\WindowsPowerShell\\v1.0\\powershell.exe');
    expect(hooks).toContain('nsExec::ExecToLog `');
    expect(hooks).not.toContain("'\\''");
    expect(hooks).not.toMatch(/(?<!\$)\$_/);
    expect(hooks).toContain('$$_.DisplayName');
    expect(hooks).toContain('$$_.ServerAddresses');
    expect(hooks).toContain('Vane-DNS-*');
    expect(hooks).toContain('VaneDNSKillSwitch');
    expect(hooks).toContain('127.0.0.1');
    expect(hooks).toContain('::1');

    expect(releasesYml).toContain('sh -n src-tauri/packaging/linux/deb-postrm.sh');
    expect(releasesYml).toContain('sh -n src-tauri/packaging/linux/rpm-postun.sh');
  });

  it('wires tray-only low-RAM lifecycle across lib.rs, tray.rs, and WidgetView.tsx', () => {
    const libRs = fs.readFileSync(path.join(TAURI_DIR, 'src/lib.rs'), 'utf8');
    const trayRs = fs.readFileSync(path.join(TAURI_DIR, 'src/tray.rs'), 'utf8');
    const widgetTsx = fs.readFileSync(path.join(REPO_ROOT, 'src/views/WidgetView.tsx'), 'utf8');

    expect(libRs).toContain('pub(crate) fn should_prevent_exit_for_tray(code: Option<i32>) -> bool');
    expect(libRs).toContain('pub(crate) fn show_or_create_main_window(app: &AppHandle)');
    expect(libRs).toContain('tauri::RunEvent::ExitRequested { api, code, .. }');
    expect(libRs).toContain('main_win.destroy()');
    expect(libRs).not.toContain('api.prevent_close()');

    expect(trayRs).toContain('window.close()');
    expect(trayRs).toContain('crate::show_or_create_main_window');
    expect(trayRs).not.toContain('window.hide()');

    expect(widgetTsx).toContain('windowObj.close()');
  });
});
