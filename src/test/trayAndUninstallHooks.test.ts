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

  it('limits Linux nft and iptables/ip6tables cleanup to real Vane-owned prefixes and passes sh -n', () => {
    for (const rel of ['packaging/linux/deb-postrm.sh', 'packaging/linux/rpm-postun.sh']) {
      const fullPath = path.join(TAURI_DIR, rel);
      execFileSync('sh', ['-n', fullPath]);
      const src = fs.readFileSync(fullPath, 'utf8');
      expect(src).toContain('ip|ip6|inet');
      expect(src).toContain('vane_tbl_*|vane_ks_*|vane_dns_nat_*');
      expect(src).not.toContain('flush ruleset');
      expect(src).toContain('for bin_name in iptables ip6tables');
      expect(src).toContain('clean_iptables_table_tool "$tool_bin" mangle vane_chn_');
      expect(src).toContain('clean_iptables_table_tool "$tool_bin" filter vane_ks_');
      expect(src).toContain('clean_iptables_table_tool "$tool_bin" nat vane_dns_nat_');
      const flushMatches = [...src.matchAll(/\s-F(?:\s+([^\s>;&|]+))?/g)];
      expect(flushMatches.length).toBeGreaterThan(0);
      for (const m of flushMatches) {
        expect(m[1]).toBe('"$chain"');
      }
    }
  });

  it('cleans only Vane-owned iptables/ip6tables chains on uninstall and skips cleanup on upgrade', () => {
    if (process.platform === 'win32') return;

    const cases = [
      { rel: 'packaging/linux/deb-postrm.sh', uninstallArg: 'remove', upgradeArg: 'upgrade' },
      { rel: 'packaging/linux/rpm-postun.sh', uninstallArg: '0', upgradeArg: '1' },
    ];

    for (const { rel, uninstallArg, upgradeArg } of cases) {
      const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'vane-ipt-uninstall-'));
      tempDirs.push(sandbox);
      const binDir = path.join(sandbox, 'mockbin');
      const fakeFs = path.join(sandbox, 'fakefs');
      const logFile = path.join(sandbox, 'calls.log');
      fs.mkdirSync(binDir, { recursive: true });
      fs.mkdirSync(fakeFs, { recursive: true });
      fs.writeFileSync(logFile, '');

      const mockIptables = (toolName: string) => `#!/bin/sh
printf '${toolName} %s\\n' "$*" >> "$VANE_MOCK_LOG"
if [ "$3" = "-S" ] || [ "$4" = "-S" ]; then
  case "$3" in
    mangle)
      printf '%s\\n' '-N vane_chn_eng1' '-N DOCKER' '-N vane_chn_bad;id' '-N vane_chn_bad extra'
      ;;
    filter)
      printf '%s\\n' '-N vane_ks_inst1' '-N UFW-USER-OUTPUT' '-N vane_tbl_wrongtable'
      ;;
    nat)
      printf '%s\\n' '-N vane_dns_nat_99' '-N CUSTOM_CHAIN'
      ;;
  esac
  exit 0
fi
if [ "$4" = "-D" ]; then
  count_file="$VANE_MOCK_LOG.${toolName}.$3.$7"
  if [ -f "$count_file" ]; then
    exit 1
  fi
  : > "$count_file"
  exit 0
fi
exit 0
`;
      const writeExec = (name: string, body: string) => {
        const p = path.join(binDir, name);
        fs.writeFileSync(p, body, { mode: 0o755 });
      };
      writeExec('nft', '#!/bin/sh\nprintf "nft %s\\n" "$*" >> "$VANE_MOCK_LOG"\nexit 0\n');
      writeExec('iptables', mockIptables('iptables'));
      writeExec('ip6tables', mockIptables('ip6tables'));
      writeExec('nmcli', `#!/bin/sh
printf 'nmcli %s\\n' "$*" >> "$VANE_MOCK_LOG"
if [ "$1" = "-t" ] && [ "$2" = "-f" ] && [ "$3" = "NAME" ]; then
  printf '%s\\n' 'LoopbackWiFi' 'CustomDNS'
  exit 0
fi
if [ "$1" = "-g" ] && [ "$2" = "ipv4.dns" ] && [ "$5" = "LoopbackWiFi" ]; then
  printf '%s\\n' '127.0.0.1'
  exit 0
fi
if [ "$1" = "-g" ] && [ "$2" = "ipv6.dns" ] && [ "$5" = "LoopbackWiFi" ]; then
  printf '%s\\n' '::1'
  exit 0
fi
if [ "$1" = "-g" ] && [ "$2" = "ipv4.dns" ] && [ "$5" = "CustomDNS" ]; then
  printf '%s\\n' '1.1.1.1,1.0.0.1'
  exit 0
fi
exit 0
`);
      writeExec('resolvectl', `#!/bin/sh
printf 'resolvectl %s\\n' "$*" >> "$VANE_MOCK_LOG"
if [ "$1" = "status" ]; then
  printf '%s\\n' 'Link 2 (eth0)' '  DNS Servers: 127.0.0.1' '               ::1' 'Link 3 (wlan0)' '  DNS Servers: 1.1.1.1'
fi
exit 0
`);

      const patchedScript = path.join(sandbox, path.basename(rel));
      const original = fs.readFileSync(path.join(TAURI_DIR, rel), 'utf8');
      const patched = original
        .replace(/\/(?:usr\/)?sbin\//g, `${binDir}/`)
        .replace(/"\/(?:usr\/)?bin\//g, `"${binDir}/`)
        .replace(/\/proc\/\[0-9\]\*\/comm/g, `${fakeFs}/nonexistent-proc/*/comm`)
        .replace(/\/usr\/local\/libexec/g, `${fakeFs}/usr/local/libexec`)
        .replace(/\/usr\/share\/polkit-1/g, `${fakeFs}/usr/share/polkit-1`)
        .replace(/\/etc\/polkit-1/g, `${fakeFs}/etc/polkit-1`)
        .replace(/\/var\/lib\/vane/g, `${fakeFs}/var/lib/vane`);
      fs.writeFileSync(patchedScript, patched, { mode: 0o755 });

      const env = { ...process.env, VANE_UNINSTALL_ROOT: '', VANE_MOCK_LOG: logFile };
      execFileSync('sh', [patchedScript, upgradeArg], { env });
      expect(fs.readFileSync(logFile, 'utf8')).toBe('');

      execFileSync('sh', [patchedScript, uninstallArg], { env });
      const log = fs.readFileSync(logFile, 'utf8');
      expect(log).toContain('nmcli connection modify LoopbackWiFi ipv4.dns  ipv4.ignore-auto-dns no');
      expect(log).toContain('nmcli connection modify LoopbackWiFi ipv6.dns  ipv6.ignore-auto-dns no');
      expect(log).toContain('nmcli connection up LoopbackWiFi');
      expect(log).not.toContain('nmcli connection modify CustomDNS');
      expect(log).toContain('resolvectl revert eth0');
      expect(log).not.toContain('resolvectl revert wlan0');
      for (const tool of ['iptables', 'ip6tables']) {
        expect(log).toContain(`${tool} -w -t mangle -D OUTPUT -j vane_chn_eng1`);
        expect(log).toContain(`${tool} -w -t mangle -F vane_chn_eng1`);
        expect(log).toContain(`${tool} -w -t mangle -X vane_chn_eng1`);
        expect(log).toContain(`${tool} -w -t filter -D OUTPUT -j vane_ks_inst1`);
        expect(log).toContain(`${tool} -w -t filter -F vane_ks_inst1`);
        expect(log).toContain(`${tool} -w -t filter -X vane_ks_inst1`);
        expect(log).toContain(`${tool} -w -t nat -D OUTPUT -j vane_dns_nat_99`);
        expect(log).toContain(`${tool} -w -t nat -F vane_dns_nat_99`);
        expect(log).toContain(`${tool} -w -t nat -X vane_dns_nat_99`);
      }
      for (const forbidden of [
        'DOCKER',
        'UFW-USER-OUTPUT',
        'CUSTOM_CHAIN',
        'vane_chn_bad;id',
        'vane_chn_bad',
        'vane_tbl_wrongtable',
      ]) {
        expect(log).not.toContain(`-j ${forbidden}`);
        expect(log).not.toContain(`-F ${forbidden}`);
        expect(log).not.toContain(`-X ${forbidden}`);
      }
    }
  });

  it('audits Windows NSIS hooks.nsh for absolute $SYSDIR paths, NSIS escaping, and Vane-only scoping', () => {
    const hooks = fs.readFileSync(path.join(TAURI_DIR, 'packaging/windows/hooks.nsh'), 'utf8');
    const releasesYml = fs.readFileSync(path.join(REPO_ROOT, '.github/workflows/releases.yml'), 'utf8');

    expect(hooks).toContain('!macro NSIS_HOOK_PREUNINSTALL');
    expect(hooks).toContain('!macro NSIS_HOOK_POSTUNINSTALL');
    expect(hooks).toContain('${If} $UpdateMode != 1');
    expect(hooks).toContain('${EndIf}');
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
    expect(hooks).toContain('dns-kill-switch.json');
    expect(hooks).toContain('dns_restore_snapshot.json');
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
    expect(trayRs).toContain('state.coordinator.shutdown()');
    expect(trayRs).not.toContain('engine_manager.stop');

    expect(widgetTsx).toContain('windowObj.close()');
  });
});
