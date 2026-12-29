#[cfg(any(test, target_os = "linux"))]
use crate::platform::linux::command::LinuxCommandRunner;
#[cfg(target_os = "linux")]
use crate::platform::linux::command::SystemLinuxCommandRunner;
#[cfg(any(test, target_os = "linux"))]
use crate::platform::linux::filter_plan::LinuxFirewallBackend;
#[cfg(any(test, target_os = "linux"))]
use crate::platform::linux::helper;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tauri::{AppHandle, Manager};

pub const LINUX_DNS_NAT_METADATA_FILE: &str = "dns-nat-metadata.json";
pub const LINUX_DNS_NAT_PREFERRED_PORT: u16 = 15353;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedLinuxDnsNatMetadata {
    pub schema_version: u8,
    pub installation_id: String,
    pub backend: String,
    pub table_name: String,
    pub target_port: u16,
    pub created_at: String,
}

fn metadata_path(app: &AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map(|dir| dir.join(LINUX_DNS_NAT_METADATA_FILE))
        .map_err(|error| format!("AppData dir resolve error: {error}"))
}

fn clear_metadata_at_path(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("DNS NAT metadata clear error: {error}")),
    }
}

#[cfg(any(test, target_os = "linux"))]
fn save_metadata_at_path(path: &Path, meta: &PersistedLinuxDnsNatMetadata) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(meta)
        .map_err(|error| format!("DNS NAT metadata serialization error: {error}"))?;
    crate::settings::atomic_replace_bytes(path, &bytes)
        .map_err(|error| format!("DNS NAT metadata persistence error: {error}"))
}

#[cfg(any(test, target_os = "linux"))]
fn parse_backend(value: &str) -> Result<LinuxFirewallBackend, String> {
    match value {
        "nftables" => Ok(LinuxFirewallBackend::Nftables),
        "iptables" => Ok(LinuxFirewallBackend::Iptables),
        other => Err(format!("Unsupported persisted DNS NAT backend: {other}")),
    }
}

#[cfg(any(test, target_os = "linux"))]
fn run_helper_cleanup(
    runner: &dyn LinuxCommandRunner,
    backend: LinuxFirewallBackend,
    table_name: &str,
    target_port: u16,
) -> Result<(), String> {
    let cmd = helper::build_dns_nat_cleanup_command(backend, table_name, target_port)
        .map_err(|error| error.to_string())?;
    let output = runner
        .run(&cmd)
        .map_err(|error| format!("DNS NAT cleanup failed: {error}"))?;
    if output.exit_code == Some(0) {
        Ok(())
    } else {
        Err(format!(
            "DNS NAT cleanup exited {:?}: {}",
            output.exit_code,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

pub struct LinuxDnsNatGuard {
    metadata_path: PathBuf,
    #[cfg(target_os = "linux")]
    backend: LinuxFirewallBackend,
    #[cfg(target_os = "linux")]
    table_name: String,
    #[cfg(target_os = "linux")]
    target_port: u16,
    active: bool,
    drop_cleanup_skipped: bool,
}

impl LinuxDnsNatGuard {
    #[cfg(target_os = "linux")]
    pub fn apply(app: &AppHandle, target_port: u16) -> Result<Self, String> {
        if target_port < 1025 {
            return Err(format!(
                "DNS NAT target port {target_port} must be unprivileged (>= 1025)"
            ));
        }

        let caps = crate::platform::linux::probe_linux_capabilities()
            .map_err(|error| format!("Capability probe failed: {error}"))?;
        if !helper::is_any_verified_net_helper_installed() {
            crate::platform::linux::capabilities::ensure_linux_capabilities(app)
                .map_err(|error| format!("Failed to bootstrap vane-net-helper: {error}"))?;
        }

        let backend = if caps.nftables_available {
            LinuxFirewallBackend::Nftables
        } else if caps.iptables_available {
            LinuxFirewallBackend::Iptables
        } else {
            return Err("No supported Linux firewall backend (nftables or iptables) found".into());
        };
        let backend_name = match backend {
            LinuxFirewallBackend::Nftables => "nftables",
            LinuxFirewallBackend::Iptables => "iptables",
        };
        let table_name = format!("vane_dns_nat_{}", std::process::id());
        if !helper::is_valid_dns_nat_table_name(&table_name) {
            return Err(format!(
                "Generated invalid DNS NAT table name: {table_name}"
            ));
        }

        let path = metadata_path(app)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let meta = PersistedLinuxDnsNatMetadata {
            schema_version: 1,
            installation_id: crate::dns::get_or_create_installation_id(app),
            backend: backend_name.into(),
            table_name: table_name.clone(),
            target_port,
            created_at: now.to_string(),
        };

        // Persist metadata BEFORE applying NAT so SIGKILL crashes recover cleanly on next boot.
        save_metadata_at_path(&path, &meta)?;

        let apply_cmd = helper::build_dns_nat_apply_command(backend, &table_name, target_port)
            .map_err(|error| error.to_string())?;
        let runner = SystemLinuxCommandRunner;
        match runner.run(&apply_cmd) {
            Ok(output) if output.exit_code == Some(0) => Ok(Self {
                metadata_path: path,
                backend,
                table_name,
                target_port,
                active: true,
                drop_cleanup_skipped: false,
            }),
            Ok(output) => {
                let apply_err = format!(
                    "DNS NAT apply exited {:?}: {}",
                    output.exit_code,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
                if run_helper_cleanup(&runner, backend, &table_name, target_port).is_ok() {
                    let _ = clear_metadata_at_path(&path);
                }
                Err(apply_err)
            }
            Err(error) => {
                let apply_err = format!("DNS NAT apply failed: {error}");
                if run_helper_cleanup(&runner, backend, &table_name, target_port).is_ok() {
                    let _ = clear_metadata_at_path(&path);
                }
                Err(apply_err)
            }
        }
    }

    pub fn remove(&mut self) -> Result<(), String> {
        if !self.active {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            run_helper_cleanup(
                &SystemLinuxCommandRunner,
                self.backend,
                &self.table_name,
                self.target_port,
            )?;
        }
        clear_metadata_at_path(&self.metadata_path)?;
        self.active = false;
        Ok(())
    }

    pub fn remove_for_shutdown(mut self) -> Result<(), String> {
        self.drop_cleanup_skipped = true;
        self.remove()
    }
}

impl Drop for LinuxDnsNatGuard {
    fn drop(&mut self) {
        if self.drop_cleanup_skipped || !self.active {
            return;
        }
        if let Err(error) = self.remove() {
            tracing::error!(
                "Linux DNS NAT guard cleanup failed; metadata was preserved for startup recovery: {error}"
            );
        }
    }
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn recover_orphan_dns_nat_at_path(
    path: &Path,
    active_installation_id: &str,
    runner: &dyn LinuxCommandRunner,
) -> Result<bool, String> {
    if !path.exists() {
        return Ok(false);
    }
    let bytes = std::fs::read(path)
        .map_err(|error| format!("Orphan DNS NAT metadata read failed: {error}"))?;
    let meta: PersistedLinuxDnsNatMetadata = serde_json::from_slice(&bytes)
        .map_err(|error| format!("Orphan DNS NAT metadata is malformed: {error}"))?;
    if meta.schema_version != 1 {
        return Err(format!(
            "Unsupported DNS NAT metadata schema version: {}",
            meta.schema_version
        ));
    }
    if meta.installation_id != active_installation_id {
        return Err(format!(
            "DNS NAT metadata ownership mismatch: expected {active_installation_id}, found {}",
            meta.installation_id
        ));
    }
    if !helper::is_valid_dns_nat_table_name(&meta.table_name) {
        return Err(format!(
            "Invalid DNS NAT table name in metadata: {:?}",
            meta.table_name
        ));
    }
    if meta.target_port < 1025 {
        return Err(format!(
            "Invalid DNS NAT target port in metadata: {}",
            meta.target_port
        ));
    }
    let backend = parse_backend(&meta.backend)?;
    run_helper_cleanup(runner, backend, &meta.table_name, meta.target_port)?;
    clear_metadata_at_path(path)?;
    Ok(true)
}

pub fn recover_orphan_dns_nat_rules(
    app: &AppHandle,
    active_installation_id: &str,
) -> Result<bool, String> {
    let path = metadata_path(app)?;
    #[cfg(target_os = "linux")]
    {
        recover_orphan_dns_nat_at_path(&path, active_installation_id, &SystemLinuxCommandRunner)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, active_installation_id);
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::linux::command::test_support::FakeLinuxCommandRunner;
    use crate::platform::linux::command::LinuxCommandOutput;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "vane-dns-nat-test-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn meta(backend: &str, table_name: &str, target_port: u16) -> PersistedLinuxDnsNatMetadata {
        PersistedLinuxDnsNatMetadata {
            schema_version: 1,
            installation_id: "owned-inst".into(),
            backend: backend.into(),
            table_name: table_name.into(),
            target_port,
            created_at: "0".into(),
        }
    }

    #[test]
    fn preferred_nat_port_avoids_mdns_and_privileged_range() {
        assert_ne!(LINUX_DNS_NAT_PREFERRED_PORT, 5353);
        const { assert!(LINUX_DNS_NAT_PREFERRED_PORT >= 1025) };
    }

    #[test]
    fn no_sysctl_invocations_remain_in_forwarder_or_command_runner() {
        let forwarder_sources = [
            include_str!("../../dns/forwarder/mod.rs"),
            include_str!("../../dns/forwarder/server.rs"),
            include_str!("../../dns/forwarder/doh.rs"),
            include_str!("../../dns/forwarder/dot.rs"),
            include_str!("../../dns/forwarder/cache.rs"),
            include_str!("../../dns/forwarder/adblock.rs"),
        ];
        let command = include_str!("command.rs");
        for source in forwarder_sources {
            assert!(!source.contains("sysctl"));
            assert!(!source.contains("ip_unprivileged_port_start"));
        }
        assert!(!command.contains("\"sysctl\""));
    }

    #[test]
    fn orphan_dns_nat_recovery_validates_metadata_and_uses_typed_helper() {
        for (backend, expected_arg) in [("nftables", "nft"), ("iptables", "iptables")] {
            let dir = TestDir::new();
            let path = dir.0.join(LINUX_DNS_NAT_METADATA_FILE);
            save_metadata_at_path(&path, &meta(backend, "vane_dns_nat_4242", 15353)).unwrap();

            let fail_runner = FakeLinuxCommandRunner::new(vec![Ok(LinuxCommandOutput {
                exit_code: Some(1),
                stdout: Vec::new(),
                stderr: b"permission denied".to_vec(),
            })]);
            assert!(recover_orphan_dns_nat_at_path(&path, "owned-inst", &fail_runner).is_err());
            assert!(path.exists());

            let ok_runner = FakeLinuxCommandRunner::success(1);
            assert!(recover_orphan_dns_nat_at_path(&path, "owned-inst", &ok_runner).unwrap());
            let cmds = ok_runner.commands();
            assert_eq!(cmds.len(), 1);
            assert_eq!(cmds[0].program, helper::VANE_NET_HELPER_PATH);
            assert_eq!(
                cmds[0].args,
                vec![
                    "dns-nat-cleanup",
                    expected_arg,
                    "vane_dns_nat_4242",
                    "15353"
                ]
            );
            assert!(!path.exists());
        }

        // Foreign installation ID, invalid table prefix, and privileged port must run zero commands.
        let dir = TestDir::new();
        let path = dir.0.join(LINUX_DNS_NAT_METADATA_FILE);

        save_metadata_at_path(&path, &meta("nftables", "vane_dns_nat_4242", 15353)).unwrap();
        let runner = FakeLinuxCommandRunner::success(0);
        assert!(recover_orphan_dns_nat_at_path(&path, "foreign-inst", &runner).is_err());
        assert!(runner.commands().is_empty());

        save_metadata_at_path(&path, &meta("nftables", "bad_table", 15353)).unwrap();
        assert!(recover_orphan_dns_nat_at_path(&path, "owned-inst", &runner).is_err());
        assert!(runner.commands().is_empty());

        save_metadata_at_path(&path, &meta("nftables", "vane_dns_nat_4242", 53)).unwrap();
        assert!(recover_orphan_dns_nat_at_path(&path, "owned-inst", &runner).is_err());
        assert!(runner.commands().is_empty());
    }
}
