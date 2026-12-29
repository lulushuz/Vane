use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxPlatformCapabilities {
    pub nftables_available: bool,
    pub nft_atomic_batch: bool,
    pub iptables_available: bool,
    pub ip6tables_available: bool,
    pub nfqueue_available: bool,
    pub comment_match_available: bool,
    pub ipv6_available: bool,
    pub effective_uid: u32,
    pub has_required_privileges: bool,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone)]
pub enum LinuxPlatformError {
    #[error("Unsupported platform")]
    UnsupportedPlatform,
    #[error("Capability probe failed: {0}")]
    CapabilityProbeFailed(String),
    #[error("NFQUEUE kernel module/capability is missing")]
    MissingNfqueue,
    #[error("No supported firewall backend found (nftables or iptables required)")]
    MissingFirewallBackend,
    #[error("Insufficient privileges (root or CAP_NET_ADMIN required)")]
    InsufficientPrivileges,
    #[error("Invalid filter intent: {0}")]
    InvalidFilterIntent(String),
    #[error("Invalid queue number: {0}")]
    InvalidQueueNumber(u16),
    #[error("Queue collision detected on queue number {0}")]
    QueueCollision(u16),
    #[error("Plan invariant broken: {0}")]
    PlanInvariant(String),
    #[error("nftables batch execution failed: {0}")]
    NftablesBatchFailed(String),
    #[error("iptables step execution failed: {0}")]
    IptablesStepFailed(String),
    #[error("Partial apply rollback failed: {0}")]
    PartialApplyRollbackFailed(String),
    #[error("Ownership mismatch: expected {expected}, found {found}")]
    OwnershipMismatch { expected: String, found: String },
    #[error("Rule inspection failed: {0}")]
    RuleInspectionFailed(String),
    #[error("Rule removal failed: {0}")]
    RuleRemovalFailed(String),
    #[error("Metadata operation failed: {0}")]
    MetadataFailure(String),
    #[error("Recovery failed: {0}")]
    RecoveryFailed(String),
}

pub fn derive_ipv6_available(
    nftables_available: bool,
    ip6tables_available: bool,
    ipv6_kernel_enabled: bool,
) -> bool {
    (nftables_available || ip6tables_available) && ipv6_kernel_enabled
}

pub fn probe_linux_capabilities() -> Result<LinuxPlatformCapabilities, LinuxPlatformError> {
    #[cfg(target_os = "linux")]
    {
        use std::process::Command;

        let effective_uid = unsafe { libc::geteuid() };

        let nft_bin = crate::security::system_bin::linux_nft_path().ok();
        let ipt_bin = crate::security::system_bin::linux_iptables_path().ok();
        let ip6t_bin = crate::security::system_bin::linux_ip6tables_path().ok();

        let nftables_available = nft_bin.as_ref().is_some_and(|bin| {
            Command::new(bin)
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
                || bin.exists()
        });

        let iptables_available = ipt_bin.as_ref().is_some_and(|bin| {
            Command::new(bin)
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
                || bin.exists()
        });

        let ip6tables_available = ip6t_bin.as_ref().is_some_and(|bin| {
            Command::new(bin)
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
                || bin.exists()
        });

        let ipv6_kernel_enabled =
            std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6")
                .map(|content| content.trim() == "0")
                .unwrap_or(false);
        let ipv6_available =
            derive_ipv6_available(nftables_available, ip6tables_available, ipv6_kernel_enabled);

        let helper_ready = crate::platform::linux::helper::is_any_verified_net_helper_installed()
            && is_staged_nfqws_verified_and_capable();

        let has_required_privileges = effective_uid == 0
            || helper_ready
            || ipt_bin.as_ref().is_some_and(|bin| {
                Command::new(bin)
                    .args(["-t", "mangle", "-L"])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false)
            })
            || nft_bin.as_ref().is_some_and(|bin| {
                Command::new(bin)
                    .args(["list", "tables"])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false)
            });

        Ok(LinuxPlatformCapabilities {
            nftables_available,
            nft_atomic_batch: nftables_available,
            iptables_available,
            ip6tables_available,
            nfqueue_available: true,
            comment_match_available: true,
            ipv6_available,
            effective_uid,
            has_required_privileges,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(LinuxPlatformCapabilities {
            nftables_available: true,
            nft_atomic_batch: true,
            iptables_available: true,
            ip6tables_available: true,
            nfqueue_available: true,
            comment_match_available: true,
            ipv6_available: true,
            effective_uid: 0,
            has_required_privileges: true,
        })
    }
}

#[cfg(target_os = "linux")]
pub const LINUX_STAGED_NFQWS_PATH: &str = "/var/lib/vane/nfqws-x86_64-unknown-linux-gnu";

#[cfg(target_os = "linux")]
const BOOTSTRAP_HELPER_SCRIPT: &str = r#"set -eu
umask 022
PATH="/usr/sbin:/sbin:/usr/bin:/bin"
export PATH
write_atomic() {
  target="$1"
  mode="$2"
  content="$3"
  dir="${target%/*}"
  install -d -o 0 -g 0 -m 0755 "$dir"
  tmp="$(mktemp "${dir}/.vane-install.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT HUP INT TERM
  chmod 0600 "$tmp"
  printf '%s' "$content" > "$tmp"
  chown 0:0 "$tmp"
  chmod "$mode" "$tmp"
  mv -f "$tmp" "$target"
  trap - EXIT HUP INT TERM
}
write_atomic /usr/local/libexec/vane-net-helper 0755 "$1"
write_atomic /usr/share/polkit-1/actions/com.vane.dpi.net-helper.policy 0644 "$2"
write_atomic /etc/polkit-1/rules.d/50-vane-dpi.rules 0644 "$3"
exec /usr/local/libexec/vane-net-helper stage-nfqws
"#;

pub fn parse_getcap_has_ep_without_inheritable(stdout: &str) -> bool {
    let lower = stdout.to_ascii_lowercase();
    for line in lower.lines() {
        for token in line.split_whitespace() {
            let Some((caps, flags)) = token.split_once('=').or_else(|| token.split_once('+'))
            else {
                continue;
            };
            let cap_names: Vec<&str> = caps.split(',').collect();
            let has_admin = cap_names.contains(&"cap_net_admin");
            let has_raw = cap_names.contains(&"cap_net_raw");
            let has_ep = flags.contains('e') && flags.contains('p');
            let has_inheritable = flags.contains('i');
            if has_admin && has_raw && has_ep && !has_inheritable {
                return true;
            }
        }
    }
    false
}

#[cfg(target_os = "linux")]
pub fn is_readonly_or_fuse_bundle_path(path: &std::path::Path) -> bool {
    let path_str = path.to_string_lossy();
    path_str.contains("/.mount_")
        || path_str.starts_with("/tmp/")
        || path_str.starts_with("/run/")
        || std::env::var_os("APPIMAGE").is_some()
}

#[cfg(target_os = "linux")]
pub fn has_nfqws_file_capabilities(nfqws_path: &std::path::Path) -> bool {
    if unsafe { libc::geteuid() == 0 } {
        return true;
    }
    for getcap_bin in ["/usr/sbin/getcap", "/sbin/getcap", "getcap"] {
        if let Ok(output) = std::process::Command::new(getcap_bin)
            .arg(nfqws_path)
            .output()
        {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                if parse_getcap_has_ep_without_inheritable(&stdout) {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_restricted_root_staged_mode(mode: u32) -> bool {
    (mode & 0o027) == 0
}

#[cfg(target_os = "linux")]
pub fn is_staged_nfqws_verified_and_capable_for(expected_sha256: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    let staged_path = Path::new(LINUX_STAGED_NFQWS_PATH);
    let Some(parent) = staged_path.parent() else {
        return false;
    };
    let Ok(parent_meta) = std::fs::symlink_metadata(parent) else {
        return false;
    };
    if !parent_meta.is_dir()
        || parent_meta.file_type().is_symlink()
        || parent_meta.uid() != 0
        || !is_restricted_root_staged_mode(parent_meta.mode())
    {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(staged_path) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return false;
    }
    if meta.uid() != 0 || !is_restricted_root_staged_mode(meta.mode()) {
        return false;
    }
    crate::engine::EngineManager::verify_binary_hash(staged_path, expected_sha256).is_ok()
        && has_nfqws_file_capabilities(staged_path)
}

#[cfg(target_os = "linux")]
pub fn is_staged_nfqws_verified_and_capable() -> bool {
    crate::platform::linux::helper::embedded_linux_nfqws_sha256()
        .is_some_and(|digest| is_staged_nfqws_verified_and_capable_for(&digest))
}

#[cfg(not(target_os = "linux"))]
pub fn is_staged_nfqws_verified_and_capable() -> bool {
    false
}

#[cfg(target_os = "linux")]
pub fn ensure_linux_capabilities(app: &tauri::AppHandle) -> Result<(), LinuxPlatformError> {
    use crate::platform::linux::command::{
        LinuxCommandRunner, LinuxCommandSpec, SystemLinuxCommandRunner,
    };
    use crate::platform::linux::helper;

    let (nfqws_path, expected_sha256, _) =
        crate::engine::EngineManager::resolve_verified_resource_binary(app).map_err(|e| {
            LinuxPlatformError::CapabilityProbeFailed(format!("Failed to resolve nfqws path: {e}"))
        })?;
    let expected_lower = expected_sha256.to_ascii_lowercase();

    let helper_ready = helper::is_net_helper_installed_and_verified(&expected_lower);
    let in_place_ready =
        !is_readonly_or_fuse_bundle_path(&nfqws_path) && has_nfqws_file_capabilities(&nfqws_path);
    let staged_ready = is_staged_nfqws_verified_and_capable_for(&expected_lower);

    if helper_ready && (in_place_ready || staged_ready) {
        return Ok(());
    }

    let nfqws_bytes = std::fs::read(&nfqws_path).map_err(|e| {
        LinuxPlatformError::CapabilityProbeFailed(format!("Failed to read verified nfqws: {e}"))
    })?;
    if nfqws_bytes.is_empty() || nfqws_bytes.len() > helper::MAX_NFQWS_STAGE_BYTES {
        return Err(LinuxPlatformError::CapabilityProbeFailed(format!(
            "Verified nfqws size {} exceeds helper limit",
            nfqws_bytes.len()
        )));
    }
    if helper::sha256_hex(&nfqws_bytes) != expected_lower {
        return Err(LinuxPlatformError::CapabilityProbeFailed(
            "Verified nfqws digest changed before staging".into(),
        ));
    }

    let runner = SystemLinuxCommandRunner;
    let output = if helper_ready {
        let cmd = helper::build_stage_nfqws_command(nfqws_bytes)?;
        runner.run(&cmd).map_err(|e| {
            LinuxPlatformError::CapabilityProbeFailed(format!("Helper stage-nfqws failed: {e}"))
        })?
    } else {
        let rendered_helper = helper::render_net_helper_script(&expected_lower)?;
        let is_root = unsafe { libc::geteuid() == 0 };
        let cmd = if is_root {
            LinuxCommandSpec {
                program: "/bin/sh".into(),
                args: vec![
                    "-c".into(),
                    BOOTSTRAP_HELPER_SCRIPT.into(),
                    "vane-bootstrap".into(),
                    rendered_helper,
                    helper::POLKIT_POLICY_TEMPLATE.into(),
                    helper::POLKIT_RULES_TEMPLATE.into(),
                ],
                stdin: Some(nfqws_bytes),
            }
        } else {
            let pkexec_bin = ["/usr/bin/pkexec", "/bin/pkexec"]
                .into_iter()
                .find(|candidate| std::path::Path::new(candidate).exists())
                .unwrap_or("pkexec");
            LinuxCommandSpec {
                program: pkexec_bin.into(),
                args: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    BOOTSTRAP_HELPER_SCRIPT.into(),
                    "vane-bootstrap".into(),
                    rendered_helper,
                    helper::POLKIT_POLICY_TEMPLATE.into(),
                    helper::POLKIT_RULES_TEMPLATE.into(),
                ],
                stdin: Some(nfqws_bytes),
            }
        };
        runner.run(&cmd).map_err(|e| {
            LinuxPlatformError::CapabilityProbeFailed(format!(
                "Privileged helper bootstrap failed: {e}"
            ))
        })?
    };

    let helper_ok = helper::is_net_helper_installed_and_verified(&expected_lower);
    let staged_ok = is_staged_nfqws_verified_and_capable_for(&expected_lower);
    if output.exit_code == Some(0) && helper_ok && staged_ok {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        tracing::error!(
            exit_code = ?output.exit_code,
            helper_ok,
            staged_ok,
            stderr = %stderr.trim(),
            "Linux network helper bootstrap or staging failed"
        );
        Err(LinuxPlatformError::InsufficientPrivileges)
    }
}

#[cfg(not(target_os = "linux"))]
pub fn ensure_linux_capabilities(_app: &tauri::AppHandle) -> Result<(), LinuxPlatformError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        derive_ipv6_available, is_restricted_root_staged_mode,
        parse_getcap_has_ep_without_inheritable,
    };

    #[test]
    fn restricted_staged_mode_rejects_group_write_and_world_bits() {
        assert!(is_restricted_root_staged_mode(0o750));
        assert!(is_restricted_root_staged_mode(0o550));
        assert!(is_restricted_root_staged_mode(0o500));
        assert!(!is_restricted_root_staged_mode(0o755));
        assert!(!is_restricted_root_staged_mode(0o555));
        assert!(!is_restricted_root_staged_mode(0o770));
        assert!(!is_restricted_root_staged_mode(0o751));
        assert!(!is_restricted_root_staged_mode(0o554));
    }

    #[test]
    fn getcap_parser_accepts_ep_and_rejects_inheritable() {
        assert!(parse_getcap_has_ep_without_inheritable(
            "/var/lib/vane/nfqws-x86_64-unknown-linux-gnu cap_net_admin,cap_net_raw=ep\n"
        ));
        assert!(parse_getcap_has_ep_without_inheritable(
            "/var/lib/vane/nfqws = cap_net_raw,cap_net_admin+ep\n"
        ));
        assert!(!parse_getcap_has_ep_without_inheritable(
            "/var/lib/vane/nfqws cap_net_admin,cap_net_raw=eip\n"
        ));
        assert!(!parse_getcap_has_ep_without_inheritable(
            "/var/lib/vane/nfqws = cap_net_admin,cap_net_raw+eip\n"
        ));
        assert!(!parse_getcap_has_ep_without_inheritable(
            "/var/lib/vane/nfqws cap_net_admin=ep\n"
        ));
    }

    #[test]
    fn ipv6_detection_supports_pure_nftables_and_respects_kernel_toggle() {
        assert!(derive_ipv6_available(true, false, true));
        assert!(!derive_ipv6_available(true, false, false));
        assert!(derive_ipv6_available(false, true, true));
        assert!(!derive_ipv6_available(false, true, false));
        assert!(!derive_ipv6_available(false, false, true));
    }
}
