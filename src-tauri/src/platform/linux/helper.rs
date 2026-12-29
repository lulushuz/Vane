use crate::platform::linux::capabilities::LinuxPlatformError;
use crate::platform::linux::command::LinuxCommandSpec;
use crate::platform::linux::filter_intent::PortRange;
use crate::platform::linux::filter_plan::{LinuxFilterPlan, LinuxFirewallBackend};
use crate::security::artifact_manifest::{ArtifactPlatform, ArtifactRole, NativeArtifactManifest};
use sha2::{Digest, Sha256};

pub const VANE_NET_HELPER_PATH: &str = "/usr/local/libexec/vane-net-helper";
pub const POLKIT_POLICY_PATH: &str = "/usr/share/polkit-1/actions/com.vane.dpi.net-helper.policy";
pub const POLKIT_RULES_PATH: &str = "/etc/polkit-1/rules.d/50-vane-dpi.rules";
pub const POLKIT_ACTION_ID: &str = "com.vane.dpi.net-helper";
pub const MAX_NFQWS_STAGE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_IPTABLES_MULTIPORT_SLOTS: usize = 15;
pub const MAX_PORT_ENTRIES: usize = 64;

const EXPECTED_SHA256_PLACEHOLDER: &str = "@@EXPECTED_NFQWS_SHA256@@";
pub const NET_HELPER_TEMPLATE: &str = include_str!("assets/vane-net-helper.sh");
pub const POLKIT_POLICY_TEMPLATE: &str = include_str!("assets/com.vane.dpi.net-helper.policy");
pub const POLKIT_RULES_TEMPLATE: &str = include_str!("assets/50-vane-dpi.rules");

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

pub fn is_valid_sha256_lower_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn embedded_linux_nfqws_sha256() -> Option<String> {
    let manifest = NativeArtifactManifest::load_embedded().ok()?;
    manifest
        .entries_for_platform(ArtifactPlatform::LinuxX86_64)
        .into_iter()
        .find(|entry| entry.role == ArtifactRole::EngineExecutable)
        .map(|entry| entry.sha256.0.to_ascii_lowercase())
        .filter(|digest| is_valid_sha256_lower_hex(digest))
}

pub fn render_net_helper_script(expected_nfqws_sha256: &str) -> Result<String, LinuxPlatformError> {
    let normalized = expected_nfqws_sha256.to_ascii_lowercase();
    if !is_valid_sha256_lower_hex(&normalized) {
        return Err(LinuxPlatformError::InvalidFilterIntent(
            "expected nfqws SHA-256 must be 64 lowercase hex characters".into(),
        ));
    }
    if !NET_HELPER_TEMPLATE.contains(EXPECTED_SHA256_PLACEHOLDER) {
        return Err(LinuxPlatformError::PlanInvariant(
            "helper template is missing expected SHA-256 placeholder".into(),
        ));
    }
    Ok(NET_HELPER_TEMPLATE.replace(EXPECTED_SHA256_PLACEHOLDER, &normalized))
}

fn is_valid_prefixed_ident(
    value: &str,
    prefix: &str,
    min_suffix: usize,
    max_suffix: usize,
) -> bool {
    let Some(suffix) = value.strip_prefix(prefix) else {
        return false;
    };
    (min_suffix..=max_suffix).contains(&suffix.len())
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

pub fn is_valid_filter_table_name(value: &str) -> bool {
    is_valid_prefixed_ident(value, "vane_tbl_", 3, 23)
}

pub fn is_valid_filter_chain_name(value: &str) -> bool {
    is_valid_prefixed_ident(value, "vane_chn_", 3, 19)
}

pub fn is_valid_killswitch_table_name(value: &str) -> bool {
    is_valid_prefixed_ident(value, "vane_ks_", 3, 20)
}

pub fn is_valid_dns_nat_table_name(value: &str) -> bool {
    let Some(suffix) = value.strip_prefix("vane_dns_nat_") else {
        return false;
    };
    (1..=15).contains(&suffix.len()) && suffix.bytes().all(|byte| byte.is_ascii_digit())
}

pub fn helper_backend_arg(backend: LinuxFirewallBackend) -> &'static str {
    match backend {
        LinuxFirewallBackend::Nftables => "nft",
        LinuxFirewallBackend::Iptables => "iptables",
    }
}

pub fn format_port_ranges_csv(ranges: &[PortRange]) -> Result<String, LinuxPlatformError> {
    if ranges.is_empty() {
        return Ok("-".into());
    }
    if ranges.len() > MAX_PORT_ENTRIES {
        return Err(LinuxPlatformError::InvalidFilterIntent(format!(
            "port specification exceeds maximum of {MAX_PORT_ENTRIES} entries"
        )));
    }
    let mut parts = Vec::with_capacity(ranges.len());
    for range in ranges {
        if range.start == 0 || range.end < range.start {
            return Err(LinuxPlatformError::InvalidFilterIntent(format!(
                "invalid port range {}-{}",
                range.start, range.end
            )));
        }
        if range.start == range.end {
            parts.push(range.start.to_string());
        } else {
            parts.push(format!("{}-{}", range.start, range.end));
        }
    }
    Ok(parts.join(","))
}

pub fn chunk_iptables_multiport_ranges(ranges: &[PortRange]) -> Vec<Vec<PortRange>> {
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    let mut slots = 0usize;

    for &range in ranges {
        let cost = if range.start == range.end { 1 } else { 2 };
        if !current.is_empty() && slots + cost > MAX_IPTABLES_MULTIPORT_SLOTS {
            chunks.push(current);
            current = Vec::new();
            slots = 0;
        }
        current.push(range);
        slots += cost;
    }

    if !current.is_empty() {
        chunks.push(current);
    }

    chunks
}

fn merge_protocol_ranges<'a>(rules: impl Iterator<Item = &'a PortRange>) -> Vec<PortRange> {
    let mut merged: Vec<PortRange> = rules.copied().collect();
    merged.sort_by_key(|range| (range.start, range.end));
    merged.dedup();
    merged
}

pub fn build_filter_apply_command(
    plan: &LinuxFilterPlan,
) -> Result<LinuxCommandSpec, LinuxPlatformError> {
    if !is_valid_filter_table_name(&plan.ownership.table_name) {
        return Err(LinuxPlatformError::InvalidFilterIntent(format!(
            "invalid filter table name: {:?}",
            plan.ownership.table_name
        )));
    }
    if !is_valid_filter_chain_name(&plan.ownership.chain_name) {
        return Err(LinuxPlatformError::InvalidFilterIntent(format!(
            "invalid filter chain name: {:?}",
            plan.ownership.chain_name
        )));
    }

    let tcp_ranges = merge_protocol_ranges(
        plan.ipv4_rules
            .iter()
            .filter(|rule| rule.protocol == "tcp")
            .flat_map(|rule| rule.port_ranges.iter()),
    );
    let udp_ranges = merge_protocol_ranges(
        plan.ipv4_rules
            .iter()
            .filter(|rule| rule.protocol == "udp")
            .flat_map(|rule| rule.port_ranges.iter()),
    );
    if tcp_ranges.is_empty() && udp_ranges.is_empty() {
        return Err(LinuxPlatformError::InvalidFilterIntent(
            "filter-apply requires at least one TCP or UDP port".into(),
        ));
    }

    let tcp_csv = format_port_ranges_csv(&tcp_ranges)?;
    let udp_csv = format_port_ranges_csv(&udp_ranges)?;
    let ipv6_arg = if plan.ipv6_rules.is_empty() { "0" } else { "1" };

    Ok(LinuxCommandSpec {
        program: VANE_NET_HELPER_PATH.into(),
        args: vec![
            "filter-apply".into(),
            helper_backend_arg(plan.backend).into(),
            plan.ownership.table_name.clone(),
            plan.ownership.chain_name.clone(),
            plan.queue_number.to_string(),
            ipv6_arg.into(),
            tcp_csv,
            udp_csv,
        ],
        stdin: None,
    })
}

pub fn build_filter_cleanup_command(
    backend: LinuxFirewallBackend,
    table_name: &str,
    chain_name: &str,
    include_ipv6: bool,
) -> Result<LinuxCommandSpec, LinuxPlatformError> {
    if !is_valid_filter_table_name(table_name) {
        return Err(LinuxPlatformError::InvalidFilterIntent(format!(
            "invalid filter table name: {table_name:?}"
        )));
    }
    if !is_valid_filter_chain_name(chain_name) {
        return Err(LinuxPlatformError::InvalidFilterIntent(format!(
            "invalid filter chain name: {chain_name:?}"
        )));
    }

    Ok(LinuxCommandSpec {
        program: VANE_NET_HELPER_PATH.into(),
        args: vec![
            "filter-cleanup".into(),
            helper_backend_arg(backend).into(),
            table_name.into(),
            chain_name.into(),
            if include_ipv6 { "1" } else { "0" }.into(),
        ],
        stdin: None,
    })
}

pub fn build_killswitch_apply_command(
    backend: LinuxFirewallBackend,
    table_name: &str,
    revision: u64,
) -> Result<LinuxCommandSpec, LinuxPlatformError> {
    if !is_valid_killswitch_table_name(table_name) {
        return Err(LinuxPlatformError::InvalidFilterIntent(format!(
            "invalid killswitch table name: {table_name:?}"
        )));
    }

    Ok(LinuxCommandSpec {
        program: VANE_NET_HELPER_PATH.into(),
        args: vec![
            "killswitch-apply".into(),
            helper_backend_arg(backend).into(),
            table_name.into(),
            revision.to_string(),
        ],
        stdin: None,
    })
}

pub fn build_killswitch_cleanup_command(
    backend: LinuxFirewallBackend,
    table_name: &str,
    revision: u64,
) -> Result<LinuxCommandSpec, LinuxPlatformError> {
    if !is_valid_killswitch_table_name(table_name) {
        return Err(LinuxPlatformError::InvalidFilterIntent(format!(
            "invalid killswitch table name: {table_name:?}"
        )));
    }

    Ok(LinuxCommandSpec {
        program: VANE_NET_HELPER_PATH.into(),
        args: vec![
            "killswitch-cleanup".into(),
            helper_backend_arg(backend).into(),
            table_name.into(),
            revision.to_string(),
        ],
        stdin: None,
    })
}

pub fn build_dns_nat_apply_command(
    backend: LinuxFirewallBackend,
    table_name: &str,
    target_port: u16,
) -> Result<LinuxCommandSpec, LinuxPlatformError> {
    if !is_valid_dns_nat_table_name(table_name) {
        return Err(LinuxPlatformError::InvalidFilterIntent(format!(
            "invalid dns-nat table name: {table_name:?}"
        )));
    }
    if target_port < 1025 {
        return Err(LinuxPlatformError::InvalidFilterIntent(format!(
            "invalid dns-nat target port: {target_port}"
        )));
    }

    Ok(LinuxCommandSpec {
        program: VANE_NET_HELPER_PATH.into(),
        args: vec![
            "dns-nat-apply".into(),
            helper_backend_arg(backend).into(),
            table_name.into(),
            target_port.to_string(),
        ],
        stdin: None,
    })
}

pub fn build_dns_nat_cleanup_command(
    backend: LinuxFirewallBackend,
    table_name: &str,
    target_port: u16,
) -> Result<LinuxCommandSpec, LinuxPlatformError> {
    if !is_valid_dns_nat_table_name(table_name) {
        return Err(LinuxPlatformError::InvalidFilterIntent(format!(
            "invalid dns-nat table name: {table_name:?}"
        )));
    }
    if target_port < 1025 {
        return Err(LinuxPlatformError::InvalidFilterIntent(format!(
            "invalid dns-nat target port: {target_port}"
        )));
    }

    Ok(LinuxCommandSpec {
        program: VANE_NET_HELPER_PATH.into(),
        args: vec![
            "dns-nat-cleanup".into(),
            helper_backend_arg(backend).into(),
            table_name.into(),
            target_port.to_string(),
        ],
        stdin: None,
    })
}

pub fn build_stage_nfqws_command(payload: Vec<u8>) -> Result<LinuxCommandSpec, LinuxPlatformError> {
    if payload.is_empty() || payload.len() > MAX_NFQWS_STAGE_BYTES {
        return Err(LinuxPlatformError::InvalidFilterIntent(format!(
            "nfqws payload size {} is outside 1..={MAX_NFQWS_STAGE_BYTES}",
            payload.len()
        )));
    }

    Ok(LinuxCommandSpec {
        program: VANE_NET_HELPER_PATH.into(),
        args: vec!["stage-nfqws".into()],
        stdin: Some(payload),
    })
}

#[cfg(target_os = "linux")]
fn verify_root_owned_file_digest(
    path: &std::path::Path,
    expected_bytes: &[u8],
    require_executable: bool,
) -> bool {
    use std::os::unix::fs::MetadataExt;

    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return false;
    }
    if meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
        return false;
    }
    if require_executable && (meta.mode() & 0o111) == 0 {
        return false;
    }
    let Ok(actual_bytes) = std::fs::read(path) else {
        return false;
    };
    sha256_hex(&actual_bytes) == sha256_hex(expected_bytes)
}

#[cfg(target_os = "linux")]
pub fn is_net_helper_installed_and_verified(expected_nfqws_sha256: &str) -> bool {
    use std::path::Path;

    let Ok(rendered_helper) = render_net_helper_script(expected_nfqws_sha256) else {
        return false;
    };
    verify_root_owned_file_digest(
        Path::new(VANE_NET_HELPER_PATH),
        rendered_helper.as_bytes(),
        true,
    ) && verify_root_owned_file_digest(
        Path::new(POLKIT_POLICY_PATH),
        POLKIT_POLICY_TEMPLATE.as_bytes(),
        false,
    ) && verify_root_owned_file_digest(
        Path::new(POLKIT_RULES_PATH),
        POLKIT_RULES_TEMPLATE.as_bytes(),
        false,
    )
}

#[cfg(target_os = "linux")]
pub fn is_any_verified_net_helper_installed() -> bool {
    embedded_linux_nfqws_sha256()
        .is_some_and(|digest| is_net_helper_installed_and_verified(&digest))
}

#[cfg(not(target_os = "linux"))]
pub fn is_any_verified_net_helper_installed() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::linux::{
        build_linux_filter_plan, LinuxFilterIntent, LinuxHostlistMode, LinuxPlatformCapabilities,
        LinuxRuleOwnership,
    };

    const DUMMY_SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn sample_plan(backend: LinuxFirewallBackend, ipv6_available: bool) -> LinuxFilterPlan {
        let caps = LinuxPlatformCapabilities {
            nftables_available: backend == LinuxFirewallBackend::Nftables,
            nft_atomic_batch: backend == LinuxFirewallBackend::Nftables,
            iptables_available: true,
            ip6tables_available: ipv6_available,
            nfqueue_available: true,
            comment_match_available: true,
            ipv6_available,
            effective_uid: 1000,
            has_required_privileges: true,
        };
        let ownership =
            LinuxRuleOwnership::new("inst-12345678", "engine-1234", 1, 2, "fp123", 4242);
        let intent = LinuxFilterIntent::from_specs(
            Some("80,443,8080-8090"),
            Some("443"),
            LinuxHostlistMode::All,
        );
        build_linux_filter_plan(ownership, &intent, &caps)
    }

    #[test]
    fn helper_template_contains_no_free_form_commands_or_adm_group() {
        assert!(!NET_HELPER_TEMPLATE.contains("apply-nft"));
        assert!(!NET_HELPER_TEMPLATE.contains("apply-iptables-batch"));
        assert!(!NET_HELPER_TEMPLATE.contains("apply-iptables-cleanup"));
        assert!(!NET_HELPER_TEMPLATE.contains("eval "));
        assert!(!POLKIT_RULES_TEMPLATE.contains("\"adm\""));
        assert!(!POLKIT_RULES_TEMPLATE.contains("'adm'"));
        assert!(POLKIT_RULES_TEMPLATE
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .all(|line| !line.contains("adm")));
        assert!(POLKIT_RULES_TEMPLATE.contains("wheel"));
        assert!(POLKIT_RULES_TEMPLATE.contains("sudo"));
        assert!(POLKIT_RULES_TEMPLATE.contains("subject.local"));
        assert!(POLKIT_RULES_TEMPLATE.contains("subject.active"));
        assert!(POLKIT_POLICY_TEMPLATE.contains("auth_admin_keep"));
        assert!(POLKIT_POLICY_TEMPLATE.contains(VANE_NET_HELPER_PATH));
    }

    #[test]
    fn rendered_helper_embeds_sha256_and_stays_under_32kib() {
        let rendered = render_net_helper_script(DUMMY_SHA256).expect("valid sha256");
        assert!(rendered.contains(DUMMY_SHA256));
        assert!(!rendered.contains(EXPECTED_SHA256_PLACEHOLDER));
        assert!(rendered.len() < 32_768);
        assert!(render_net_helper_script("not-a-hash").is_err());
    }

    #[test]
    fn parameter_validators_reject_injection_and_bad_prefixes() {
        assert!(is_valid_filter_table_name("vane_tbl_inst-123"));
        assert!(!is_valid_filter_table_name("mangle"));
        assert!(!is_valid_filter_table_name("vane_tbl_a;id"));
        assert!(!is_valid_filter_table_name("vane_tbl_ab"));
        assert!(!is_valid_filter_table_name("vane_tbl_a b"));

        assert!(is_valid_filter_chain_name("vane_chn_engine-1_g1"));
        assert!(!is_valid_filter_chain_name("OUTPUT"));
        assert!(!is_valid_filter_chain_name("vane_chn_x\"y"));
        assert!(!is_valid_filter_chain_name("vane_chain_owned"));
        assert!(!is_valid_filter_chain_name("vane_chn_12345678901234567890"));

        assert!(is_valid_killswitch_table_name("vane_ks_inst123"));
        assert!(!is_valid_killswitch_table_name("vane_tbl_inst123"));
        assert!(!is_valid_killswitch_table_name("vane_ks_a/b"));

        assert!(is_valid_dns_nat_table_name("vane_dns_nat_12345"));
        assert!(!is_valid_dns_nat_table_name("vane_dns_nat_abc"));
        assert!(!is_valid_dns_nat_table_name("vane_dns_nat_"));
    }

    #[test]
    fn multiport_chunking_counts_ranges_as_two_slots() {
        let mut ranges: Vec<PortRange> = (1..=14)
            .map(|port| PortRange {
                start: port,
                end: port,
            })
            .collect();
        ranges.push(PortRange {
            start: 8000,
            end: 8010,
        });
        let chunks = chunk_iptables_multiport_ranges(&ranges);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), 14);
        assert_eq!(chunks[1].len(), 1);
    }

    #[test]
    fn typed_command_builders_emit_exact_helper_arguments() {
        let plan = sample_plan(LinuxFirewallBackend::Nftables, true);
        let apply = build_filter_apply_command(&plan).expect("apply cmd");
        assert_eq!(apply.program, VANE_NET_HELPER_PATH);
        assert_eq!(
            apply.args,
            vec![
                "filter-apply",
                "nft",
                "vane_tbl_inst-123_g1",
                "vane_chn_engine-1_g1",
                "4242",
                "1",
                "80,443,8080-8090",
                "443",
            ]
        );

        let cleanup = build_filter_cleanup_command(
            LinuxFirewallBackend::Iptables,
            "vane_tbl_inst-123",
            "vane_chn_engine-1_g1",
            true,
        )
        .expect("cleanup cmd");
        assert_eq!(
            cleanup.args,
            vec![
                "filter-cleanup",
                "iptables",
                "vane_tbl_inst-123",
                "vane_chn_engine-1_g1",
                "1"
            ]
        );

        assert!(
            build_dns_nat_apply_command(LinuxFirewallBackend::Nftables, "vane_dns_nat_1", 53)
                .is_err()
        );
        assert!(build_stage_nfqws_command(Vec::new()).is_err());
        assert!(build_stage_nfqws_command(vec![0u8; MAX_NFQWS_STAGE_BYTES + 1]).is_err());
    }

    #[cfg(target_os = "linux")]
    mod posix_sh_tests {
        use super::*;
        use std::os::unix::fs::PermissionsExt;
        use std::path::{Path, PathBuf};
        use std::process::{Command, Stdio};
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(0);

        struct TempHarness {
            dir: PathBuf,
            bin_dir: PathBuf,
            stage_dir: PathBuf,
            log_file: PathBuf,
            helper_path: PathBuf,
            disable_ipv6_file: PathBuf,
        }

        impl TempHarness {
            fn new(expected_sha256: &str, ipv6_disabled: &str) -> Self {
                let dir = std::env::temp_dir().join(format!(
                    "vane-net-helper-test-{}-{}",
                    std::process::id(),
                    SEQ.fetch_add(1, Ordering::Relaxed)
                ));
                let bin_dir = dir.join("bin");
                let stage_dir = dir.join("stage");
                let log_file = dir.join("calls.log");
                let disable_ipv6_file = dir.join("disable_ipv6");
                std::fs::create_dir_all(&bin_dir).unwrap();
                std::fs::create_dir_all(&stage_dir).unwrap();
                std::fs::write(&disable_ipv6_file, ipv6_disabled).unwrap();
                std::fs::write(&log_file, "").unwrap();

                let rendered = render_net_helper_script(expected_sha256).unwrap();
                let helper_path = dir.join("vane-net-helper.sh");
                let patched = rendered
                    .replace(
                        "PATH=\"/usr/sbin:/sbin:/usr/bin:/bin\"",
                        &format!("PATH=\"{}:/usr/bin:/bin\"", bin_dir.display()),
                    )
                    .replace(
                        "STAGE_DIR=\"/var/lib/vane\"",
                        &format!("STAGE_DIR=\"{}\"", stage_dir.display()),
                    )
                    .replace(
                        "STAGED_NFQWS_PATH=\"/var/lib/vane/nfqws-x86_64-unknown-linux-gnu\"",
                        &format!(
                            "STAGED_NFQWS_PATH=\"{}/nfqws-x86_64-unknown-linux-gnu\"",
                            stage_dir.display()
                        ),
                    )
                    .replace(
                        "/proc/sys/net/ipv6/conf/all/disable_ipv6",
                        &disable_ipv6_file.display().to_string(),
                    );
                std::fs::write(&helper_path, patched).unwrap();
                std::fs::set_permissions(&helper_path, std::fs::Permissions::from_mode(0o755))
                    .unwrap();

                Self {
                    dir,
                    bin_dir,
                    stage_dir,
                    log_file,
                    helper_path,
                    disable_ipv6_file,
                }
            }

            fn write_shim(&self, name: &str, body: &str) {
                let path = self.bin_dir.join(name);
                std::fs::write(&path, body).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }

            fn run(&self, args: &[&str], stdin_bytes: Option<&[u8]>) -> std::process::Output {
                self.run_with_env(args, stdin_bytes, &[])
            }

            fn run_with_env(
                &self,
                args: &[&str],
                stdin_bytes: Option<&[u8]>,
                extra_env: &[(&str, &str)],
            ) -> std::process::Output {
                let mut cmd = Command::new("/bin/sh");
                cmd.arg(&self.helper_path)
                    .args(args)
                    .env_remove("PKEXEC_UID")
                    .env_remove("SUDO_UID")
                    .env("VANE_TEST_LOG", &self.log_file)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                for (key, value) in extra_env {
                    cmd.env(key, value);
                }
                if stdin_bytes.is_some() {
                    cmd.stdin(Stdio::piped());
                } else {
                    cmd.stdin(Stdio::null());
                }
                let mut child = cmd.spawn().unwrap();
                if let Some(bytes) = stdin_bytes {
                    use std::io::Write;
                    child.stdin.take().unwrap().write_all(bytes).unwrap();
                }
                child.wait_with_output().unwrap()
            }

            fn log(&self) -> String {
                std::fs::read_to_string(&self.log_file).unwrap()
            }

            fn clear_log(&self) {
                std::fs::write(&self.log_file, "").unwrap();
            }
        }

        impl Drop for TempHarness {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }

        fn write_common_stage_shims(harness: &TempHarness) {
            harness.write_shim(
                "install",
                "#!/bin/sh\nlast=\"\"\nfor arg in \"$@\"; do last=\"$arg\"; done\nmkdir -p \"$last\" 2>/dev/null || true\nprintf 'install %s\\n' \"$*\" >> \"$VANE_TEST_LOG\"\n",
            );
            harness.write_shim(
                "chown",
                "#!/bin/sh\nprintf 'chown %s\\n' \"$*\" >> \"$VANE_TEST_LOG\"\n",
            );
            harness.write_shim(
                "setcap",
                "#!/bin/sh\nprintf 'setcap %s\\n' \"$*\" >> \"$VANE_TEST_LOG\"\n",
            );
        }

        #[test]
        fn rendered_helper_passes_posix_sh_syntax_check() {
            let harness = TempHarness::new(DUMMY_SHA256, "0\n");
            let output = Command::new("/bin/sh")
                .arg("-n")
                .arg(&harness.helper_path)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "sh -n failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        #[test]
        fn helper_rejects_free_form_subcommands_and_smuggled_args() {
            let harness = TempHarness::new(DUMMY_SHA256, "0\n");
            for bad_args in [
                vec!["apply-nft"],
                vec!["apply-iptables-batch"],
                vec!["apply-iptables-cleanup"],
                vec![
                    "filter-apply",
                    "nft",
                    "vane_tbl_abc",
                    "vane_chn_abc",
                    "4242",
                    "0",
                    "-",
                    "-",
                ],
                vec![
                    "filter-apply",
                    "nft",
                    "vane_tbl_abc;id",
                    "vane_chn_abc",
                    "4242",
                    "0",
                    "443",
                    "-",
                ],
                vec![
                    "filter-apply",
                    "iptables",
                    "vane_tbl_abc",
                    "Vane OUTPUT",
                    "4242",
                    "0",
                    "443",
                    "-",
                ],
                vec![
                    "filter-apply",
                    "nft",
                    "vane_tbl_abc",
                    "vane_chn_abc",
                    "042",
                    "0",
                    "443",
                    "-",
                ],
                vec![
                    "filter-apply",
                    "nft",
                    "vane_tbl_abc",
                    "vane_chn_abc",
                    "70000",
                    "0",
                    "443",
                    "-",
                ],
                vec!["dns-nat-apply", "nft", "vane_dns_nat_1", "53"],
                vec!["killswitch-apply", "nft", "vane_ks_123", "notnum"],
                vec!["stage-nfqws", DUMMY_SHA256],
            ] {
                let out = harness.run(&bad_args, None);
                assert!(
                    !out.status.success(),
                    "expected rejection for args {bad_args:?}"
                );
            }
        }

        #[test]
        fn nft_filter_apply_emits_lo_return_mark_accept_and_ipv6() {
            let harness = TempHarness::new(DUMMY_SHA256, "0\n");
            harness.write_shim(
                "nft",
                "#!/bin/sh\n{ printf 'NFT_CALL %s\\n' \"$*\"; cat; } >> \"$VANE_TEST_LOG\"\n",
            );
            let out = harness.run(
                &[
                    "filter-apply",
                    "nft",
                    "vane_tbl_inst-123",
                    "vane_chn_eng-1_g1",
                    "4242",
                    "1",
                    "80,443,8080-8090",
                    "443",
                ],
                None,
            );
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let log = harness.log();
            assert!(log.contains("oifname \"lo\" return"));
            assert!(log.contains("meta mark & 0x40000000 != 0 accept"));
            assert!(log.contains(
                "ip daddr { 1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4 } tcp dport { 443, 853 } return"
            ));
            assert!(log.contains("ip6 daddr { 2606:4700:4700::1111, 2606:4700:4700::1001, 2001:4860:4860::8888, 2001:4860:4860::8844 } tcp dport { 443, 853 } return"));
            assert!(log.contains("add table ip6 vane_tbl_inst-123"));
            assert!(log.contains("tcp dport { 80, 443, 8080-8090 } queue num 4242 bypass"));
            assert!(log.contains("udp dport { 443 } queue num 4242 bypass"));
        }

        #[test]
        fn iptables_filter_apply_chunks_multiport_to_fifteen_slots() {
            let harness = TempHarness::new(DUMMY_SHA256, "1\n");
            harness.write_shim(
                "iptables",
                "#!/bin/sh\nprintf 'IPT %s\\n' \"$*\" >> \"$VANE_TEST_LOG\"\n",
            );
            let out = harness.run(
                &[
                    "filter-apply",
                    "iptables",
                    "vane_tbl_inst-123",
                    "vane_chn_eng-1_g1",
                    "4242",
                    "1",
                    "1,2,3,4,5,6,7,8,9,10,11,12,13,14,8000-8010",
                    "-",
                ],
                None,
            );
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let log = harness.log();
            assert!(log.contains("-o lo -j RETURN"));
            assert!(log.contains("-d 1.1.1.1 -p tcp --dport 443 -j RETURN"));
            assert!(log.contains("-d 8.8.8.8 -p tcp --dport 443 -j RETURN"));
            let multiport_lines: Vec<&str> = log
                .lines()
                .filter(|line| line.contains("--dports"))
                .collect();
            assert_eq!(multiport_lines.len(), 2);
            assert!(multiport_lines[0].contains("--dports 1,2,3,4,5,6,7,8,9,10,11,12,13,14 "));
            assert!(multiport_lines[1].contains("--dports 8000:8010 "));
        }

        #[test]
        fn killswitch_apply_allows_full_ipv4_loopback_subnet_for_systemd_resolved() {
            let harness = TempHarness::new(DUMMY_SHA256, "1\n");
            harness.write_shim(
                "nft",
                "#!/bin/sh\n{ printf 'NFT_CALL %s\\n' \"$*\"; cat; } >> \"$VANE_TEST_LOG\"\n",
            );
            let nft_out = harness.run(&["killswitch-apply", "nft", "vane_ks_123", "7"], None);
            assert!(nft_out.status.success());
            let nft_log = harness.log();
            assert!(nft_log.contains("ip daddr 127.0.0.0/8 udp dport 53 accept"));
            assert!(nft_log.contains("ip daddr 127.0.0.0/8 tcp dport 53 accept"));

            harness.clear_log();
            harness.write_shim(
                "iptables",
                "#!/bin/sh\nprintf 'IPT %s\\n' \"$*\" >> \"$VANE_TEST_LOG\"\n",
            );
            let ipt_out = harness.run(&["killswitch-apply", "iptables", "vane_ks_123", "7"], None);
            assert!(ipt_out.status.success());
            let ipt_log = harness.log();
            assert!(ipt_log.contains("-d 127.0.0.0/8 -p udp --dport 53 -j ACCEPT"));
            assert!(ipt_log.contains("-d 127.0.0.0/8 -p tcp --dport 53 -j ACCEPT"));
        }

        #[test]
        fn nft_cleanup_ignores_enoent_but_propagates_permission_error() {
            let harness = TempHarness::new(DUMMY_SHA256, "0\n");
            harness.write_shim(
                "nft",
                "#!/bin/sh\ncat >/dev/null\nprintf 'Error: No such file or directory\\n' >&2\nexit 1\n",
            );
            let enoent_out = harness.run(
                &[
                    "filter-cleanup",
                    "nft",
                    "vane_tbl_inst-123",
                    "vane_chn_eng-1_g1",
                    "1",
                ],
                None,
            );
            assert!(enoent_out.status.success());

            harness.write_shim(
                "nft",
                "#!/bin/sh\ncat >/dev/null\nprintf 'Error: Operation not permitted\\n' >&2\nexit 1\n",
            );
            let perm_out = harness.run(
                &[
                    "filter-cleanup",
                    "nft",
                    "vane_tbl_inst-123",
                    "vane_chn_eng-1_g1",
                    "1",
                ],
                None,
            );
            assert!(!perm_out.status.success());
            assert!(String::from_utf8_lossy(&perm_out.stderr).contains("Operation not permitted"));
        }

        #[test]
        fn stage_nfqws_verifies_hash_caps_size_and_sets_ep_only() {
            let payload = b"fake-nfqws-binary-payload";
            let expected = sha256_hex(payload);
            let harness = TempHarness::new(&expected, "0\n");
            write_common_stage_shims(&harness);

            let ok_out = harness.run(&["stage-nfqws"], Some(payload));
            assert!(
                ok_out.status.success(),
                "{}",
                String::from_utf8_lossy(&ok_out.stderr)
            );
            let log = harness.log();
            assert!(log.contains("cap_net_admin,cap_net_raw=ep"));
            assert!(!log.contains("+eip"));
            assert!(!log.contains("=eip"));
            let staged = harness.stage_dir.join("nfqws-x86_64-unknown-linux-gnu");
            assert_eq!(std::fs::read(&staged).unwrap(), payload);
            assert_eq!(
                std::fs::metadata(&harness.stage_dir)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o750
            );
            assert_eq!(
                std::fs::metadata(&staged).unwrap().permissions().mode() & 0o777,
                0o550
            );

            // Mismatch hash must fail and leave no temp file behind
            let bad_out = harness.run(&["stage-nfqws"], Some(b"tampered"));
            assert!(!bad_out.status.success());
            let leftover: Vec<_> = std::fs::read_dir(&harness.stage_dir)
                .unwrap()
                .filter_map(|entry| entry.ok())
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".nfqws-stage")
                })
                .collect();
            assert!(leftover.is_empty());

            // Oversized payload must fail
            let oversized = vec![b'A'; MAX_NFQWS_STAGE_BYTES + 1];
            let big_out = harness.run(&["stage-nfqws"], Some(&oversized));
            assert!(!big_out.status.success());
            assert!(Path::new(&harness.disable_ipv6_file).exists());
        }

        #[test]
        fn stage_nfqws_restricts_permissions_to_0750_and_0550_and_resolves_invoking_group() {
            let payload = b"fake-nfqws-binary-group-test";
            let expected = sha256_hex(payload);

            // (a) user in wheel -> 0:wheel
            let harness = TempHarness::new(&expected, "0\n");
            write_common_stage_shims(&harness);
            harness.write_shim(
                "getent",
                "#!/bin/sh\ncase \"$1:$2\" in\n  passwd:1000) printf 'alice:x:1000:1000::/home/alice:/bin/sh\\n' ;;\n  group:wheel) printf 'wheel:x:10:alice\\n' ;;\n  *) exit 2 ;;\nesac\n",
            );
            harness.write_shim(
                "id",
                "#!/bin/sh\ncase \"$1:$2\" in\n  -Gn:alice) printf 'alice wheel\\n' ;;\n  -g:alice) printf '1000\\n' ;;\n  *) exit 1 ;;\nesac\n",
            );
            let out =
                harness.run_with_env(&["stage-nfqws"], Some(payload), &[("PKEXEC_UID", "1000")]);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let log = harness.log();
            assert!(
                log.contains(&format!("chown 0:wheel {}", harness.stage_dir.display())),
                "{log}"
            );
            assert!(log.contains("chown 0:wheel "), "{log}");
            let staged = harness.stage_dir.join("nfqws-x86_64-unknown-linux-gnu");
            assert_eq!(
                std::fs::metadata(&harness.stage_dir)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o750
            );
            assert_eq!(
                std::fs::metadata(&staged).unwrap().permissions().mode() & 0o777,
                0o550
            );

            // (b) user in sudo (no wheel) -> 0:sudo
            harness.clear_log();
            harness.write_shim(
                "getent",
                "#!/bin/sh\ncase \"$1:$2\" in\n  passwd:1000) printf 'bob:x:1000:1000::/home/bob:/bin/sh\\n' ;;\n  group:sudo) printf 'sudo:x:27:bob\\n' ;;\n  *) exit 2 ;;\nesac\n",
            );
            harness.write_shim(
                "id",
                "#!/bin/sh\ncase \"$1:$2\" in\n  -Gn:bob) printf 'bob sudo\\n' ;;\n  -g:bob) printf '1000\\n' ;;\n  *) exit 1 ;;\nesac\n",
            );
            let out =
                harness.run_with_env(&["stage-nfqws"], Some(payload), &[("PKEXEC_UID", "1000")]);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(harness.log().contains("chown 0:sudo "), "{}", harness.log());

            // (c) user in neither -> primary GID 0:1000
            harness.clear_log();
            harness.write_shim(
                "getent",
                "#!/bin/sh\ncase \"$1:$2\" in\n  passwd:1000) printf 'carol:x:1000:1000::/home/carol:/bin/sh\\n' ;;\n  *) exit 2 ;;\nesac\n",
            );
            harness.write_shim(
                "id",
                "#!/bin/sh\ncase \"$1:$2\" in\n  -Gn:carol) printf 'carol users\\n' ;;\n  -g:carol) printf '1000\\n' ;;\n  *) exit 1 ;;\nesac\n",
            );
            let out =
                harness.run_with_env(&["stage-nfqws"], Some(payload), &[("PKEXEC_UID", "1000")]);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(harness.log().contains("chown 0:1000 "), "{}", harness.log());

            // (d) no PKEXEC_UID/SUDO_UID and no wheel/sudo -> 0:0
            harness.clear_log();
            harness.write_shim("getent", "#!/bin/sh\nexit 2\n");
            let out = harness.run_with_env(&["stage-nfqws"], Some(payload), &[]);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(harness.log().contains("chown 0:0 "), "{}", harness.log());
        }
    }
}
