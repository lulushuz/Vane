#[cfg(target_os = "linux")]
use crate::platform::linux::command::SystemLinuxCommandRunner;
#[cfg(any(test, target_os = "linux"))]
use crate::platform::linux::command::{LinuxCommandRunner, LinuxCommandSpec};
use crate::platform::linux::ownership::LinuxRuleOwnership;
use crate::platform::linux::LinuxPlatformError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tauri::{AppHandle, Manager};

const LINUX_FILTER_METADATA_FILE: &str = "linux-engine-filter.json";
#[cfg(any(test, target_os = "linux"))]
const STDERR_SUMMARY_LIMIT: usize = 512;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedLinuxFilterMetadata {
    pub schema_version: u8,
    pub installation_id: String,
    pub instance_id: String,
    pub generation: u64,
    pub config_revision: u64,
    pub config_fingerprint: String,
    pub backend: String,
    pub queue_number: u16,
    pub table_name: String,
    pub chain_name: String,
    pub created_at: String,
    #[serde(default)]
    pub engine_pid: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxFilterRecoveryOutcome {
    NoMetadata,
    Recovered,
}

fn filter_metadata_file_path(app: &AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map(|dir| dir.join(LINUX_FILTER_METADATA_FILE))
        .map_err(|e| format!("AppData dir resolve error: {e}"))
}

pub fn save_linux_filter_metadata(
    app: &AppHandle,
    ownership: &LinuxRuleOwnership,
    backend: &str,
) -> Result<(), String> {
    let path = filter_metadata_file_path(app)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let payload = PersistedLinuxFilterMetadata {
        schema_version: 1,
        installation_id: ownership.installation_id.clone(),
        instance_id: ownership.instance_id.clone(),
        generation: ownership.generation,
        config_revision: ownership.config_revision,
        config_fingerprint: ownership.config_fingerprint.clone(),
        backend: backend.to_string(),
        queue_number: ownership.queue_number,
        table_name: ownership.table_name.clone(),
        chain_name: ownership.chain_name.clone(),
        created_at: format!("{now}"),
        engine_pid: None,
    };
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| format!("Linux filter metadata serialization error: {e}"))?;
    crate::settings::atomic_replace_bytes(&path, &bytes)
        .map_err(|e| format!("Linux filter metadata persistence error: {e}"))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn update_linux_filter_engine_pid(app: &AppHandle, pid: u32) -> Result<(), String> {
    let path = filter_metadata_file_path(app)?;
    if !path.exists() {
        return Ok(());
    }
    let bytes = std::fs::read(&path)
        .map_err(|e| format!("Linux filter metadata read error for PID update: {e}"))?;
    let mut payload: PersistedLinuxFilterMetadata = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Linux filter metadata parse error for PID update: {e}"))?;
    payload.engine_pid = Some(pid);
    let updated = serde_json::to_vec_pretty(&payload)
        .map_err(|e| format!("Linux filter metadata serialization error: {e}"))?;
    crate::settings::atomic_replace_bytes(&path, &updated)
        .map_err(|e| format!("Linux filter metadata PID persistence error: {e}"))
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) fn is_owned_nfqws_cmdline(cmdline: &[u8]) -> bool {
    let Some(arg0) = cmdline.split(|&b| b == 0).next() else {
        return false;
    };
    let Ok(arg0_str) = std::str::from_utf8(arg0) else {
        return false;
    };
    let base = arg0_str.rsplit('/').next().unwrap_or(arg0_str);
    base == "nfqws" || base.starts_with("nfqws-")
}

#[cfg(target_os = "linux")]
fn terminate_orphan_nfqws_pid(pid: u32) {
    let Ok(safe_pid) = libc::pid_t::try_from(pid) else {
        return;
    };
    if safe_pid <= 0 {
        return;
    }
    let cmdline_path = format!("/proc/{safe_pid}/cmdline");
    let Ok(cmdline) = std::fs::read(&cmdline_path) else {
        return;
    };
    if !is_owned_nfqws_cmdline(&cmdline) {
        tracing::info!(
            pid,
            "Skipping orphan PID termination because /proc cmdline does not match nfqws."
        );
        return;
    }
    let term_rc = unsafe { libc::kill(safe_pid, libc::SIGTERM) };
    if term_rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            tracing::warn!(pid, %err, "Failed to send SIGTERM to orphan nfqws process.");
        }
        return;
    }
    for _ in 0..6 {
        std::thread::sleep(std::time::Duration::from_millis(50));
        let alive = unsafe { libc::kill(safe_pid, 0) == 0 };
        if !alive {
            return;
        }
    }
    let kill_rc = unsafe { libc::kill(safe_pid, libc::SIGKILL) };
    if kill_rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            tracing::warn!(pid, %err, "Failed to send SIGKILL to orphan nfqws process.");
        }
    }
}

fn clear_metadata_path(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Linux filter metadata clear error: {e}")),
    }
}

pub fn clear_linux_filter_metadata(app: &AppHandle) -> Result<(), String> {
    clear_metadata_path(&filter_metadata_file_path(app)?)
}

#[cfg(any(test, target_os = "linux"))]
fn recovery_commands_with_mode(
    meta: &PersistedLinuxFilterMetadata,
    batched_linux: bool,
) -> Result<Vec<LinuxCommandSpec>, LinuxPlatformError> {
    use crate::platform::linux::filter_plan::LinuxFirewallBackend;
    use crate::platform::linux::helper;

    if !helper::is_valid_filter_table_name(&meta.table_name) {
        return Err(LinuxPlatformError::RecoveryFailed(format!(
            "Unsafe table identifier in metadata: {:?}",
            meta.table_name
        )));
    }
    if !helper::is_valid_filter_chain_name(&meta.chain_name) {
        return Err(LinuxPlatformError::RecoveryFailed(format!(
            "Unsafe chain identifier in metadata: {:?}",
            meta.chain_name
        )));
    }
    let backend = match meta.backend.as_str() {
        "nftables" => LinuxFirewallBackend::Nftables,
        "iptables" => LinuxFirewallBackend::Iptables,
        other => {
            return Err(LinuxPlatformError::RecoveryFailed(format!(
                "Unsupported persisted firewall backend: {other}"
            )));
        }
    };
    if !batched_linux {
        return Err(LinuxPlatformError::RecoveryFailed(
            "Vane privileged network helper is required for Linux filter recovery.".into(),
        ));
    }
    let cmd =
        helper::build_filter_cleanup_command(backend, &meta.table_name, &meta.chain_name, true)
            .map_err(|error| LinuxPlatformError::RecoveryFailed(error.to_string()))?;
    Ok(vec![cmd])
}

#[cfg(any(test, target_os = "linux"))]
fn summarize(stderr: &[u8]) -> String {
    String::from_utf8_lossy(stderr)
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(STDERR_SUMMARY_LIMIT)
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(any(test, target_os = "linux"))]
fn recover_orphan_at_path(
    path: &Path,
    active_installation_id: &str,
    runner: &dyn LinuxCommandRunner,
    batched_linux: bool,
) -> Result<LinuxFilterRecoveryOutcome, LinuxPlatformError> {
    if !path.exists() {
        return Ok(LinuxFilterRecoveryOutcome::NoMetadata);
    }
    let bytes = std::fs::read(path).map_err(|error| {
        LinuxPlatformError::MetadataFailure(format!("Orphan metadata read failed: {error}"))
    })?;
    let meta: PersistedLinuxFilterMetadata = serde_json::from_slice(&bytes).map_err(|error| {
        LinuxPlatformError::MetadataFailure(format!("Orphan metadata is malformed: {error}"))
    })?;
    if meta.installation_id != active_installation_id {
        return Err(LinuxPlatformError::OwnershipMismatch {
            expected: active_installation_id.to_string(),
            found: meta.installation_id,
        });
    }

    let commands = recovery_commands_with_mode(&meta, batched_linux)?;
    #[cfg(target_os = "linux")]
    if let Some(pid) = meta.engine_pid {
        terminate_orphan_nfqws_pid(pid);
    }
    for command in &commands {
        let context = format!(
            "backend={} program={} args={:?}",
            meta.backend, command.program, command.args
        );
        let output = runner.run(command).map_err(|error| {
            LinuxPlatformError::RecoveryFailed(format!("{context} io_error={error}"))
        })?;
        match output.exit_code {
            Some(0) => {}
            Some(code) => {
                return Err(LinuxPlatformError::RecoveryFailed(format!(
                    "{context} exit_code={code} stderr={:?}",
                    summarize(&output.stderr)
                )));
            }
            None => {
                return Err(LinuxPlatformError::RecoveryFailed(format!(
                    "{context} exit_code=signal stderr={:?}",
                    summarize(&output.stderr)
                )));
            }
        }
    }

    clear_metadata_path(path).map_err(|error| {
        tracing::error!(
            "Orphan Linux firewall cleanup succeeded, but metadata clear failed: {error}"
        );
        LinuxPlatformError::MetadataFailure(error)
    })?;
    Ok(LinuxFilterRecoveryOutcome::Recovered)
}

pub fn recover_orphan_linux_filter_rules(
    app: &AppHandle,
    active_installation_id: &str,
) -> Result<LinuxFilterRecoveryOutcome, LinuxPlatformError> {
    let path = filter_metadata_file_path(app).map_err(LinuxPlatformError::MetadataFailure)?;
    #[cfg(target_os = "linux")]
    {
        let batched_linux = crate::platform::linux::helper::is_any_verified_net_helper_installed();
        recover_orphan_at_path(
            &path,
            active_installation_id,
            &SystemLinuxCommandRunner,
            batched_linux,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, active_installation_id);
        Ok(LinuxFilterRecoveryOutcome::NoMetadata)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::linux::command::test_support::FakeLinuxCommandRunner;
    use crate::platform::linux::command::LinuxCommandOutput;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "vane-linux-recovery-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn metadata() -> PersistedLinuxFilterMetadata {
        PersistedLinuxFilterMetadata {
            schema_version: 1,
            installation_id: "owned-installation".into(),
            instance_id: "instance".into(),
            generation: 1,
            config_revision: 2,
            config_fingerprint: "fingerprint".into(),
            backend: "nftables".into(),
            queue_number: 4242,
            table_name: "vane_tbl_owned".into(),
            chain_name: "vane_chn_owned".into(),
            created_at: "0".into(),
            engine_pid: None,
        }
    }

    fn write_metadata(path: &Path) {
        std::fs::write(path, serde_json::to_vec_pretty(&metadata()).unwrap()).unwrap();
    }

    fn output(
        code: i32,
        stderr: &str,
    ) -> Result<LinuxCommandOutput, crate::platform::linux::LinuxCommandRunError> {
        Ok(LinuxCommandOutput {
            exit_code: Some(code),
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
        })
    }

    #[test]
    fn orphan_recovery_command_failure_preserves_metadata() {
        let directory = TestDirectory::new();
        let path = directory.0.join(LINUX_FILTER_METADATA_FILE);
        write_metadata(&path);
        let runner = FakeLinuxCommandRunner::new(vec![output(1, "denied")]);
        assert!(recover_orphan_at_path(&path, "owned-installation", &runner, true).is_err());
        assert!(path.exists());
    }

    #[test]
    fn orphan_recovery_success_clears_metadata() {
        let directory = TestDirectory::new();
        let path = directory.0.join(LINUX_FILTER_METADATA_FILE);
        write_metadata(&path);
        let runner = FakeLinuxCommandRunner::success(1);
        assert_eq!(
            recover_orphan_at_path(&path, "owned-installation", &runner, true).unwrap(),
            LinuxFilterRecoveryOutcome::Recovered
        );
        assert!(!path.exists());
    }

    #[test]
    fn orphan_recovery_requires_batched_helper_mode() {
        let directory = TestDirectory::new();
        let path = directory.0.join(LINUX_FILTER_METADATA_FILE);
        write_metadata(&path);
        let runner = FakeLinuxCommandRunner::success(0);
        assert!(matches!(
            recover_orphan_at_path(&path, "owned-installation", &runner, false),
            Err(LinuxPlatformError::RecoveryFailed(_))
        ));
        assert!(runner.commands().is_empty());
        assert!(path.exists());
    }

    #[test]
    fn orphan_recovery_malformed_metadata_is_preserved() {
        let directory = TestDirectory::new();
        let path = directory.0.join(LINUX_FILTER_METADATA_FILE);
        std::fs::write(&path, b"{malformed").unwrap();
        let runner = FakeLinuxCommandRunner::success(0);
        assert!(matches!(
            recover_orphan_at_path(&path, "owned-installation", &runner, false),
            Err(LinuxPlatformError::MetadataFailure(_))
        ));
        assert!(path.exists());
    }

    #[test]
    fn orphan_recovery_ownership_mismatch_runs_no_command() {
        let directory = TestDirectory::new();
        let path = directory.0.join(LINUX_FILTER_METADATA_FILE);
        write_metadata(&path);
        let runner = FakeLinuxCommandRunner::success(0);
        assert!(matches!(
            recover_orphan_at_path(&path, "foreign-installation", &runner, false),
            Err(LinuxPlatformError::OwnershipMismatch { .. })
        ));
        assert!(runner.commands().is_empty());
        assert!(path.exists());
    }

    #[test]
    fn orphan_recovery_rejects_unsafe_identifiers() {
        let directory = TestDirectory::new();
        let path = directory.0.join(LINUX_FILTER_METADATA_FILE);
        let mut meta = metadata();
        meta.table_name = "owned; rm -rf /".into();
        std::fs::write(&path, serde_json::to_vec_pretty(&meta).unwrap()).unwrap();
        let runner = FakeLinuxCommandRunner::success(0);
        assert!(matches!(
            recover_orphan_at_path(&path, "owned-installation", &runner, true),
            Err(LinuxPlatformError::RecoveryFailed(_))
        ));
        assert!(runner.commands().is_empty());
        assert!(path.exists());

        for (bad_table, bad_chain) in [
            ("mangle", "vane_chn_owned"),
            ("vane_tbl_owned", "OUTPUT"),
            ("vane_tbl_owned", "vane_chain_owned"),
            ("vane_tbl_ab", "vane_chn_owned"),
            ("vane_tbl_owned", "vane_chn_12345678901234567890"),
        ] {
            let mut m = metadata();
            m.table_name = bad_table.into();
            m.chain_name = bad_chain.into();
            std::fs::write(&path, serde_json::to_vec_pretty(&m).unwrap()).unwrap();
            let runner = FakeLinuxCommandRunner::success(0);
            assert!(matches!(
                recover_orphan_at_path(&path, "owned-installation", &runner, true),
                Err(LinuxPlatformError::RecoveryFailed(_))
            ));
            assert!(runner.commands().is_empty());
        }
    }

    #[test]
    fn orphan_recovery_batched_mode_uses_single_filter_cleanup_call() {
        for (backend, expected_arg) in [("nftables", "nft"), ("iptables", "iptables")] {
            let directory = TestDirectory::new();
            let path = directory.0.join(LINUX_FILTER_METADATA_FILE);
            let mut meta = metadata();
            meta.backend = backend.into();
            std::fs::write(&path, serde_json::to_vec_pretty(&meta).unwrap()).unwrap();

            let fail_runner = FakeLinuxCommandRunner::new(vec![output(1, "permission denied")]);
            assert!(
                recover_orphan_at_path(&path, "owned-installation", &fail_runner, true).is_err()
            );
            assert!(path.exists());

            let ok_runner = FakeLinuxCommandRunner::success(1);
            assert_eq!(
                recover_orphan_at_path(&path, "owned-installation", &ok_runner, true).unwrap(),
                LinuxFilterRecoveryOutcome::Recovered
            );
            let commands = ok_runner.commands();
            assert_eq!(commands.len(), 1);
            assert_eq!(
                commands[0].program,
                crate::platform::linux::helper::VANE_NET_HELPER_PATH
            );
            assert_eq!(
                commands[0].args,
                vec![
                    "filter-cleanup",
                    expected_arg,
                    "vane_tbl_owned",
                    "vane_chn_owned",
                    "1"
                ]
            );
            assert!(!path.exists());
        }
    }

    #[test]
    fn owned_nfqws_cmdline_matcher_rejects_unrelated_or_recycled_pids() {
        assert!(is_owned_nfqws_cmdline(
            b"/usr/local/libexec/vane/nfqws\0--qnum=4242\0"
        ));
        assert!(is_owned_nfqws_cmdline(
            b"/opt/vane/nfqws-x86_64-unknown-linux-gnu\0--dpi-desync=fake\0"
        ));
        assert!(is_owned_nfqws_cmdline(b"nfqws\0--qnum=1234\0"));
        assert!(!is_owned_nfqws_cmdline(b"/usr/bin/vim\0nfqws\0"));
        assert!(!is_owned_nfqws_cmdline(b"/usr/bin/nfqwshelper\0"));
        assert!(!is_owned_nfqws_cmdline(b""));
    }
}
