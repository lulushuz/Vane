use crate::dns::runtime_config::{DnsConfigFingerprint, DnsConfigRevision};
use serde::{Deserialize, Serialize};
use std::process::Command;
use std::sync::Arc;

const STDERR_LIMIT: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallPlatform {
    Windows,
    Linux,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchOwnership {
    pub installation_id: String,
    pub instance_id: String,
    pub revision: DnsConfigRevision,
    pub fingerprint: DnsConfigFingerprint,
    pub platform: FirewallPlatform,
    pub rule_ids: Vec<String>,
    #[serde(default)]
    pub linux_backend: Option<String>,
}

pub fn kill_switch_linux_table_name(ownership: &KillSwitchOwnership) -> String {
    let base = crate::dns::kill_switch::installation_short_prefix(&ownership.installation_id, 6);
    let rev_part = format!("_r{}", ownership.revision.get());
    let max_base = 20usize.saturating_sub(rev_part.len()).max(1);
    let trimmed_base: String = base.chars().take(max_base).collect();
    let candidate = format!("vane_ks_{trimmed_base}{rev_part}");
    if candidate.len() <= 28 && candidate.len() >= "vane_ks_".len() + 3 {
        candidate
    } else {
        format!("vane_ks_r{:02}", ownership.revision.get() % 100000)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRuleSpec {
    pub name: String,
    pub direction: String,
    pub action: String,
    pub protocol: String,
    pub port: u16,
    pub remote_ip: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallStep {
    AddRule(FirewallRuleSpec),
    RemoveRule(FirewallRuleSpec),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchPlan {
    pub ownership: KillSwitchOwnership,
    pub platform: FirewallPlatform,
    pub apply_steps: Vec<FirewallStep>,
    pub rollback_steps: Vec<FirewallStep>,
    pub remove_steps: Vec<FirewallStep>,
}

pub fn build_kill_switch_plan(
    installation_id: &str,
    instance_id: &str,
    revision: DnsConfigRevision,
    fingerprint: &DnsConfigFingerprint,
    platform: FirewallPlatform,
    enabled: bool,
) -> KillSwitchPlan {
    let inst_prefix = crate::dns::kill_switch::installation_short_prefix(installation_id, 8);
    let instance_prefix = crate::dns::kill_switch::safe_identifier_prefix(instance_id, 8);
    let rev_num = revision.get();
    let names = [
        format!("Vane-DNS-{inst_prefix}-{instance_prefix}-r{rev_num}-AllowUDP"),
        format!("Vane-DNS-{inst_prefix}-{instance_prefix}-r{rev_num}-AllowTCP"),
        format!("Vane-DNS-{inst_prefix}-{instance_prefix}-r{rev_num}-UDP53"),
        format!("Vane-DNS-{inst_prefix}-{instance_prefix}-r{rev_num}-TCP53"),
    ];
    let ownership = KillSwitchOwnership {
        installation_id: installation_id.into(),
        instance_id: instance_id.into(),
        revision,
        fingerprint: fingerprint.clone(),
        platform,
        rule_ids: names.to_vec(),
        linux_backend: None,
    };
    if !enabled {
        return KillSwitchPlan {
            ownership,
            platform,
            apply_steps: Vec::new(),
            rollback_steps: Vec::new(),
            remove_steps: Vec::new(),
        };
    }
    let comment = Some(format!(
        "Vane DNS KillSwitch inst={inst_prefix} rev={rev_num}"
    ));
    let specs = vec![
        FirewallRuleSpec {
            name: names[0].clone(),
            direction: "out".into(),
            action: "allow".into(),
            protocol: "UDP".into(),
            port: 53,
            remote_ip: Some("127.0.0.1".into()),
            comment: comment.clone(),
        },
        FirewallRuleSpec {
            name: names[1].clone(),
            direction: "out".into(),
            action: "allow".into(),
            protocol: "TCP".into(),
            port: 53,
            remote_ip: Some("127.0.0.1".into()),
            comment: comment.clone(),
        },
        FirewallRuleSpec {
            name: names[2].clone(),
            direction: "out".into(),
            action: "block".into(),
            protocol: "UDP".into(),
            port: 53,
            remote_ip: None,
            comment: comment.clone(),
        },
        FirewallRuleSpec {
            name: names[3].clone(),
            direction: "out".into(),
            action: "block".into(),
            protocol: "TCP".into(),
            port: 53,
            remote_ip: None,
            comment,
        },
    ];
    let apply_steps = specs.iter().cloned().map(FirewallStep::AddRule).collect();
    let rollback_steps: Vec<_> = specs
        .into_iter()
        .rev()
        .map(FirewallStep::RemoveRule)
        .collect();
    KillSwitchPlan {
        ownership,
        platform,
        apply_steps,
        remove_steps: rollback_steps.clone(),
        rollback_steps,
    }
}

pub fn rebuild_owned_kill_switch_plan(ownership: &KillSwitchOwnership) -> KillSwitchPlan {
    let mut plan = build_kill_switch_plan(
        &ownership.installation_id,
        &ownership.instance_id,
        ownership.revision,
        &ownership.fingerprint,
        ownership.platform,
        true,
    );
    plan.ownership.linux_backend = ownership.linux_backend.clone();
    plan
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallCommandSpec {
    pub program: String,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallCommandOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FirewallCommandRunError {
    #[error("spawn/wait failed: {0}")]
    Io(String),
}

pub trait FirewallCommandRunner: Send + Sync {
    fn run(
        &self,
        command: &FirewallCommandSpec,
    ) -> Result<FirewallCommandOutput, FirewallCommandRunError>;
}

struct SystemFirewallCommandRunner;

impl FirewallCommandRunner for SystemFirewallCommandRunner {
    fn run(
        &self,
        command: &FirewallCommandSpec,
    ) -> Result<FirewallCommandOutput, FirewallCommandRunError> {
        #[cfg(target_os = "linux")]
        {
            let is_root = unsafe { libc::geteuid() == 0 };
            let is_helper = command.program == crate::platform::linux::helper::VANE_NET_HELPER_PATH;
            let resolved_program = if is_helper {
                std::path::PathBuf::from(&command.program)
            } else {
                crate::security::system_bin::linux_resolve_firewall_tool(&command.program)
                    .map_err(FirewallCommandRunError::Io)?
            };

            let mut process = if !is_root
                && (is_helper
                    || matches!(command.program.as_str(), "iptables" | "ip6tables" | "nft"))
            {
                let pkexec_bin = crate::security::system_bin::linux_pkexec_path()
                    .map_err(FirewallCommandRunError::Io)?;
                let mut cmd = Command::new(pkexec_bin);
                cmd.arg(&resolved_program).args(&command.args);
                cmd
            } else {
                let mut cmd = Command::new(&resolved_program);
                cmd.args(&command.args);
                cmd
            };
            let output = process
                .output()
                .map_err(|error| FirewallCommandRunError::Io(error.to_string()))?;
            Ok(FirewallCommandOutput {
                exit_code: output.status.code(),
                stdout: output.stdout,
                stderr: output.stderr,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            #[cfg(target_os = "windows")]
            let program = if command.program == "netsh" {
                crate::security::system_bin::windows_netsh_path()
            } else {
                std::path::PathBuf::from(&command.program)
            };
            #[cfg(not(target_os = "windows"))]
            let program = std::path::PathBuf::from(&command.program);

            let mut process = Command::new(&program);
            process.args(&command.args);
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::process::CommandExt;
                process.creation_flags(0x08000000);
            }
            let output = process
                .output()
                .map_err(|error| FirewallCommandRunError::Io(error.to_string()))?;
            #[allow(unused_mut)]
            let mut exit_code = output.status.code();
            #[cfg(target_os = "windows")]
            if exit_code == Some(1)
                && command.program == "netsh"
                && !looks_like_windows_permission_error(&output.stdout, &output.stderr)
            {
                if let Some(rule_name) = extract_netsh_delete_rule_name(&command.args) {
                    use std::os::windows::process::CommandExt;
                    let check = Command::new(crate::security::system_bin::windows_powershell_path())
                        .args([
                            "-NoProfile",
                            "-NonInteractive",
                            "-Command",
                            "if (Get-NetFirewallRule -DisplayName $env:VANE_RULE_NAME -ErrorAction SilentlyContinue) { exit 1 } else { exit 0 }",
                        ])
                        .env("VANE_RULE_NAME", rule_name)
                        .creation_flags(0x08000000)
                        .output();
                    if let Ok(check_out) = check {
                        if check_out.status.success() {
                            exit_code = Some(0);
                        }
                    }
                }
            }
            Ok(FirewallCommandOutput {
                exit_code,
                stdout: output.stdout,
                stderr: output.stderr,
            })
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FirewallExecutionError {
    #[error("Firewall command failed: {0}")]
    CommandFailed(String),
    #[error("Partial apply failed at step {step_index}: {reason}")]
    PartialApplyFailed { step_index: usize, reason: String },
    #[error("Partial apply failed at step {step_index}: {apply_reason}; rollback failures: {rollback_failures:?}")]
    PartialApplyRollbackFailed {
        step_index: usize,
        apply_reason: String,
        rollback_failures: Vec<String>,
    },
    #[error("Firewall removal failed: {failures:?}")]
    RemovalFailed { failures: Vec<String> },
    #[error("Firewall metadata transaction failed: {0}")]
    MetadataTransactionFailed(String),
}

pub trait FirewallExecutor {
    fn execute(&self, step: &FirewallStep) -> Result<(), FirewallExecutionError>;

    fn apply_plan(&self, plan: &KillSwitchPlan) -> Result<Vec<FirewallStep>, FirewallExecutionError>
    where
        Self: Sized,
    {
        execute_firewall_plan(self, plan)
    }

    fn remove_plan(&self, plan: &KillSwitchPlan) -> Result<(), FirewallExecutionError>
    where
        Self: Sized,
    {
        remove_kill_switch_plan(self, plan)
    }
}

fn looks_like_windows_permission_error(stdout: &[u8], stderr: &[u8]) -> bool {
    let combined = format!(
        "{} {}",
        String::from_utf8_lossy(stdout),
        String::from_utf8_lossy(stderr)
    )
    .to_lowercase();
    combined.contains("access is denied")
        || combined.contains("requires elevation")
        || combined.contains("0x80070005")
        || combined.contains("erişim engellendi")
        || combined.contains("yükseltme gerektiriyor")
}

fn is_windows_rule_absent_output(stdout: &[u8], stderr: &[u8]) -> bool {
    if looks_like_windows_permission_error(stdout, stderr) {
        return false;
    }
    let combined = format!(
        "{} {}",
        String::from_utf8_lossy(stdout),
        String::from_utf8_lossy(stderr)
    )
    .to_lowercase();
    combined.contains("no rules match") || combined.contains("eşleşen kural yok")
}

#[cfg(any(test, target_os = "windows"))]
fn extract_netsh_delete_rule_name(args: &[String]) -> Option<&str> {
    if args.len() < 5 || args[..4] != ["advfirewall", "firewall", "delete", "rule"] {
        return None;
    }
    let name = args
        .iter()
        .skip(4)
        .find_map(|arg| arg.strip_prefix("name="))?;
    if !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Some(name)
    } else {
        None
    }
}

pub struct SystemFirewallExecutor {
    platform: FirewallPlatform,
    runner: Arc<dyn FirewallCommandRunner>,
    batched_linux: bool,
}

impl SystemFirewallExecutor {
    pub fn new(platform: FirewallPlatform) -> Self {
        #[cfg(target_os = "linux")]
        let batched_linux = platform == FirewallPlatform::Linux
            && crate::platform::linux::helper::is_any_verified_net_helper_installed();
        #[cfg(not(target_os = "linux"))]
        let batched_linux = false;

        Self {
            platform,
            runner: Arc::new(SystemFirewallCommandRunner),
            batched_linux,
        }
    }

    #[cfg(test)]
    fn with_runner(platform: FirewallPlatform, runner: Arc<dyn FirewallCommandRunner>) -> Self {
        Self {
            platform,
            runner,
            batched_linux: false,
        }
    }

    #[cfg(test)]
    fn with_runner_batched(
        platform: FirewallPlatform,
        runner: Arc<dyn FirewallCommandRunner>,
        batched_linux: bool,
    ) -> Self {
        Self {
            platform,
            runner,
            batched_linux,
        }
    }
}

fn validate_spec(spec: &FirewallRuleSpec) -> Result<(), FirewallExecutionError> {
    if spec.direction != "out"
        || !matches!(spec.action.as_str(), "allow" | "block")
        || !matches!(spec.protocol.as_str(), "UDP" | "TCP")
        || spec.port == 0
    {
        return Err(FirewallExecutionError::CommandFailed(
            "Invalid firewall rule specification".into(),
        ));
    }
    Ok(())
}

fn command_for(
    platform: FirewallPlatform,
    step: &FirewallStep,
) -> Result<FirewallCommandSpec, FirewallExecutionError> {
    let spec = match step {
        FirewallStep::AddRule(spec) | FirewallStep::RemoveRule(spec) => spec,
    };
    validate_spec(spec)?;
    match (platform, step) {
        (FirewallPlatform::Windows, FirewallStep::AddRule(_)) => {
            let mut args = vec![
                "advfirewall".into(),
                "firewall".into(),
                "add".into(),
                "rule".into(),
                format!("name={}", spec.name),
            ];
            args.extend([
                format!("dir={}", spec.direction),
                format!("action={}", spec.action),
                format!("protocol={}", spec.protocol),
                format!("remoteport={}", spec.port),
            ]);
            if let Some(ip) = &spec.remote_ip {
                args.push(format!("remoteip={ip}"));
            } else if spec.action == "block" {
                // In Windows Firewall, 'block' overrides 'allow'. Restrict block to non-loopback
                // IPv4 and IPv6 ranges so outbound queries to the local 127.0.0.1:53 and [::1]:53 forwarders remain permitted.
                args.push("remoteip=1.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255,::/128,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".into());
            }
            Ok(FirewallCommandSpec {
                program: "netsh".into(),
                args,
            })
        }
        (FirewallPlatform::Windows, FirewallStep::RemoveRule(_)) => Ok(FirewallCommandSpec {
            program: "netsh".into(),
            args: vec![
                "advfirewall".into(),
                "firewall".into(),
                "delete".into(),
                "rule".into(),
                format!("name={}", spec.name),
            ],
        }),
        (FirewallPlatform::Linux, _) => Err(FirewallExecutionError::CommandFailed(
            "Vane privileged network helper is required for Linux Kill Switch.".into(),
        )),
    }
}

fn stderr_summary(stderr: &[u8]) -> String {
    String::from_utf8_lossy(stderr)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(STDERR_LIMIT)
        .collect::<String>()
        .trim()
        .to_string()
}

impl FirewallExecutor for SystemFirewallExecutor {
    fn execute(&self, step: &FirewallStep) -> Result<(), FirewallExecutionError> {
        let command = command_for(self.platform, step)?;
        let operation = if matches!(step, FirewallStep::AddRule(_)) {
            "add"
        } else {
            "remove"
        };
        let rule_name = match step {
            FirewallStep::AddRule(s) | FirewallStep::RemoveRule(s) => &s.name,
        };
        let context = format!(
            "operation={operation} platform={:?} rule={rule_name:?} program={} args={:?}",
            self.platform, command.program, command.args
        );
        let output = self.runner.run(&command).map_err(|error| {
            FirewallExecutionError::CommandFailed(format!("{context} io_error={error}"))
        })?;
        match output.exit_code {
            Some(0) => Ok(()),
            Some(1)
                if self.platform == FirewallPlatform::Windows
                    && matches!(step, FirewallStep::RemoveRule(_))
                    && is_windows_rule_absent_output(&output.stdout, &output.stderr) =>
            {
                Ok(())
            }
            Some(code) => Err(FirewallExecutionError::CommandFailed(format!(
                "{context} exit_code={code} stderr={:?}",
                stderr_summary(&output.stderr)
            ))),
            None => Err(FirewallExecutionError::CommandFailed(format!(
                "{context} exit_code=signal stderr={:?}",
                stderr_summary(&output.stderr)
            ))),
        }
    }

    fn apply_plan(
        &self,
        plan: &KillSwitchPlan,
    ) -> Result<Vec<FirewallStep>, FirewallExecutionError> {
        if self.platform != FirewallPlatform::Linux {
            return execute_firewall_plan(self, plan);
        }
        if !self.batched_linux {
            return Err(FirewallExecutionError::CommandFailed(
                "Vane privileged network helper is required for Linux Kill Switch.".into(),
            ));
        }
        if plan.apply_steps.is_empty() {
            return Ok(Vec::new());
        }
        let backend = resolve_linux_killswitch_backend(&plan.ownership);
        let table = kill_switch_linux_table_name(&plan.ownership);
        let spec = crate::platform::linux::helper::build_killswitch_apply_command(
            backend,
            &table,
            plan.ownership.revision.get(),
        )
        .map_err(|error| FirewallExecutionError::CommandFailed(error.to_string()))?;
        let output = self
            .runner
            .run(&FirewallCommandSpec {
                program: spec.program,
                args: spec.args,
            })
            .map_err(|error| FirewallExecutionError::CommandFailed(error.to_string()))?;
        if output.exit_code == Some(0) {
            Ok(plan.apply_steps.clone())
        } else {
            Err(FirewallExecutionError::CommandFailed(format!(
                "vane-net-helper killswitch-apply failed (exit={:?}): {:?}",
                output.exit_code,
                stderr_summary(&output.stderr)
            )))
        }
    }

    fn remove_plan(&self, plan: &KillSwitchPlan) -> Result<(), FirewallExecutionError> {
        if self.platform != FirewallPlatform::Linux {
            return remove_kill_switch_plan(self, plan);
        }
        if !self.batched_linux {
            return Err(FirewallExecutionError::CommandFailed(
                "Vane privileged network helper is required for Linux Kill Switch.".into(),
            ));
        }
        let backend = resolve_linux_killswitch_backend(&plan.ownership);
        let table = kill_switch_linux_table_name(&plan.ownership);
        let spec = crate::platform::linux::helper::build_killswitch_cleanup_command(
            backend,
            &table,
            plan.ownership.revision.get(),
        )
        .map_err(|error| FirewallExecutionError::CommandFailed(error.to_string()))?;
        let output = self
            .runner
            .run(&FirewallCommandSpec {
                program: spec.program,
                args: spec.args,
            })
            .map_err(|error| FirewallExecutionError::CommandFailed(error.to_string()))?;
        if output.exit_code == Some(0) {
            Ok(())
        } else {
            Err(FirewallExecutionError::RemovalFailed {
                failures: vec![format!(
                    "vane-net-helper killswitch-cleanup failed (exit={:?}): {:?}",
                    output.exit_code,
                    stderr_summary(&output.stderr)
                )],
            })
        }
    }
}

fn resolve_linux_killswitch_backend(
    ownership: &KillSwitchOwnership,
) -> crate::platform::linux::LinuxFirewallBackend {
    match ownership.linux_backend.as_deref() {
        Some("iptables") => crate::platform::linux::LinuxFirewallBackend::Iptables,
        Some("nftables") => crate::platform::linux::LinuxFirewallBackend::Nftables,
        _ => crate::platform::linux::probe_linux_capabilities()
            .ok()
            .filter(|caps| !caps.nftables_available && caps.iptables_available)
            .map(|_| crate::platform::linux::LinuxFirewallBackend::Iptables)
            .unwrap_or(crate::platform::linux::LinuxFirewallBackend::Nftables),
    }
}

fn inverse(step: &FirewallStep) -> FirewallStep {
    match step {
        FirewallStep::AddRule(spec) => FirewallStep::RemoveRule(spec.clone()),
        FirewallStep::RemoveRule(spec) => FirewallStep::AddRule(spec.clone()),
    }
}

pub fn execute_firewall_plan<E: FirewallExecutor>(
    executor: &E,
    plan: &KillSwitchPlan,
) -> Result<Vec<FirewallStep>, FirewallExecutionError> {
    let mut applied = Vec::new();
    for (step_index, step) in plan.apply_steps.iter().enumerate() {
        if let Err(error) = executor.execute(step) {
            let apply_reason = error.to_string();
            let mut rollback_failures = Vec::new();
            for applied_step in applied.iter().rev() {
                if let Err(rollback_error) = executor.execute(&inverse(applied_step)) {
                    rollback_failures.push(rollback_error.to_string());
                }
            }
            return if rollback_failures.is_empty() {
                Err(FirewallExecutionError::PartialApplyFailed {
                    step_index,
                    reason: apply_reason,
                })
            } else {
                Err(FirewallExecutionError::PartialApplyRollbackFailed {
                    step_index,
                    apply_reason,
                    rollback_failures,
                })
            };
        }
        applied.push(step.clone());
    }
    Ok(applied)
}

pub fn remove_kill_switch_plan<E: FirewallExecutor>(
    executor: &E,
    plan: &KillSwitchPlan,
) -> Result<(), FirewallExecutionError> {
    let failures: Vec<_> = plan
        .remove_steps
        .iter()
        .filter_map(|step| executor.execute(step).err().map(|error| error.to_string()))
        .collect();
    if failures.is_empty() {
        Ok(())
    } else {
        Err(FirewallExecutionError::RemovalFailed { failures })
    }
}

pub fn apply_plan_with_metadata<E, S>(
    executor: &E,
    plan: &KillSwitchPlan,
    save_metadata: S,
) -> Result<Vec<FirewallStep>, FirewallExecutionError>
where
    E: FirewallExecutor,
    S: FnOnce(&KillSwitchOwnership) -> Result<(), String>,
{
    save_metadata(&plan.ownership).map_err(FirewallExecutionError::MetadataTransactionFailed)?;
    executor.apply_plan(plan)
}

pub fn disable_plan_verified<E, C, A>(
    executor: &E,
    plan: &KillSwitchPlan,
    clear_metadata: C,
    clear_applied: A,
) -> Result<(), FirewallExecutionError>
where
    E: FirewallExecutor,
    C: FnOnce() -> Result<(), String>,
    A: FnOnce(),
{
    executor.remove_plan(plan)?;
    clear_metadata().map_err(FirewallExecutionError::MetadataTransactionFailed)?;
    clear_applied();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;

    fn plan(platform: FirewallPlatform) -> KillSwitchPlan {
        build_kill_switch_plan(
            "installation",
            "instance",
            DnsConfigRevision(7),
            &DnsConfigFingerprint("fingerprint".into()),
            platform,
            true,
        )
    }

    fn output(
        code: Option<i32>,
        stderr: &str,
    ) -> Result<FirewallCommandOutput, FirewallCommandRunError> {
        Ok(FirewallCommandOutput {
            exit_code: code,
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
        })
    }

    struct FakeRunner {
        outcomes: Mutex<VecDeque<Result<FirewallCommandOutput, FirewallCommandRunError>>>,
        commands: Mutex<Vec<FirewallCommandSpec>>,
    }
    impl FakeRunner {
        fn new(outcomes: Vec<Result<FirewallCommandOutput, FirewallCommandRunError>>) -> Self {
            Self {
                outcomes: Mutex::new(outcomes.into()),
                commands: Mutex::new(Vec::new()),
            }
        }
        fn commands(&self) -> Vec<FirewallCommandSpec> {
            self.commands.lock().unwrap().clone()
        }
    }
    impl FirewallCommandRunner for FakeRunner {
        fn run(
            &self,
            command: &FirewallCommandSpec,
        ) -> Result<FirewallCommandOutput, FirewallCommandRunError> {
            self.commands.lock().unwrap().push(command.clone());
            self.outcomes
                .lock()
                .unwrap()
                .pop_front()
                .expect("fake outcome")
        }
    }

    struct SequenceExecutor {
        outcomes: Mutex<VecDeque<Result<(), FirewallExecutionError>>>,
        steps: Mutex<Vec<FirewallStep>>,
    }
    impl SequenceExecutor {
        fn new(outcomes: Vec<Result<(), FirewallExecutionError>>) -> Self {
            Self {
                outcomes: Mutex::new(outcomes.into()),
                steps: Mutex::new(Vec::new()),
            }
        }
    }
    impl FirewallExecutor for SequenceExecutor {
        fn execute(&self, step: &FirewallStep) -> Result<(), FirewallExecutionError> {
            self.steps.lock().unwrap().push(step.clone());
            self.outcomes.lock().unwrap().pop_front().unwrap_or(Ok(()))
        }
    }
    fn failed(label: &str) -> Result<(), FirewallExecutionError> {
        Err(FirewallExecutionError::CommandFailed(label.into()))
    }

    #[test]
    fn rollback_rebuilds_windows_plan_from_windows_ownership() {
        let original = plan(FirewallPlatform::Windows);
        assert_eq!(
            rebuild_owned_kill_switch_plan(&original.ownership).platform,
            FirewallPlatform::Windows
        );
    }
    #[test]
    fn rollback_rebuilds_linux_plan_from_linux_ownership() {
        let original = plan(FirewallPlatform::Linux);
        assert_eq!(
            rebuild_owned_kill_switch_plan(&original.ownership).platform,
            FirewallPlatform::Linux
        );
    }
    #[test]
    fn rollback_never_hardcodes_windows_platform() {
        let original = plan(FirewallPlatform::Linux);
        assert_eq!(
            rebuild_owned_kill_switch_plan(&original.ownership)
                .ownership
                .platform,
            FirewallPlatform::Linux
        );
    }
    #[test]
    fn windows_add_uses_netsh_add_rule() {
        let command = command_for(
            FirewallPlatform::Windows,
            &plan(FirewallPlatform::Windows).apply_steps[0],
        )
        .unwrap();
        assert_eq!(command.program, "netsh");
        assert_eq!(
            &command.args[..4],
            ["advfirewall", "firewall", "add", "rule"]
        );
    }
    #[test]
    fn windows_remove_uses_netsh_delete_rule() {
        let command = command_for(
            FirewallPlatform::Windows,
            &plan(FirewallPlatform::Windows).remove_steps[0],
        )
        .unwrap();
        assert_eq!(command.program, "netsh");
        assert_eq!(
            &command.args[..4],
            ["advfirewall", "firewall", "delete", "rule"]
        );
    }
    #[test]
    fn windows_remove_never_uses_remove_verb() {
        let command = command_for(
            FirewallPlatform::Windows,
            &plan(FirewallPlatform::Windows).remove_steps[0],
        )
        .unwrap();
        assert!(!command.args.iter().any(|argument| argument == "remove"));
    }
    #[test]
    fn linux_unbatched_commands_fail_closed() {
        let p = plan(FirewallPlatform::Linux);
        assert!(command_for(FirewallPlatform::Linux, &p.apply_steps[0]).is_err());
        assert!(command_for(FirewallPlatform::Linux, &p.remove_steps[0]).is_err());
        let runner = Arc::new(FakeRunner::new(vec![]));
        let executor = SystemFirewallExecutor::with_runner(FirewallPlatform::Linux, runner.clone());
        assert!(executor.apply_plan(&p).is_err());
        assert!(executor.remove_plan(&p).is_err());
        assert!(runner.commands().is_empty());
    }
    #[test]
    fn windows_remove_non_zero_exit_is_error() {
        let runner = Arc::new(FakeRunner::new(vec![output(Some(1), "denied")]));
        let executor = SystemFirewallExecutor::with_runner(FirewallPlatform::Windows, runner);
        assert!(executor
            .execute(&plan(FirewallPlatform::Windows).remove_steps[0])
            .is_err());
    }
    #[test]
    fn linux_batched_non_zero_exit_is_error() {
        let runner = Arc::new(FakeRunner::new(vec![output(Some(1), "denied")]));
        let executor =
            SystemFirewallExecutor::with_runner_batched(FirewallPlatform::Linux, runner, true);
        assert!(executor.apply_plan(&plan(FirewallPlatform::Linux)).is_err());
    }
    #[test]
    fn linux_batched_remove_non_zero_exit_is_error() {
        let runner = Arc::new(FakeRunner::new(vec![output(Some(1), "denied")]));
        let executor =
            SystemFirewallExecutor::with_runner_batched(FirewallPlatform::Linux, runner, true);
        assert!(executor
            .remove_plan(&plan(FirewallPlatform::Linux))
            .is_err());
    }
    #[test]
    fn command_spawn_failure_is_error() {
        let runner = Arc::new(FakeRunner::new(vec![Err(FirewallCommandRunError::Io(
            "spawn".into(),
        ))]));
        let executor = SystemFirewallExecutor::with_runner(FirewallPlatform::Windows, runner);
        assert!(executor
            .execute(&plan(FirewallPlatform::Windows).apply_steps[0])
            .is_err());
    }
    #[test]
    fn signal_terminated_command_is_error() {
        let runner = Arc::new(FakeRunner::new(vec![output(None, "signal")]));
        let executor = SystemFirewallExecutor::with_runner(FirewallPlatform::Windows, runner);
        assert!(executor
            .execute(&plan(FirewallPlatform::Windows).apply_steps[0])
            .is_err());
    }
    #[test]
    fn successful_command_preserves_success_behavior() {
        let runner = Arc::new(FakeRunner::new(vec![output(Some(0), "warning")]));
        let executor = SystemFirewallExecutor::with_runner(FirewallPlatform::Windows, runner);
        assert!(executor
            .execute(&plan(FirewallPlatform::Windows).apply_steps[0])
            .is_ok());
    }
    #[test]
    fn windows_command_uses_planned_port() {
        let runner = Arc::new(FakeRunner::new(vec![output(Some(0), "")]));
        let executor =
            SystemFirewallExecutor::with_runner(FirewallPlatform::Windows, runner.clone());
        let mut step = plan(FirewallPlatform::Windows).apply_steps[0].clone();
        if let FirewallStep::AddRule(spec) = &mut step {
            spec.port = 5353;
        }
        executor.execute(&step).unwrap();
        assert!(runner.commands()[0]
            .args
            .iter()
            .any(|arg| arg == "remoteport=5353"));
    }
    #[test]
    fn partial_apply_rolls_back_in_reverse_order() {
        let executor = SequenceExecutor::new(vec![Ok(()), Ok(()), failed("apply"), Ok(()), Ok(())]);
        assert!(execute_firewall_plan(&executor, &plan(FirewallPlatform::Windows)).is_err());
        let steps = executor.steps.lock().unwrap();
        assert_eq!(steps[3], inverse(&steps[1]));
        assert_eq!(steps[4], inverse(&steps[0]));
    }
    #[test]
    fn partial_apply_attempts_all_cleanup_steps() {
        let executor = SequenceExecutor::new(vec![
            Ok(()),
            Ok(()),
            failed("apply"),
            failed("undo1"),
            failed("undo2"),
        ]);
        assert!(execute_firewall_plan(&executor, &plan(FirewallPlatform::Windows)).is_err());
        assert_eq!(executor.steps.lock().unwrap().len(), 5);
    }
    #[test]
    fn partial_rollback_failure_is_reported_with_original_error() {
        let executor = SequenceExecutor::new(vec![Ok(()), failed("apply"), failed("rollback")]);
        let error = execute_firewall_plan(&executor, &plan(FirewallPlatform::Windows)).unwrap_err();
        assert!(
            matches!(error, FirewallExecutionError::PartialApplyRollbackFailed { apply_reason, rollback_failures, .. } if apply_reason.contains("apply") && rollback_failures[0].contains("rollback"))
        );
    }
    #[test]
    fn remove_plan_returns_error_when_any_step_fails() {
        let executor = SequenceExecutor::new(vec![failed("remove"), Ok(()), Ok(()), Ok(())]);
        assert!(remove_kill_switch_plan(&executor, &plan(FirewallPlatform::Windows)).is_err());
    }
    #[test]
    fn remove_plan_attempts_remaining_steps_after_failure() {
        let firewall_plan = plan(FirewallPlatform::Windows);
        let executor = SequenceExecutor::new(vec![failed("remove"), Ok(()), Ok(()), Ok(())]);
        let _ = remove_kill_switch_plan(&executor, &firewall_plan);
        assert_eq!(
            executor.steps.lock().unwrap().len(),
            firewall_plan.remove_steps.len()
        );
    }
    #[test]
    fn remove_plan_success_requires_all_steps_to_succeed() {
        assert!(remove_kill_switch_plan(
            &SequenceExecutor::new(vec![]),
            &plan(FirewallPlatform::Windows)
        )
        .is_ok());
    }
    #[test]
    fn metadata_save_failure_prevents_firewall_mutation() {
        let firewall_plan = plan(FirewallPlatform::Windows);
        let executor = SequenceExecutor::new(vec![]);
        assert!(
            apply_plan_with_metadata(&executor, &firewall_plan, |_| Err("metadata".into()))
                .is_err()
        );
        assert!(executor.steps.lock().unwrap().is_empty());
    }
    #[test]
    fn metadata_save_failure_does_not_commit_applied_state() {
        let committed = AtomicBool::new(false);
        let result = apply_plan_with_metadata(
            &SequenceExecutor::new(vec![]),
            &plan(FirewallPlatform::Windows),
            |_| Err("metadata".into()),
        );
        if result.is_ok() {
            committed.store(true, Ordering::SeqCst);
        }
        assert!(!committed.load(Ordering::SeqCst));
    }
    #[test]
    fn metadata_saved_before_apply_failure_is_reported() {
        let executor = SequenceExecutor::new(vec![failed("apply_boom")]);
        let error =
            apply_plan_with_metadata(&executor, &plan(FirewallPlatform::Windows), |_| Ok(()))
                .unwrap_err()
                .to_string();
        assert!(error.contains("apply_boom"));
    }
    #[test]
    fn disable_remove_failure_preserves_metadata() {
        let clears = AtomicUsize::new(0);
        let executor = SequenceExecutor::new(vec![failed("remove"), Ok(()), Ok(()), Ok(())]);
        let _ = disable_plan_verified(
            &executor,
            &plan(FirewallPlatform::Windows),
            || {
                clears.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            || {},
        );
        assert_eq!(clears.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn disable_remove_failure_does_not_clear_applied_state() {
        let cleared = AtomicBool::new(false);
        let executor = SequenceExecutor::new(vec![failed("remove"), Ok(()), Ok(()), Ok(())]);
        let _ = disable_plan_verified(
            &executor,
            &plan(FirewallPlatform::Windows),
            || Ok(()),
            || cleared.store(true, Ordering::SeqCst),
        );
        assert!(!cleared.load(Ordering::SeqCst));
    }
    #[test]
    fn disable_metadata_clear_failure_is_not_reported_as_disabled() {
        let cleared = AtomicBool::new(false);
        let result = disable_plan_verified(
            &SequenceExecutor::new(vec![]),
            &plan(FirewallPlatform::Windows),
            || Err("clear".into()),
            || cleared.store(true, Ordering::SeqCst),
        );
        assert!(result.is_err() && !cleared.load(Ordering::SeqCst));
    }
    #[test]
    fn successful_disable_clears_metadata_and_applied_state() {
        let metadata = AtomicBool::new(false);
        let applied = AtomicBool::new(false);
        disable_plan_verified(
            &SequenceExecutor::new(vec![]),
            &plan(FirewallPlatform::Windows),
            || {
                metadata.store(true, Ordering::SeqCst);
                Ok(())
            },
            || applied.store(true, Ordering::SeqCst),
        )
        .unwrap();
        assert!(metadata.load(Ordering::SeqCst) && applied.load(Ordering::SeqCst));
    }
    #[test]
    fn rollback_without_kill_switch_does_not_touch_firewall() {
        let executor = SequenceExecutor::new(vec![]);
        let disabled = build_kill_switch_plan(
            "i",
            "x",
            DnsConfigRevision(1),
            &DnsConfigFingerprint("f".into()),
            FirewallPlatform::Linux,
            false,
        );
        assert!(execute_firewall_plan(&executor, &disabled).is_ok());
        assert!(executor.steps.lock().unwrap().is_empty());
    }

    #[test]
    fn rollback_firewall_apply_failure_is_not_success() {
        let executor = SequenceExecutor::new(vec![failed("firewall apply")]);
        assert!(
            apply_plan_with_metadata(&executor, &plan(FirewallPlatform::Linux), |_| Ok(()))
                .is_err()
        );
    }

    #[test]
    fn rollback_metadata_save_failure_is_not_success() {
        let executor = SequenceExecutor::new((0..8).map(|_| Ok(())).collect());
        assert!(
            apply_plan_with_metadata(&executor, &plan(FirewallPlatform::Linux), |_| Err(
                "metadata save".into()
            ))
            .is_err()
        );
    }

    #[test]
    fn windows_block_rule_uses_valid_ipv6_non_loopback_range() {
        let command = command_for(
            FirewallPlatform::Windows,
            &plan(FirewallPlatform::Windows).apply_steps[2],
        )
        .unwrap();
        let remoteip = command
            .args
            .iter()
            .find(|arg| arg.starts_with("remoteip="))
            .unwrap();
        assert!(!remoteip.contains("::-::0"));
        assert!(remoteip.contains("::/128,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"));
    }

    #[test]
    fn linux_batched_kill_switch_uses_single_typed_helper_call() {
        let mut p = plan(FirewallPlatform::Linux);
        p.ownership.linux_backend = Some("iptables".into());
        let table = kill_switch_linux_table_name(&p.ownership);
        assert!(crate::platform::linux::helper::is_valid_killswitch_table_name(&table));

        let runner = Arc::new(FakeRunner::new(vec![
            output(Some(0), ""),
            output(Some(0), ""),
        ]));
        let executor = SystemFirewallExecutor::with_runner_batched(
            FirewallPlatform::Linux,
            runner.clone(),
            true,
        );
        executor.apply_plan(&p).unwrap();
        executor.remove_plan(&p).unwrap();
        let cmds = runner.commands();
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[0].args[0], "killswitch-apply");
        assert_eq!(cmds[0].args[1], "iptables");
        assert_eq!(cmds[1].args[0], "killswitch-cleanup");
        assert_eq!(cmds[1].args[1], "iptables");
    }

    #[test]
    fn windows_remove_rule_absent_is_idempotent_while_denied_remains_error() {
        let absent_en = Arc::new(FakeRunner::new(vec![Ok(FirewallCommandOutput {
            exit_code: Some(1),
            stdout: b"No rules match the specified criteria.\r\n".to_vec(),
            stderr: Vec::new(),
        })]));
        let exec_en = SystemFirewallExecutor::with_runner(FirewallPlatform::Windows, absent_en);
        assert!(exec_en
            .execute(&plan(FirewallPlatform::Windows).remove_steps[0])
            .is_ok());

        let absent_tr = Arc::new(FakeRunner::new(vec![Ok(FirewallCommandOutput {
            exit_code: Some(1),
            stdout: "Belirtilen ölçütlerle eşleşen kural yok.\r\n"
                .as_bytes()
                .to_vec(),
            stderr: Vec::new(),
        })]));
        let exec_tr = SystemFirewallExecutor::with_runner(FirewallPlatform::Windows, absent_tr);
        assert!(exec_tr
            .execute(&plan(FirewallPlatform::Windows).remove_steps[0])
            .is_ok());

        let denied_with_phrase = Arc::new(FakeRunner::new(vec![Ok(FirewallCommandOutput {
            exit_code: Some(1),
            stdout: b"Access is denied. No rules match.".to_vec(),
            stderr: Vec::new(),
        })]));
        let exec_denied =
            SystemFirewallExecutor::with_runner(FirewallPlatform::Windows, denied_with_phrase);
        assert!(exec_denied
            .execute(&plan(FirewallPlatform::Windows).remove_steps[0])
            .is_err());

        assert_eq!(
            extract_netsh_delete_rule_name(&[
                "advfirewall".into(),
                "firewall".into(),
                "delete".into(),
                "rule".into(),
                "name=Vane-DNS-123".into(),
            ]),
            Some("Vane-DNS-123")
        );
        assert_eq!(
            extract_netsh_delete_rule_name(&[
                "advfirewall".into(),
                "firewall".into(),
                "delete".into(),
                "rule".into(),
                "name=bad;cmd".into(),
            ]),
            None
        );
    }
}
