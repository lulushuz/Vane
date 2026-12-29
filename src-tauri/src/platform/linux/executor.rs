use crate::platform::linux::capabilities::{
    probe_linux_capabilities, LinuxPlatformCapabilities, LinuxPlatformError,
};
use crate::platform::linux::command::{
    LinuxCommandRunner, LinuxCommandSpec, SystemLinuxCommandRunner,
};
use crate::platform::linux::filter_plan::{
    LinuxFilterPlan, LinuxFirewallBackend, LinuxFirewallStep,
};
use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;

const STDERR_SUMMARY_LIMIT: usize = 512;

pub trait LinuxFirewallExecutor: Send + Sync {
    fn probe(&self) -> Result<LinuxPlatformCapabilities, LinuxPlatformError>;
    fn apply(&self, plan: &LinuxFilterPlan) -> Result<Vec<LinuxFirewallStep>, LinuxPlatformError>;
    fn remove(&self, plan: &LinuxFilterPlan) -> Result<(), LinuxPlatformError>;
}

pub struct SystemLinuxFirewallExecutor {
    runner: Arc<dyn LinuxCommandRunner>,
    batched_linux: bool,
}

impl Default for SystemLinuxFirewallExecutor {
    fn default() -> Self {
        Self::for_runtime()
    }
}

impl SystemLinuxFirewallExecutor {
    pub fn for_runtime() -> Self {
        #[cfg(target_os = "linux")]
        let batched_linux = crate::platform::linux::helper::is_any_verified_net_helper_installed();
        #[cfg(not(target_os = "linux"))]
        let batched_linux = false;

        Self {
            runner: Arc::new(SystemLinuxCommandRunner),
            batched_linux,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_runner(runner: Arc<dyn LinuxCommandRunner>) -> Self {
        Self {
            runner,
            batched_linux: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_runner_batched(
        runner: Arc<dyn LinuxCommandRunner>,
        batched_linux: bool,
    ) -> Self {
        Self {
            runner,
            batched_linux,
        }
    }
}

fn backend_name(backend: LinuxFirewallBackend) -> &'static str {
    match backend {
        LinuxFirewallBackend::Nftables => "nftables",
        LinuxFirewallBackend::Iptables => "iptables",
    }
}

fn stderr_summary(stderr: &[u8]) -> String {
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

fn run_checked(
    runner: &dyn LinuxCommandRunner,
    operation: &str,
    backend: LinuxFirewallBackend,
    step_index: usize,
    command: LinuxCommandSpec,
) -> Result<(), String> {
    let context = format!(
        "operation={operation} backend={} step_index={step_index} program={} args={:?}",
        backend_name(backend),
        command.program,
        command.args
    );
    let output = runner
        .run(&command)
        .map_err(|error| format!("{context} io_error={error}"))?;
    match output.exit_code {
        Some(0) => Ok(()),
        Some(exit_code) => Err(format!(
            "{context} exit_code={exit_code} stderr={:?}",
            stderr_summary(&output.stderr)
        )),
        None => Err(format!(
            "{context} exit_code=signal stderr={:?}",
            stderr_summary(&output.stderr)
        )),
    }
}

impl LinuxFirewallExecutor for SystemLinuxFirewallExecutor {
    fn probe(&self) -> Result<LinuxPlatformCapabilities, LinuxPlatformError> {
        probe_linux_capabilities()
    }

    fn apply(&self, plan: &LinuxFilterPlan) -> Result<Vec<LinuxFirewallStep>, LinuxPlatformError> {
        if !self.batched_linux {
            return Err(LinuxPlatformError::CapabilityProbeFailed(
                "Vane privileged network helper is required on Linux.".into(),
            ));
        }
        let command = crate::platform::linux::helper::build_filter_apply_command(plan)?;
        let result = run_checked(self.runner.as_ref(), "apply", plan.backend, 0, command);
        match (plan.backend, result) {
            (_, Ok(())) => Ok(plan.apply_steps.clone()),
            (LinuxFirewallBackend::Nftables, Err(message)) => {
                Err(LinuxPlatformError::NftablesBatchFailed(message))
            }
            (LinuxFirewallBackend::Iptables, Err(message)) => {
                Err(LinuxPlatformError::IptablesStepFailed(message))
            }
        }
    }

    fn remove(&self, plan: &LinuxFilterPlan) -> Result<(), LinuxPlatformError> {
        if !self.batched_linux {
            return Err(LinuxPlatformError::CapabilityProbeFailed(
                "Vane privileged network helper is required on Linux.".into(),
            ));
        }
        let command = crate::platform::linux::helper::build_filter_cleanup_command(
            plan.backend,
            &plan.ownership.table_name,
            &plan.ownership.chain_name,
            !plan.ipv6_rules.is_empty(),
        )?;
        run_checked(self.runner.as_ref(), "remove", plan.backend, 0, command)
            .map_err(LinuxPlatformError::RuleRemovalFailed)
    }
}

#[cfg(test)]
pub struct FakeLinuxFirewallExecutor {
    pub applied_steps: Mutex<Vec<LinuxFirewallStep>>,
    pub fail_at_step: Option<usize>,
}

#[cfg(test)]
impl Default for FakeLinuxFirewallExecutor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl FakeLinuxFirewallExecutor {
    pub fn new() -> Self {
        Self {
            applied_steps: Mutex::new(Vec::new()),
            fail_at_step: None,
        }
    }

    pub fn with_fail_at(step_index: usize) -> Self {
        Self {
            applied_steps: Mutex::new(Vec::new()),
            fail_at_step: Some(step_index),
        }
    }
}

#[cfg(test)]
impl LinuxFirewallExecutor for FakeLinuxFirewallExecutor {
    fn probe(&self) -> Result<LinuxPlatformCapabilities, LinuxPlatformError> {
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

    fn apply(&self, plan: &LinuxFilterPlan) -> Result<Vec<LinuxFirewallStep>, LinuxPlatformError> {
        let mut executed = Vec::new();
        for (idx, step) in plan.apply_steps.iter().enumerate() {
            if Some(idx) == self.fail_at_step {
                for applied in executed.iter().rev() {
                    self.applied_steps
                        .lock()
                        .unwrap()
                        .retain(|existing| existing != applied);
                }
                return Err(LinuxPlatformError::IptablesStepFailed(format!(
                    "Simulated step failure at index {idx}"
                )));
            }
            executed.push(step.clone());
            self.applied_steps.lock().unwrap().push(step.clone());
        }
        Ok(executed)
    }

    fn remove(&self, plan: &LinuxFilterPlan) -> Result<(), LinuxPlatformError> {
        let mut guard = self.applied_steps.lock().unwrap();
        for step in &plan.remove_steps {
            match step {
                LinuxFirewallStep::RemoveRule { table, chain, rule } => guard.retain(|existing| {
                    !matches!(existing, LinuxFirewallStep::AddRule { table: t, chain: c, rule: r } if t == table && c == chain && r == rule)
                }),
                LinuxFirewallStep::RemoveContainer { table, chain } => guard.retain(|existing| {
                    !matches!(existing, LinuxFirewallStep::CreateContainer { table: t, chain: c } if t == table && c == chain)
                }),
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::linux::command::test_support::FakeLinuxCommandRunner;
    use crate::platform::linux::command::{LinuxCommandOutput, LinuxCommandRunError};
    use crate::platform::linux::{
        build_linux_filter_plan, LinuxFilterIntent, LinuxHostlistMode, LinuxRuleOwnership,
    };

    fn output(code: Option<i32>, stderr: &str) -> Result<LinuxCommandOutput, LinuxCommandRunError> {
        Ok(LinuxCommandOutput {
            exit_code: code,
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
        })
    }

    fn plan(backend: LinuxFirewallBackend) -> LinuxFilterPlan {
        let capabilities = LinuxPlatformCapabilities {
            nftables_available: backend == LinuxFirewallBackend::Nftables,
            nft_atomic_batch: true,
            iptables_available: true,
            ip6tables_available: false,
            nfqueue_available: true,
            comment_match_available: true,
            ipv6_available: false,
            effective_uid: 0,
            has_required_privileges: true,
        };
        let ownership =
            LinuxRuleOwnership::new("install-123", "instance-123", 1, 2, "fingerprint", 4242);
        let intent =
            LinuxFilterIntent::from_specs(Some("80,443"), Some("443"), LinuxHostlistMode::All);
        build_linux_filter_plan(ownership, &intent, &capabilities)
    }

    fn executor(runner: Arc<FakeLinuxCommandRunner>) -> SystemLinuxFirewallExecutor {
        SystemLinuxFirewallExecutor::with_runner_batched(runner, true)
    }

    #[test]
    fn unbatched_linux_executor_fails_closed() {
        let runner = Arc::new(FakeLinuxCommandRunner::success(0));
        let exec = SystemLinuxFirewallExecutor::with_runner(runner.clone());
        assert!(matches!(
            exec.apply(&plan(LinuxFirewallBackend::Nftables)),
            Err(LinuxPlatformError::CapabilityProbeFailed(_))
        ));
        assert!(matches!(
            exec.remove(&plan(LinuxFirewallBackend::Iptables)),
            Err(LinuxPlatformError::CapabilityProbeFailed(_))
        ));
        assert!(runner.commands().is_empty());
    }

    #[test]
    fn nft_apply_stdin_write_failure_is_reported() {
        let runner = Arc::new(FakeLinuxCommandRunner::new(vec![Err(
            LinuxCommandRunError::StdinWrite("broken pipe".into()),
        )]));
        let result = executor(runner).apply(&plan(LinuxFirewallBackend::Nftables));
        assert!(
            matches!(result, Err(LinuxPlatformError::NftablesBatchFailed(message)) if message.contains("stdin write failed"))
        );
    }

    #[test]
    fn nft_apply_non_zero_exit_includes_exit_code_and_stderr() {
        let runner = Arc::new(FakeLinuxCommandRunner::new(vec![output(
            Some(1),
            "Operation not permitted",
        )]));
        let firewall_plan = plan(LinuxFirewallBackend::Nftables);
        let error = executor(runner)
            .apply(&firewall_plan)
            .unwrap_err()
            .to_string();
        assert!(error.contains("exit_code=1"));
        assert!(error.contains("Operation not permitted"));
    }

    #[test]
    fn nft_remove_non_zero_exit_is_not_success() {
        let runner = Arc::new(FakeLinuxCommandRunner::new(vec![output(Some(1), "denied")]));
        assert!(executor(runner)
            .remove(&plan(LinuxFirewallBackend::Nftables))
            .is_err());
    }

    #[test]
    fn nft_remove_wait_failure_is_not_success() {
        let runner = Arc::new(FakeLinuxCommandRunner::new(vec![Err(
            LinuxCommandRunError::Wait("wait failed".into()),
        )]));
        assert!(executor(runner)
            .remove(&plan(LinuxFirewallBackend::Nftables))
            .is_err());
    }

    #[test]
    fn nft_remove_write_failure_is_not_success() {
        let runner = Arc::new(FakeLinuxCommandRunner::new(vec![Err(
            LinuxCommandRunError::StdinWrite("write failed".into()),
        )]));
        assert!(executor(runner)
            .remove(&plan(LinuxFirewallBackend::Nftables))
            .is_err());
    }

    #[test]
    fn iptables_remove_command_failure_is_not_success() {
        let runner = Arc::new(FakeLinuxCommandRunner::new(vec![output(Some(1), "denied")]));
        assert!(executor(runner)
            .remove(&plan(LinuxFirewallBackend::Iptables))
            .is_err());
    }

    #[test]
    fn signal_terminated_command_is_not_success() {
        let runner = Arc::new(FakeLinuxCommandRunner::new(vec![output(
            None,
            "terminated",
        )]));
        let error = executor(runner)
            .apply(&plan(LinuxFirewallBackend::Nftables))
            .unwrap_err();
        assert!(error.to_string().contains("exit_code=signal"));
    }

    #[test]
    fn successful_commands_preserve_existing_success_behavior() {
        let nft_runner = Arc::new(FakeLinuxCommandRunner::success(2));
        let nft = executor(nft_runner);
        let nft_plan = plan(LinuxFirewallBackend::Nftables);
        assert_eq!(nft.apply(&nft_plan).unwrap(), nft_plan.apply_steps);
        nft.remove(&nft_plan).unwrap();

        let iptables_plan = plan(LinuxFirewallBackend::Iptables);
        let iptables_runner = Arc::new(FakeLinuxCommandRunner::success(2));
        let iptables = executor(iptables_runner);
        assert_eq!(
            iptables.apply(&iptables_plan).unwrap(),
            iptables_plan.apply_steps
        );
        iptables.remove(&iptables_plan).unwrap();
    }

    #[test]
    fn batched_linux_executor_dispatches_single_typed_helper_commands() {
        let nft_runner = Arc::new(FakeLinuxCommandRunner::success(2));
        let nft = SystemLinuxFirewallExecutor::with_runner_batched(nft_runner.clone(), true);
        let nft_plan = plan(LinuxFirewallBackend::Nftables);
        assert_eq!(nft.apply(&nft_plan).unwrap(), nft_plan.apply_steps);
        nft.remove(&nft_plan).unwrap();
        let nft_cmds = nft_runner.commands();
        assert_eq!(nft_cmds.len(), 2);
        assert_eq!(
            nft_cmds[0].program,
            crate::platform::linux::helper::VANE_NET_HELPER_PATH
        );
        assert_eq!(nft_cmds[0].args[0], "filter-apply");
        assert_eq!(nft_cmds[0].args[1], "nft");
        assert!(nft_cmds[0].stdin.is_none());
        assert_eq!(nft_cmds[1].args[0], "filter-cleanup");

        let ipt_runner = Arc::new(FakeLinuxCommandRunner::new(vec![
            output(Some(0), ""),
            output(Some(1), "permission denied"),
        ]));
        let ipt = SystemLinuxFirewallExecutor::with_runner_batched(ipt_runner.clone(), true);
        let ipt_plan = plan(LinuxFirewallBackend::Iptables);
        assert_eq!(ipt.apply(&ipt_plan).unwrap(), ipt_plan.apply_steps);
        assert!(ipt.remove(&ipt_plan).is_err());
        let ipt_cmds = ipt_runner.commands();
        assert_eq!(ipt_cmds.len(), 2);
        assert_eq!(ipt_cmds[0].args[0], "filter-apply");
        assert_eq!(ipt_cmds[0].args[1], "iptables");
        assert_eq!(ipt_cmds[1].args[0], "filter-cleanup");
    }
}
