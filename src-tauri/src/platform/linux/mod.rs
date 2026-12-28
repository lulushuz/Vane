pub mod capabilities;
pub mod command;
pub mod dns_nat;
pub mod executor;
pub mod filter_intent;
pub mod filter_plan;
pub mod helper;
pub mod iptables;
pub mod nftables;
pub mod ownership;
pub mod recovery;
pub mod runtime;

pub use capabilities::{probe_linux_capabilities, LinuxPlatformCapabilities, LinuxPlatformError};
pub use command::{
    LinuxCommandOutput, LinuxCommandRunError, LinuxCommandRunner, LinuxCommandSpec,
    SystemLinuxCommandRunner,
};
pub use dns_nat::{
    recover_orphan_dns_nat_rules, LinuxDnsNatGuard, PersistedLinuxDnsNatMetadata,
    LINUX_DNS_NAT_METADATA_FILE, LINUX_DNS_NAT_PREFERRED_PORT,
};
#[cfg(test)]
pub use executor::FakeLinuxFirewallExecutor;
pub use executor::{LinuxFirewallExecutor, SystemLinuxFirewallExecutor};
pub use filter_intent::{LinuxFilterIntent, LinuxHostlistMode, PortRange};
pub use filter_plan::{
    build_linux_filter_plan, LinuxFilterPlan, LinuxFirewallBackend, LinuxFirewallRule,
    LinuxFirewallStep,
};
pub use helper::{
    build_dns_nat_apply_command, build_dns_nat_cleanup_command, build_filter_apply_command,
    build_filter_cleanup_command, build_killswitch_apply_command, build_killswitch_cleanup_command,
    build_stage_nfqws_command, chunk_iptables_multiport_ranges, is_valid_dns_nat_table_name,
    is_valid_filter_chain_name, is_valid_filter_table_name, is_valid_killswitch_table_name,
    POLKIT_ACTION_ID, POLKIT_POLICY_PATH, POLKIT_RULES_PATH, VANE_NET_HELPER_PATH,
};
pub use iptables::{render_iptables_multiport_step_args, render_iptables_step_args};
pub use nftables::{render_nftables_batch, render_nftables_cleanup};
pub use ownership::LinuxRuleOwnership;
pub use recovery::{
    clear_linux_filter_metadata, recover_orphan_linux_filter_rules, save_linux_filter_metadata,
    LinuxFilterRecoveryOutcome, PersistedLinuxFilterMetadata,
};
pub use runtime::{deterministic_queue, LinuxFilterGuard};
