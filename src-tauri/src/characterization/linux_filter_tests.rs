#[cfg(test)]
mod tests {
    use crate::platform::linux::{
        build_linux_filter_plan, render_iptables_step_args, render_nftables_batch,
        render_nftables_cleanup, FakeLinuxFirewallExecutor, LinuxFilterIntent,
        LinuxFirewallBackend, LinuxFirewallExecutor, LinuxHostlistMode, LinuxPlatformCapabilities,
        LinuxRuleOwnership, PersistedLinuxFilterMetadata, PortRange,
    };

    #[test]
    fn runtime_all_maps_to_linux_all() {
        assert_eq!(
            LinuxHostlistMode::from(crate::engine::runtime_config::RuntimeBypassMode::All),
            LinuxHostlistMode::All
        );
    }

    #[test]
    fn runtime_whitelist_maps_to_linux_whitelist() {
        assert_eq!(
            LinuxHostlistMode::from(crate::engine::runtime_config::RuntimeBypassMode::Whitelist),
            LinuxHostlistMode::Whitelist
        );
    }

    #[test]
    fn runtime_blacklist_maps_to_linux_blacklist() {
        assert_eq!(
            LinuxHostlistMode::from(crate::engine::runtime_config::RuntimeBypassMode::Blacklist),
            LinuxHostlistMode::Blacklist
        );
    }

    #[test]
    fn linux_filter_intent_preserves_typed_hostlist_mode() {
        let intent =
            LinuxFilterIntent::from_specs(Some("443"), Some("443"), LinuxHostlistMode::Whitelist);
        assert_eq!(intent.hostlist_mode, LinuxHostlistMode::Whitelist);
    }

    fn mock_capabilities(nftables: bool, iptables: bool) -> LinuxPlatformCapabilities {
        LinuxPlatformCapabilities {
            nftables_available: nftables,
            nft_atomic_batch: nftables,
            iptables_available: iptables,
            ip6tables_available: iptables,
            nfqueue_available: true,
            comment_match_available: true,
            ipv6_available: true,
            effective_uid: 0,
            has_required_privileges: true,
        }
    }

    #[test]
    fn group_a01_filter_intent_has_no_implicit_ports() {
        let intent = LinuxFilterIntent::from_specs(None, None, LinuxHostlistMode::All);
        assert!(intent.tcp_ports.is_empty());
        assert!(intent.udp_ports.is_empty());
        assert!(!intent.requires_quic);
    }

    #[test]
    fn group_a02_filter_intent_tcp_only_443() {
        let intent = LinuxFilterIntent::from_specs(Some("443"), None, LinuxHostlistMode::Whitelist);
        assert_eq!(
            intent.tcp_ports,
            vec![PortRange {
                start: 443,
                end: 443
            }]
        );
        assert!(intent.udp_ports.is_empty());
    }

    #[test]
    fn group_a03_filter_intent_custom_tcp_range() {
        let intent =
            LinuxFilterIntent::from_specs(Some("8080-8090,443"), None, LinuxHostlistMode::All);
        assert_eq!(
            intent.tcp_ports,
            vec![
                PortRange {
                    start: 443,
                    end: 443
                },
                PortRange {
                    start: 8080,
                    end: 8090
                }
            ]
        );
    }

    #[test]
    fn group_a04_filter_intent_udp_quic_443() {
        let intent =
            LinuxFilterIntent::from_specs(Some("80,443"), Some("443"), LinuxHostlistMode::All);
        assert_eq!(
            intent.udp_ports,
            vec![PortRange {
                start: 443,
                end: 443
            }]
        );
        assert!(intent.requires_quic);
    }

    #[test]
    fn group_a05_filter_intent_discord_voip_udp_range() {
        let intent =
            LinuxFilterIntent::from_specs(Some("443"), Some("50000-65535"), LinuxHostlistMode::All);
        assert_eq!(
            intent.udp_ports,
            vec![PortRange {
                start: 50000,
                end: 65535
            }]
        );
        assert!(!intent.requires_quic);
    }

    #[test]
    fn group_c01_nftables_plan_generation_and_ownership() {
        let caps = mock_capabilities(true, true);
        let intent =
            LinuxFilterIntent::from_specs(Some("80,443"), Some("443"), LinuxHostlistMode::All);
        let ownership =
            LinuxRuleOwnership::new("inst-12345678", "instance-87654321", 1, 10, "fp123", 200);

        let plan = build_linux_filter_plan(ownership, &intent, &caps);

        assert_eq!(plan.backend, LinuxFirewallBackend::Nftables);
        assert_eq!(plan.queue_number, 200);
        assert!(plan.ownership.table_name.contains("vane_tbl_inst-123"));
        assert!(plan.ownership.chain_name.contains("vane_chn_instance_g1"));

        let batch = render_nftables_batch(&plan);
        assert!(batch.contains("add table ip vane_tbl_inst-123"));
        assert!(batch.contains("add chain ip vane_tbl_inst-123 vane_chn_instance_g1"));
        assert!(batch.contains("dport { 80, 443 } queue num 200"));
        assert!(batch.contains("dport { 443 } queue num 200"));

        let cleanup = render_nftables_cleanup(&plan);
        assert_eq!(
            cleanup,
            format!("delete table ip {}\n", plan.ownership.table_name)
        );
    }

    #[test]
    fn group_d01_iptables_fallback_plan_and_comment_ownership() {
        let caps = mock_capabilities(false, true);
        let intent = LinuxFilterIntent::from_specs(
            Some("443"),
            Some("50000-65535"),
            LinuxHostlistMode::Whitelist,
        );
        let ownership =
            LinuxRuleOwnership::new("inst-12345678", "instance-87654321", 2, 15, "fp456", 200);

        let plan = build_linux_filter_plan(ownership, &intent, &caps);

        assert_eq!(plan.backend, LinuxFirewallBackend::Iptables);
        assert_eq!(plan.apply_steps.len(), 3);

        let (cmd, args) = render_iptables_step_args(&plan.apply_steps[1]).unwrap();
        assert_eq!(cmd, "iptables");
        assert!(args.iter().any(|a: &String| a == "--comment"));
        assert!(args
            .iter()
            .any(|a: &String| a.contains("Vane DPI inst=inst-123")));
    }

    #[test]
    fn group_e01_partial_apply_rollback_simulation() {
        let caps = mock_capabilities(false, true);
        let intent =
            LinuxFilterIntent::from_specs(Some("80,443"), Some("443"), LinuxHostlistMode::All);
        let ownership = LinuxRuleOwnership::new("inst-123", "inst-876", 1, 1, "fp", 200);
        let plan = build_linux_filter_plan(ownership, &intent, &caps);

        let executor = FakeLinuxFirewallExecutor::with_fail_at(2);
        let res = executor.apply(&plan);

        assert!(res.is_err());
        let applied_guard = executor.applied_steps.lock().unwrap();
        assert!(applied_guard.is_empty());
    }

    #[test]
    fn group_g01_metadata_serialization_roundtrip() {
        let ownership =
            LinuxRuleOwnership::new("inst-12345678", "instance-87654321", 5, 42, "fp_hash", 200);
        let meta = PersistedLinuxFilterMetadata {
            schema_version: 1,
            installation_id: ownership.installation_id.clone(),
            instance_id: ownership.instance_id.clone(),
            generation: ownership.generation,
            config_revision: ownership.config_revision,
            config_fingerprint: ownership.config_fingerprint.clone(),
            backend: "nftables".into(),
            queue_number: ownership.queue_number,
            table_name: ownership.table_name.clone(),
            chain_name: ownership.chain_name.clone(),
            created_at: "1700000000".into(),
        };

        let json = serde_json::to_string(&meta).unwrap();
        let deserialized: PersistedLinuxFilterMetadata = serde_json::from_str(&json).unwrap();

        assert_eq!(deserialized.installation_id, "inst-12345678");
        assert_eq!(deserialized.table_name, ownership.table_name);
        assert_eq!(deserialized.queue_number, 200);
    }
}
#[test]
fn production_linux_path_does_not_contain_global_table_cleanup() {
    let source = include_str!("../engine/manager.rs").replace("\r\n", "\n");
    assert!(!source.contains("nft delete table"));
    assert!(!source.contains("vane_mangle"));
}

#[test]
fn production_linux_path_does_not_use_hardcoded_queue_200() {
    let source = include_str!("../engine/manager.rs").replace("\r\n", "\n");
    assert!(!source.contains("queue-num 200"));
    assert!(!source.contains("--qnum=200"));
}

#[test]
fn linux_engine_stages_filter_before_resolving_binary_in_spawn_blocking() {
    let source = include_str!("../engine/manager.rs").replace("\r\n", "\n");
    let fn_start = source
        .find("async fn spawn_and_run_prepared")
        .expect("spawn_and_run_prepared must exist");
    let fn_body = &source[fn_start..];
    let linux_start = fn_body
        .find("#[cfg(target_os = \"linux\")]\n    {")
        .expect("linux block must exist");
    let linux_body = &fn_body[linux_start..];
    let apply_idx = linux_body
        .find("LinuxFilterGuard::apply(")
        .expect("LinuxFilterGuard::apply must run in linux block");
    let blocking_idx = linux_body
        .find("spawn_blocking(")
        .expect("LinuxFilterGuard::apply must run inside spawn_blocking");
    let resolve_idx = linux_body
        .find("EngineManager::resolve_binary_path(")
        .expect("resolve_binary_path must run after staging");
    assert!(blocking_idx < apply_idx);
    assert!(apply_idx < resolve_idx);
}

#[test]
fn characterization_batched_linux_filter_paths_for_nft_and_iptables() {
    use crate::platform::linux::command::test_support::FakeLinuxCommandRunner;
    use crate::platform::linux::{
        build_linux_filter_plan, LinuxFilterIntent, LinuxFirewallBackend, LinuxFirewallExecutor,
        LinuxHostlistMode, LinuxPlatformCapabilities, LinuxRuleOwnership,
        SystemLinuxFirewallExecutor,
    };
    use std::sync::Arc;

    for (nftables, expected_backend) in [(true, "nft"), (false, "iptables")] {
        let caps = LinuxPlatformCapabilities {
            nftables_available: nftables,
            nft_atomic_batch: nftables,
            iptables_available: true,
            ip6tables_available: false,
            nfqueue_available: true,
            comment_match_available: true,
            ipv6_available: nftables,
            effective_uid: 1000,
            has_required_privileges: true,
        };
        let intent =
            LinuxFilterIntent::from_specs(Some("80,443"), Some("443"), LinuxHostlistMode::All);
        let ownership =
            LinuxRuleOwnership::new("inst-12345678", "engine-1234", 1, 10, "fp123", 4242);
        let plan = build_linux_filter_plan(ownership, &intent, &caps);
        if nftables {
            assert_eq!(plan.backend, LinuxFirewallBackend::Nftables);
            assert!(!plan.ipv6_rules.is_empty());
        } else {
            assert_eq!(plan.backend, LinuxFirewallBackend::Iptables);
        }

        let runner = Arc::new(FakeLinuxCommandRunner::success(2));
        let executor = SystemLinuxFirewallExecutor::with_runner_batched(runner.clone(), true);
        assert_eq!(executor.apply(&plan).unwrap(), plan.apply_steps);
        executor.remove(&plan).unwrap();
        let commands = runner.commands();
        assert_eq!(commands.len(), 2);
        assert_eq!(
            commands[0].program,
            crate::platform::linux::helper::VANE_NET_HELPER_PATH
        );
        assert_eq!(commands[0].args[0], "filter-apply");
        assert_eq!(commands[0].args[1], expected_backend);
        assert_eq!(commands[1].args[0], "filter-cleanup");
        assert_eq!(commands[1].args[1], expected_backend);
    }
}
