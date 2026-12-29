#[cfg(test)]
mod tests {
    use crate::dns::firewall_plan::{
        build_kill_switch_plan, execute_firewall_plan, FirewallExecutionError, FirewallExecutor,
        FirewallPlatform, FirewallStep,
    };
    use crate::dns::runtime_config::{
        verify_dns_config, DnsConfigCandidate, DnsConfigFingerprint, DnsConfigRevision,
        DnsProtocol, DnsProvider, DnsSocksCandidate, DnsValidationError, VerifiedDnsSocks,
    };

    // Fake Firewall Executor for Step Failure Injection and Call Recording
    struct FakeFirewallExecutor {
        pub fail_at_step: Option<usize>,
        pub events: std::sync::Mutex<Vec<String>>,
    }

    impl FirewallExecutor for FakeFirewallExecutor {
        fn execute(&self, step: &FirewallStep) -> Result<(), FirewallExecutionError> {
            match step {
                FirewallStep::AddRule(spec) => {
                    self.events
                        .lock()
                        .unwrap()
                        .push(format!("add:{}", spec.name));
                    if spec.name.contains("UDP53") && self.fail_at_step == Some(3) {
                        return Err(FirewallExecutionError::CommandFailed(
                            "Injected simulated step failure".into(),
                        ));
                    }
                }
                FirewallStep::RemoveRule(spec) => {
                    self.events
                        .lock()
                        .unwrap()
                        .push(format!("remove:{}", spec.name));
                }
            }
            Ok(())
        }
    }

    // ─── Group A: DNS Validation ───

    #[test]
    fn a01_doh_cloudflare_valid() {
        let candidate = DnsConfigCandidate {
            enabled: true,
            protocol: "doh".into(),
            provider: Some("cloudflare".into()),
            adblock: true,
            cache_enabled: true,
            socks5: None,
            kill_switch: false,
            health_check_targets: Vec::new(),
        };
        let verified = verify_dns_config(candidate, DnsConfigRevision::new(1)).unwrap();
        assert_eq!(verified.protocol, DnsProtocol::Doh);
        assert_eq!(verified.provider, DnsProvider::Cloudflare);
    }

    #[test]
    fn a02_dot_google_valid() {
        let candidate = DnsConfigCandidate {
            enabled: true,
            protocol: "dot".into(),
            provider: Some("google".into()),
            adblock: false,
            cache_enabled: true,
            socks5: None,
            kill_switch: true,
            health_check_targets: Vec::new(),
        };
        let verified = verify_dns_config(candidate, DnsConfigRevision::new(1)).unwrap();
        assert_eq!(verified.protocol, DnsProtocol::Dot);
        assert_eq!(verified.provider, DnsProvider::Google);
    }

    #[test]
    fn a03_doq_rejection() {
        let candidate = DnsConfigCandidate {
            enabled: true,
            protocol: "doq".into(),
            provider: Some("cloudflare".into()),
            adblock: false,
            cache_enabled: true,
            socks5: None,
            kill_switch: false,
            health_check_targets: Vec::new(),
        };
        let err = verify_dns_config(candidate, DnsConfigRevision::new(1)).unwrap_err();
        assert_eq!(err, DnsValidationError::UnsupportedProtocolDoQ);
    }

    #[test]
    fn a04_unknown_provider_rejection() {
        let candidate = DnsConfigCandidate {
            enabled: true,
            protocol: "doh".into(),
            provider: Some("unknown_provider".into()),
            adblock: false,
            cache_enabled: true,
            socks5: None,
            kill_switch: false,
            health_check_targets: Vec::new(),
        };
        let err = verify_dns_config(candidate, DnsConfigRevision::new(1)).unwrap_err();
        assert_eq!(
            err,
            DnsValidationError::UnsupportedProvider("unknown_provider".into())
        );
    }

    #[test]
    fn a05_dot_with_socks5_rejected() {
        let candidate = DnsConfigCandidate {
            enabled: true,
            protocol: "dot".into(),
            provider: Some("cloudflare".into()),
            adblock: false,
            cache_enabled: true,
            socks5: Some(DnsSocksCandidate {
                host: "127.0.0.1".into(),
                port: 1080,
                username: None,
                password: None,
            }),
            kill_switch: false,
            health_check_targets: Vec::new(),
        };
        let err = verify_dns_config(candidate, DnsConfigRevision::new(1)).unwrap_err();
        assert_eq!(err, DnsValidationError::DotWithSocks5NotAllowed);
    }

    #[test]
    fn a06_health_check_targets_are_normalized_and_default_when_empty() {
        let candidate = DnsConfigCandidate {
            enabled: true,
            protocol: "doh".into(),
            provider: Some("cloudflare".into()),
            adblock: false,
            cache_enabled: true,
            socks5: None,
            kill_switch: false,
            health_check_targets: vec![
                "https://Cloudflare.com/cdn-cgi".into(),
                "cloudflare.com".into(),
                "*.wildcard.example".into(),
                "quad9.net:443".into(),
            ],
        };
        let verified = verify_dns_config(candidate, DnsConfigRevision::new(1)).unwrap();
        assert_eq!(
            verified.health_check_targets,
            vec!["cloudflare.com".to_string(), "quad9.net".to_string()]
        );

        let empty_candidate = DnsConfigCandidate {
            enabled: true,
            protocol: "doh".into(),
            provider: Some("cloudflare".into()),
            adblock: false,
            cache_enabled: true,
            socks5: None,
            kill_switch: false,
            health_check_targets: Vec::new(),
        };
        let verified_empty = verify_dns_config(empty_candidate, DnsConfigRevision::new(2)).unwrap();
        assert_eq!(
            verified_empty.health_check_targets,
            vec![crate::dns::DEFAULT_HEALTH_CHECK_TARGET.to_string()]
        );
    }

    // ─── Group B: Revision & Fingerprint ───

    #[test]
    fn b01_identical_config_produces_identical_fingerprint() {
        let fp1 = DnsConfigFingerprint::compute(
            true,
            DnsProtocol::Doh,
            DnsProvider::Cloudflare,
            true,
            true,
            None,
            false,
        );
        let fp2 = DnsConfigFingerprint::compute(
            true,
            DnsProtocol::Doh,
            DnsProvider::Cloudflare,
            true,
            true,
            None,
            false,
        );
        assert_eq!(fp1, fp2);
    }

    #[test]
    fn b02_protocol_change_changes_fingerprint() {
        let fp1 = DnsConfigFingerprint::compute(
            true,
            DnsProtocol::Doh,
            DnsProvider::Cloudflare,
            true,
            true,
            None,
            false,
        );
        let fp2 = DnsConfigFingerprint::compute(
            true,
            DnsProtocol::Dot,
            DnsProvider::Cloudflare,
            true,
            true,
            None,
            false,
        );
        assert_ne!(fp1, fp2);
    }

    #[test]
    fn b03_socks_credentials_redacted_in_debug() {
        let socks = VerifiedDnsSocks {
            host: "127.0.0.1".into(),
            port: 1080,
            username: Some("secret_user".into()),
            password: Some("super_secret_pass".into()),
        };
        let debug_str = format!("{:?}", socks);
        assert!(!debug_str.contains("secret_user"));
        assert!(!debug_str.contains("super_secret_pass"));
        assert!(debug_str.contains("[REDACTED]"));
    }

    // ─── Group F: Firewall Plan & Ownership ───

    #[test]
    fn f01_build_kill_switch_plan_names_contain_ownership() {
        let plan = build_kill_switch_plan(
            "inst12345678",
            "instance87654321",
            DnsConfigRevision::new(42),
            &DnsConfigFingerprint("fp123".into()),
            FirewallPlatform::Windows,
            true,
        );
        assert_eq!(plan.apply_steps.len(), 4);
        assert!(plan.ownership.rule_ids[0].contains("Vane-DNS-inst1234-instance-r42"));
    }

    // ─── Group G: Partial Apply Rollback ───

    #[test]
    fn g01_partial_apply_failure_executes_reverse_rollback() {
        let plan = build_kill_switch_plan(
            "inst12345678",
            "instance87654321",
            DnsConfigRevision::new(42),
            &DnsConfigFingerprint("fp123".into()),
            FirewallPlatform::Windows,
            true,
        );

        let fake_executor = FakeFirewallExecutor {
            fail_at_step: Some(3),
            events: std::sync::Mutex::new(Vec::new()),
        };
        let res = execute_firewall_plan(&fake_executor, &plan);
        assert!(res.is_err());

        let events = fake_executor.events.lock().unwrap().clone();
        assert_eq!(
            events,
            vec![
                format!("add:{}", plan.ownership.rule_ids[0]),
                format!("add:{}", plan.ownership.rule_ids[1]),
                format!("add:{}", plan.ownership.rule_ids[2]),
                format!("remove:{}", plan.ownership.rule_ids[1]),
                format!("remove:{}", plan.ownership.rule_ids[0]),
            ]
        );
    }

    // ─── Group H: Disabled Plan & Ownership Rules ───

    #[test]
    fn h01_disabled_kill_switch_plan_emits_no_steps_and_retains_ownership_ids() {
        let plan = build_kill_switch_plan(
            "legacy-inst",
            "legacy-instance",
            DnsConfigRevision::new(1),
            &DnsConfigFingerprint("fp_legacy".into()),
            FirewallPlatform::Windows,
            false,
        );
        assert!(plan.apply_steps.is_empty());
        assert!(plan.rollback_steps.is_empty());
        assert!(plan.remove_steps.is_empty());
        assert_eq!(plan.ownership.rule_ids.len(), 4);
        assert!(plan
            .ownership
            .rule_ids
            .iter()
            .all(|id| id.starts_with("Vane-DNS-legacy-i-legacy-i-r1-")));
    }

    #[test]
    fn every_public_dns_mutation_uses_transaction_manager() {
        let commands_mod = include_str!("../commands/mod.rs");
        let commands_engine = include_str!("../commands/engine.rs");
        let commands_presets = include_str!("../commands/presets.rs");
        let commands_dns = include_str!("../commands/dns.rs");
        let commands_bypass = include_str!("../commands/bypass.rs");
        let commands_system = include_str!("../commands/system.rs");
        let app = include_str!("../lib.rs");
        let watchdog = include_str!("../dns/watchdog.rs");
        let coordinator = include_str!("../coordinator/mod.rs");
        for source in [
            commands_mod,
            commands_engine,
            commands_presets,
            commands_dns,
            commands_bypass,
            commands_system,
            app,
            watchdog,
            coordinator,
        ] {
            assert!(!source.contains("crate::dns::apply_dns("));
            assert!(!source.contains("crate::dns::restore_dns_snapshot("));
            assert!(!source.contains("crate::dns::reset_dns_to_dhcp("));
        }
        assert!(commands_dns.contains("dns_transaction_manager"));
        assert!(watchdog.contains("coordinator.watchdog_rollback()"));
        assert!(coordinator.contains("dns_transaction_manager"));
    }

    #[test]
    fn engine_start_does_not_directly_change_system_dns() {
        let manager = include_str!("../engine/manager.rs");
        assert!(!manager.contains("apply_dns("));
        assert!(!manager.contains("restore_dns_snapshot"));
        assert!(!manager.contains("reset_dns_to_dhcp"));
    }

    #[test]
    fn watchdog_change_uses_transaction_snapshot_and_rollback() {
        let commands_dns = include_str!("../commands/dns.rs");
        let watchdog = include_str!("../dns/watchdog.rs");
        assert!(commands_dns.contains("start_dns_forwarder_runtime"));
        assert!(commands_dns.contains("apply_candidate(candidate"));
        assert!(watchdog.contains("crate::ipc::DNS_WATCHDOG_ROLLBACK_CODE"));
        assert_eq!(
            crate::ipc::DNS_WATCHDOG_ROLLBACK_CODE,
            "DNS_WATCHDOG_TRANSACTION_ROLLBACK_COMPLETED"
        );
    }
}
