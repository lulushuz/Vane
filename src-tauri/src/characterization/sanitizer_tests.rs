#[cfg(test)]
mod tests {
    use crate::engine::sanitizer::validate_preset_args;
    use proptest::prelude::*;

    #[test]
    fn b01_allowed_exact_args() {
        let exacts = [
            "--dpi-desync-any-protocol",
            "--dpi-desync-autottl",
            "--debug",
        ];
        for arg in exacts {
            assert!(
                validate_preset_args(&[arg.to_string()]).is_ok(),
                "Exact arg failed: {}",
                arg
            );
        }
        assert!(validate_preset_args(&["--debug2".to_string()]).is_err());
        assert!(validate_preset_args(&["--windivert".to_string()]).is_err());
    }

    #[test]
    fn b02_allowed_prefixes() {
        let prefixed = [
            "--filter-tcp=80",
            "--filter-udp=443",
            "--wf-tcp=80,443",
            "--wf-udp=53",
            "--dpi-desync=fake",
            "--dpi-desync-split-pos=1",
            "--dpi-desync-split-seqovl=1",
            "--dpi-desync-repeats=2",
            "--dpi-desync-fooling=badseq",
            "--dpi-desync-ttl=5",
            "--dpi-desync-cutoff=d3",
            "--dpi-desync-split-http-req=host",
            "--dpi-desync-split-tls=sni",
            "--dpi-desync-badseq-increment=1",
            "--wssize=1300",
        ];
        for arg in prefixed {
            assert!(
                validate_preset_args(&[arg.to_string()]).is_ok(),
                "Prefixed arg failed: {}",
                arg
            );
        }
        for forbidden in [
            "--qnum=200",
            "--dpi-desync-fwmark=0x40000000",
            "--dpi-desync-fwmark=0",
            "--filter-raw=ip",
            "--wf-raw=ip",
            "--wf-raw=@secret.txt",
            "--windivert=filter",
            "tcp.DstPort==443",
            "udp.DstPort==443",
            "icmp.Type==8",
        ] {
            assert!(
                validate_preset_args(&[forbidden.to_string()]).is_err(),
                "Forbidden raw/windivert arg passed: {forbidden}"
            );
        }
    }

    #[test]
    fn b03_unknown_arg_rejected() {
        assert!(validate_preset_args(&["--unknown-desync-mode".to_string()]).is_err());
        assert!(validate_preset_args(&["--evil-flag=1".to_string()]).is_err());
    }

    #[test]
    fn b04_forbidden_shell_characters_tested_individually() {
        let chars = [
            '&', ';', '|', '`', '$', '<', '>', '\'', '"', '\\', '/', '\n', '\r', '\0',
        ];
        for c in chars {
            let arg = format!("--dpi-desync=fake{c}");
            assert!(
                validate_preset_args(std::slice::from_ref(&arg)).is_err(),
                "Forbidden char '{}' was accepted in {}",
                c,
                arg
            );
        }
    }

    #[test]
    fn b05_max_arg_count_boundaries() {
        // 29 args: Pass
        let args_29: Vec<String> = (0..29)
            .map(|_| "--dpi-desync-autottl".to_string())
            .collect();
        assert!(validate_preset_args(&args_29).is_ok());

        // 30 args: Pass (exact limit)
        let args_30: Vec<String> = (0..30)
            .map(|_| "--dpi-desync-autottl".to_string())
            .collect();
        assert!(validate_preset_args(&args_30).is_ok());

        // 31 args: Fail (above limit)
        let args_31: Vec<String> = (0..31)
            .map(|_| "--dpi-desync-autottl".to_string())
            .collect();
        assert!(validate_preset_args(&args_31).is_err());
    }

    #[test]
    fn b06_max_arg_len_boundaries() {
        // 127 chars: exact valid port list below MAX_ARG_LEN (9 + 39*3 + 1 = 127)
        let arg_127 = format!("--wf-tcp={}8", "80,".repeat(39));
        assert_eq!(arg_127.len(), 127);
        assert!(validate_preset_args(&[arg_127]).is_ok());

        // 128 chars: exact MAX_ARG_LEN boundary (9 + 39*3 + 2 = 128)
        let arg_128 = format!("--wf-tcp={}80", "80,".repeat(39));
        assert_eq!(arg_128.len(), 128);
        assert!(validate_preset_args(&[arg_128]).is_ok());

        // 129 chars: above MAX_ARG_LEN boundary (9 + 39*3 + 3 = 129)
        let arg_129 = format!("--wf-tcp={}808", "80,".repeat(39));
        assert_eq!(arg_129.len(), 129);
        assert!(validate_preset_args(&[arg_129]).is_err());
    }

    #[test]
    fn b07_port_list_specifications() {
        assert!(validate_preset_args(&["--wf-tcp=80".to_string()]).is_ok());
        assert!(validate_preset_args(&["--wf-tcp=80,443".to_string()]).is_ok());
        assert!(validate_preset_args(&["--wf-tcp=50000-65535".to_string()]).is_ok());

        // Invalid port specifications
        assert!(validate_preset_args(&["--wf-tcp=0".to_string()]).is_err());
        assert!(validate_preset_args(&["--wf-tcp=65536".to_string()]).is_err());
        assert!(validate_preset_args(&["--wf-tcp=443-80".to_string()]).is_err());
        assert!(validate_preset_args(&["--wf-tcp=".to_string()]).is_err());
        assert!(validate_preset_args(&["--wf-tcp=80,,443".to_string()]).is_err());
    }

    #[test]
    fn b08_cutoff_specifications() {
        assert!(validate_preset_args(&["--dpi-desync-cutoff=d3".to_string()]).is_ok());
        assert!(validate_preset_args(&["--dpi-desync-cutoff=n10".to_string()]).is_ok());
        assert!(validate_preset_args(&["--dpi-desync-cutoff=s5".to_string()]).is_ok());

        // Invalid cutoffs
        assert!(validate_preset_args(&["--dpi-desync-cutoff=x3".to_string()]).is_err());
        assert!(validate_preset_args(&["--dpi-desync-cutoff=d0".to_string()]).is_err());
        assert!(validate_preset_args(&["--dpi-desync-cutoff=".to_string()]).is_err());
    }

    #[test]
    fn b09_ttl_specifications() {
        assert!(validate_preset_args(&["--dpi-desync-ttl=1".to_string()]).is_ok());
        assert!(validate_preset_args(&["--dpi-desync-ttl=255".to_string()]).is_ok());

        // Invalid TTLs
        assert!(validate_preset_args(&["--dpi-desync-ttl=0".to_string()]).is_err());
        assert!(validate_preset_args(&["--dpi-desync-ttl=256".to_string()]).is_err());
        assert!(validate_preset_args(&["--dpi-desync-ttl=-5".to_string()]).is_err());
        assert!(validate_preset_args(&["--dpi-desync-ttl=abc".to_string()]).is_err());
    }

    #[test]
    fn b10_repeats_specifications() {
        assert!(validate_preset_args(&["--dpi-desync-repeats=1".to_string()]).is_ok());
        assert!(validate_preset_args(&["--dpi-desync-repeats=100".to_string()]).is_ok());

        // Invalid repeats
        assert!(validate_preset_args(&["--dpi-desync-repeats=0".to_string()]).is_err());
        assert!(validate_preset_args(&["--dpi-desync-repeats=101".to_string()]).is_err());
    }

    #[test]
    fn b11_split_positions() {
        assert!(validate_preset_args(&["--dpi-desync-split-pos=1".to_string()]).is_ok());
        assert!(validate_preset_args(&["--dpi-desync-split-pos=-1".to_string()]).is_ok());
        assert!(validate_preset_args(&["--dpi-desync-split-pos=sniext".to_string()]).is_ok());
        assert!(validate_preset_args(&["--dpi-desync-split-pos=sniext+1".to_string()]).is_ok());
        assert!(validate_preset_args(&["--dpi-desync-split-pos=sniext-1".to_string()]).is_ok());

        // Invalid split positions
        assert!(validate_preset_args(&["--dpi-desync-split-pos=0".to_string()]).is_err());
        assert!(validate_preset_args(&["--dpi-desync-split-pos=unknown".to_string()]).is_err());
        assert!(validate_preset_args(&["--dpi-desync-split-pos=65536".to_string()]).is_err());
        assert!(validate_preset_args(&["--dpi-desync-split-pos=-65536".to_string()]).is_err());
    }

    #[test]
    fn b12_fooling_modes() {
        assert!(validate_preset_args(&["--dpi-desync-fooling=badseq".to_string()]).is_ok());
        assert!(validate_preset_args(&["--dpi-desync-fooling=badseq,md5sig".to_string()]).is_ok());

        // Invalid fooling modes
        assert!(validate_preset_args(&["--dpi-desync-fooling=unknown".to_string()]).is_err());
        assert!(validate_preset_args(&["--dpi-desync-fooling=".to_string()]).is_err());
    }

    #[test]
    fn b13_sanitizer_rejects_out_of_order_phase_for_fake_then_syndata() {
        let args = vec!["--dpi-desync=fake,syndata".to_string()];
        assert!(
            validate_preset_args(&args).is_err(),
            "Sanitizer must reject descending phase order"
        );
    }

    #[test]
    fn b14_wssize_specifications() {
        assert!(validate_preset_args(&["--wssize=1300".to_string()]).is_ok());
        assert!(validate_preset_args(&["--wssize=65535".to_string()]).is_ok());
        assert!(validate_preset_args(&["--wssize=65536".to_string()]).is_err());
        // wssize range 1:6 notation is currently rejected by u32 parse requirement
        assert!(validate_preset_args(&["--wssize=1:6".to_string()]).is_err());
    }

    proptest! {
        #[test]
        fn b15_proptest_shell_injection_characters_always_rejected(
            prefix in "--dpi-desync=",
            inject_char in "[&;|`$<>'\"\\\\/\n\r\0]",
            suffix in "[a-zA-Z0-9_-]{1,10}"
        ) {
            let arg = format!("{prefix}{inject_char}{suffix}");
            let res = validate_preset_args(&[arg]);
            prop_assert!(res.is_err());
        }
    }

    #[test]
    fn b16_hostlist_args_are_rejected_in_presets() {
        let preset_hostlist_paths = [
            "--hostlist=/home/user/.local/share/vane/whitelist.txt",
            "--hostlist-exclude=/home/user/.local/share/vane/exclude.txt",
            "--hostlist=C:\\Users\\app\\AppData\\Local\\Vane\\hostlist.txt",
            "--hostlist=/var/lib/vane/whitelist.txt",
            "--hostlist=whitelist.txt",
        ];
        for arg in preset_hostlist_paths {
            assert!(
                validate_preset_args(&[arg.to_string()]).is_err(),
                "Hostlist arg must be rejected in user/remote presets: {arg}"
            );
        }
    }

    #[test]
    fn b17_hostlist_dangerous_inputs_rejected() {
        let dangerous_paths = [
            "--hostlist=../etc/passwd",
            "--hostlist=../../evil.txt",
            "--hostlist=/home/user/../../etc/shadow",
            "--hostlist=/etc/passwd;rm -rf /",
            "--hostlist=/tmp/test|cat /etc/passwd",
            "--hostlist=/tmp/test`id`",
            "--hostlist=/tmp/test$HOME",
            "--hostlist=/tmp/test'--evil",
            "--hostlist=/tmp/test\"--evil",
            "--hostlist=",
            "--hostlist-exclude=",
        ];
        for arg in dangerous_paths {
            assert!(
                validate_preset_args(&[arg.to_string()]).is_err(),
                "Dangerous hostlist was accepted: {arg}"
            );
        }
    }
}
