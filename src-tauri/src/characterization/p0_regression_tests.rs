#[cfg(test)]
mod tests {
    use crate::characterization::TempTestDir;
    use crate::coordinator::RuntimeCoordinator;
    use crate::dns::transaction::disable_kill_switch_then_restore_dns;
    use crate::engine::logger::spawn_log_reader;
    use crate::engine::manager::{EngineEventDispatcher, EngineState, EngineStatus};
    use crate::presets::remote::{fetch_remote_presets_from_urls, RemoteFetchOutcome};
    use crate::settings::{
        merge_ui_preferences_at_paths, parse_store, write_runtime_settings_at_paths,
        RuntimeSettings, SETTINGS_KEY,
    };
    use serde_json::{json, Value};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const TEST_MINISIGN_PUBKEY: &str = "RWQRIjNEVWZ3iHNmrRhiyhWP4q68lBjPIdHZaCGArbkmgqAOyp5j/S0z";
    const TEST_SIGNED_MANIFEST: &str =
        r#"{"version":"1.2.3","updatedAt":"2026-07-29","presets":[]}"#;
    const TEST_VALID_MINISIG: &str = "untrusted comment: signature from vane test key\nRUQRIjNEVWZ3iNKcuAKFIe+iXcxX7+UNp8XvdZbwcC7gr9/7uenWcy87LgmlwrUcTDHahLfIlB8oW2Mulf6r0dL3qzPlouI2SAU=\ntrusted comment: timestamp:1700000000\tfile:presets.json\nC7weWsJW/6sLn0mEK38sJHT/MOOqLkHpEQvo6Hkb/q/EIoZMQ1SdDq5augud6b7Y9i9YuaKbvceOfzFEYWufDA==\n";

    #[test]
    fn p0_2_kill_switch_disable_runs_before_dns_restore_and_aborts_on_failure() {
        let order = Arc::new(Mutex::new(Vec::new()));
        let o1 = order.clone();
        let o2 = order.clone();
        let ok = disable_kill_switch_then_restore_dns(
            move || {
                o1.lock().unwrap().push("remove_kill_switch");
                Ok(())
            },
            move || {
                o2.lock().unwrap().push("restore_dns");
                Ok(())
            },
        );
        assert!(ok.is_ok());
        assert_eq!(
            *order.lock().unwrap(),
            vec!["remove_kill_switch", "restore_dns"]
        );

        let fail_order = Arc::new(Mutex::new(Vec::new()));
        let f1 = fail_order.clone();
        let f2 = fail_order.clone();
        let err = disable_kill_switch_then_restore_dns(
            move || {
                f1.lock().unwrap().push("remove_kill_switch");
                Err("polkit cancelled".into())
            },
            move || {
                f2.lock().unwrap().push("restore_dns");
                Ok(())
            },
        );
        assert!(err.is_err());
        assert_eq!(*fail_order.lock().unwrap(), vec!["remove_kill_switch"]);
    }

    #[test]
    fn p0_3_ui_preferences_merge_cannot_resurrect_kill_switch_or_proxy() {
        let dir = TempTestDir::new("p0-3");
        let primary = dir.path().join("settings.json");
        let backup = dir.path().join("settings.json.bak");

        let runtime = RuntimeSettings {
            kill_switch: false,
            proxy_socks5: String::new(),
            ..Default::default()
        };
        write_runtime_settings_at_paths(&primary, &backup, &runtime).unwrap();

        let stale_ui_write = json!({
            "state": {
                "language": "en",
                "killSwitch": true,
                "proxySocks5": "127.0.0.1:9999",
            },
            "version": 2,
        })
        .to_string();
        merge_ui_preferences_at_paths(&primary, &backup, SETTINGS_KEY, &stale_ui_write).unwrap();

        let store = parse_store(&primary).unwrap();
        let envelope: Value = serde_json::from_str(store[SETTINGS_KEY].as_str().unwrap()).unwrap();
        assert_eq!(envelope["state"]["language"], "en");
        assert_eq!(envelope["state"]["killSwitch"], false);
        assert_eq!(envelope["state"]["proxySocks5"], "");
    }

    #[tokio::test]
    async fn p0_4_stopping_notify_wakes_multiple_waiters_and_process_handle_terminates_child() {
        let done = Arc::new(tokio::sync::Notify::new());
        let state = EngineState::Stopping {
            done: Arc::clone(&done),
        };
        let EngineState::Stopping { done: waiter_done } = state else {
            panic!("expected Stopping");
        };

        let w1 = {
            let n = Arc::clone(&waiter_done);
            tokio::spawn(async move {
                n.notified().await;
            })
        };
        let w2 = {
            let n = Arc::clone(&waiter_done);
            tokio::spawn(async move {
                n.notified().await;
            })
        };
        tokio::task::yield_now().await;
        done.notify_waiters();
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            w1.await.unwrap();
            w2.await.unwrap();
        })
        .await
        .expect("both waiters must wake promptly");

        #[cfg(unix)]
        {
            let child = tokio::process::Command::new("/bin/sh")
                .args(["-c", "sleep 30"])
                .stdin(std::process::Stdio::piped())
                .spawn()
                .expect("spawn dummy sleep child");
            let pid = child.id().expect("child pid");
            let mut handle = crate::engine::process::ProcessHandle::new(
                child,
                pid,
                #[cfg(target_os = "linux")]
                None,
            );
            let started = std::time::Instant::now();
            handle
                .terminate()
                .await
                .expect("terminate must exit cleanly");
            assert!(
                started.elapsed() < std::time::Duration::from_secs(2),
                "terminate took too long: {:?}",
                started.elapsed()
            );
            // kill(pid, 0) must fail with ESRCH once reaped.
            let alive = unsafe { libc::kill(pid as libc::pid_t, 0) == 0 };
            assert!(!alive, "child pid {pid} is still alive after terminate()");
        }
    }

    #[test]
    fn p0_5_runtime_coordinator_hydrates_settings_and_exposes_consistent_snapshot() {
        let coordinator = RuntimeCoordinator::new();
        let hydrated = RuntimeSettings {
            active_preset_id: "tr-2".into(),
            bypass_mode: "whitelist".into(),
            whitelist_domains: vec!["discord.com".into()],
            kill_switch: true,
            dns_protocol: "dot".into(),
            ..Default::default()
        };
        coordinator.hydrate_settings(hydrated.clone());
        assert_eq!(coordinator.current_settings(), hydrated);

        let snap = coordinator.snapshot(EngineStatus::Stopped);
        assert_eq!(snap.state_revision, 1);
        assert_eq!(snap.active_preset_id, "tr-2");
        assert_eq!(snap.bypass_mode, "whitelist");
        assert_eq!(snap.whitelist_domains, vec!["discord.com"]);
        assert!(snap.kill_switch);
        assert_eq!(snap.dns_protocol, "dot");
    }

    #[test]
    fn p0_6_legacy_linux_non_batch_firewall_files_are_absent_and_helper_exempts_dot_853() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        assert!(!manifest_dir.join("src/platform/linux/iptables.rs").exists());
        assert!(!manifest_dir.join("src/platform/linux/nftables.rs").exists());
        let helper = include_str!("../platform/linux/assets/vane-net-helper.sh");
        assert!(helper.contains("853"));
    }

    #[derive(Clone, Default)]
    struct RecordingDispatcher {
        batches: Arc<Mutex<Vec<Vec<String>>>>,
    }

    impl EngineEventDispatcher for RecordingDispatcher {
        fn emit_log_batch(&self, batch: Vec<String>) {
            self.batches.lock().unwrap().push(batch);
        }
        fn emit_status(&self, _status: &EngineStatus) {}
        fn resolve_path(
            &self,
            _path: &str,
            _base: tauri::path::BaseDirectory,
        ) -> Result<PathBuf, tauri::Error> {
            unreachable!("spawn_log_reader does not call resolve_path")
        }
        fn clone_app_handle(&self) -> tauri::AppHandle {
            unreachable!("spawn_log_reader does not call clone_app_handle")
        }
    }

    #[tokio::test]
    async fn engine_logger_spawn_log_reader_formats_and_truncates_over_1024_chars() {
        let (mut writer, reader) = tokio::io::duplex(8192);
        let dispatcher = RecordingDispatcher::default();
        spawn_log_reader(reader, dispatcher.clone(), Some("ERR"));

        let long_line = "a".repeat(1500);
        writer
            .write_all(format!("Permission denied\n{long_line}\n").as_bytes())
            .await
            .unwrap();
        drop(writer);

        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if !dispatcher.batches.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("spawn_log_reader should flush batches on EOF");

        let lines: Vec<String> = dispatcher
            .batches
            .lock()
            .unwrap()
            .iter()
            .flatten()
            .cloned()
            .collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("[HATA] Erişim reddedildi"));
        assert!(lines[1].starts_with("[HATA] "));
        assert_eq!(lines[1].trim_start_matches("[HATA] ").chars().count(), 1024);
    }

    async fn spawn_static_http_server(status: u16, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf).await;
                let resp = format!(
                    "HTTP/1.1 {status} TEST\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn remote_preset_fetch_handles_offline_invalid_sig_downgrade_unchanged_and_updated() {
        // 1. HTTP 500 -> Offline
        let err_url = spawn_static_http_server(500, "boom").await;
        let offline = fetch_remote_presets_from_urls(
            &format!("{err_url}/presets.json"),
            &format!("{err_url}/presets.json.minisig"),
            TEST_MINISIGN_PUBKEY,
            None,
        )
        .await;
        assert!(matches!(offline, RemoteFetchOutcome::Offline));

        // 2. Invalid signature -> SignatureInvalid
        let ok_manifest = spawn_static_http_server(200, TEST_SIGNED_MANIFEST).await;
        let bad_sig = spawn_static_http_server(200, "not a valid minisig").await;
        let invalid = fetch_remote_presets_from_urls(
            &format!("{ok_manifest}/presets.json"),
            &format!("{bad_sig}/presets.json.minisig"),
            TEST_MINISIGN_PUBKEY,
            None,
        )
        .await;
        assert!(matches!(invalid, RemoteFetchOutcome::SignatureInvalid));

        // 3. Valid signature with higher cached version -> VersionDowngrade
        let m_url = spawn_static_http_server(200, TEST_SIGNED_MANIFEST).await;
        let s_url = spawn_static_http_server(200, TEST_VALID_MINISIG).await;
        let downgrade = fetch_remote_presets_from_urls(
            &format!("{m_url}/presets.json"),
            &format!("{s_url}/presets.json.minisig"),
            TEST_MINISIGN_PUBKEY,
            Some("2.0.0"),
        )
        .await;
        assert!(matches!(
            downgrade,
            RemoteFetchOutcome::VersionDowngrade { .. }
        ));

        // 4. Valid signature with same cached version -> VersionUnchanged
        let m_url = spawn_static_http_server(200, TEST_SIGNED_MANIFEST).await;
        let s_url = spawn_static_http_server(200, TEST_VALID_MINISIG).await;
        let unchanged = fetch_remote_presets_from_urls(
            &format!("{m_url}/presets.json"),
            &format!("{s_url}/presets.json.minisig"),
            TEST_MINISIGN_PUBKEY,
            Some("1.2.3"),
        )
        .await;
        assert!(matches!(unchanged, RemoteFetchOutcome::VersionUnchanged));

        // 5. Valid signature with no cached version -> Updated
        let m_url = spawn_static_http_server(200, TEST_SIGNED_MANIFEST).await;
        let s_url = spawn_static_http_server(200, TEST_VALID_MINISIG).await;
        let updated = fetch_remote_presets_from_urls(
            &format!("{m_url}/presets.json"),
            &format!("{s_url}/presets.json.minisig"),
            TEST_MINISIGN_PUBKEY,
            None,
        )
        .await;
        match updated {
            RemoteFetchOutcome::Updated(manifest, _, _) => {
                assert_eq!(manifest.version, "1.2.3");
                assert!(manifest.presets.is_empty());
            }
            other => panic!("expected Updated, got {other:?}"),
        }
    }
}
