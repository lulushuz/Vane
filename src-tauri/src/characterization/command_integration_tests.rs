#[cfg(test)]
mod tests {
    use crate::characterization::TempTestDir;
    use crate::commands;
    use crate::config::loader::ConfigLoader;
    use crate::config::preset::Preset;
    use crate::settings::{self, RuntimeSettings};
    use serde_json::{json, Value};
    use tauri::ipc::{CallbackFn, InvokeBody, InvokeResponseBody};
    use tauri::test::{get_ipc_response, mock_builder, INVOKE_KEY};
    use tauri::webview::InvokeRequest;
    use tauri::WebviewWindowBuilder;

    fn build_test_app() -> (tauri::App<tauri::test::MockRuntime>, TempTestDir) {
        let dir = TempTestDir::new("cmd-ipc");
        let mut context = tauri::test::mock_context(tauri::test::noop_assets());
        context.config_mut().identifier = "com.vane.dpi".to_string();
        context.config_mut().app.app_directories_override = Some(
            tauri::utils::config::AppDirectoriesOverride::Root(dir.path().to_path_buf()),
        );
        let state = crate::build_app_state(ConfigLoader::new(), reqwest::Client::new());
        let app = mock_builder()
            .manage(state)
            .invoke_handler(tauri::generate_handler![
                commands::get_engine_status,
                commands::get_runtime_snapshot,
                commands::list_presets,
                commands::save_custom_preset,
                commands::delete_custom_preset,
                commands::list_dns_providers,
                commands::get_advanced_capabilities,
                commands::validate_socks5_proxy,
                commands::get_recent_logs,
                commands::clear_recent_logs,
                commands::export_support_bundle,
                commands::get_cached_geoip,
                commands::get_system_info,
                commands::export_preset,
                commands::get_artifact_integrity_status,
                settings::settings_get,
                settings::settings_set,
                settings::settings_remove,
            ])
            .build(context)
            .expect("build mock tauri app");
        (app, dir)
    }

    fn invoke_json(
        webview: &tauri::WebviewWindow<tauri::test::MockRuntime>,
        cmd: &str,
        body: Value,
    ) -> Result<InvokeResponseBody, Value> {
        get_ipc_response(
            webview,
            InvokeRequest {
                cmd: cmd.to_string(),
                callback: CallbackFn(0),
                error: CallbackFn(1),
                url: if cfg!(any(windows, target_os = "android")) {
                    "http://tauri.localhost"
                } else {
                    "tauri://localhost"
                }
                .parse()
                .unwrap(),
                body: InvokeBody::Json(body),
                headers: Default::default(),
                invoke_key: INVOKE_KEY.to_string(),
            },
        )
    }

    fn unwrap_json(res: Result<InvokeResponseBody, Value>) -> Value {
        match res.expect("IPC command should succeed") {
            InvokeResponseBody::Json(s) => serde_json::from_str(&s).expect("valid JSON string"),
            InvokeResponseBody::Raw(bytes) => {
                serde_json::from_slice(&bytes).expect("valid JSON body")
            }
        }
    }

    #[test]
    fn read_commands_return_structured_payloads_via_real_tauri_ipc() {
        let (app, _dir) = build_test_app();
        let webview = WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .expect("create main webview");

        let status = unwrap_json(invoke_json(&webview, "get_engine_status", json!({})));
        assert_eq!(status["variant"], "stopped");

        let snap = unwrap_json(invoke_json(&webview, "get_runtime_snapshot", json!({})));
        assert_eq!(snap["stateRevision"], 1);
        assert_eq!(snap["engineStatus"]["variant"], "stopped");

        let presets = unwrap_json(invoke_json(&webview, "list_presets", json!({})));
        assert!(presets.as_array().is_some_and(|arr| !arr.is_empty()));

        let providers = unwrap_json(invoke_json(&webview, "list_dns_providers", json!({})));
        assert!(providers.as_array().is_some_and(|arr| !arr.is_empty()));

        let caps = unwrap_json(invoke_json(
            &webview,
            "get_advanced_capabilities",
            json!({}),
        ));
        assert!(caps["platform"].is_string());
        assert_eq!(caps["options"]["mss"]["state"], "unsupported");

        let ok_proxy = unwrap_json(invoke_json(
            &webview,
            "validate_socks5_proxy",
            json!({ "proxy": "socks5h://127.0.0.1:1080" }),
        ));
        assert_eq!(ok_proxy, "127.0.0.1:1080");

        let bad_proxy = invoke_json(
            &webview,
            "validate_socks5_proxy",
            json!({ "proxy": "user:pass@127.0.0.1:1080" }),
        );
        assert!(bad_proxy.is_err());

        let logs = unwrap_json(invoke_json(&webview, "get_recent_logs", json!({})));
        assert!(logs.is_array());

        let geoip = unwrap_json(invoke_json(&webview, "get_cached_geoip", json!({})));
        assert!(geoip.is_null());

        let sys_info = unwrap_json(invoke_json(&webview, "get_system_info", json!({})));
        assert!(sys_info["os"].is_string());
        assert!(sys_info["device_model"].is_string());

        let integrity = unwrap_json(invoke_json(
            &webview,
            "get_artifact_integrity_status",
            json!({}),
        ));
        assert!(integrity["status"].is_string());
        let integrity_str = integrity.to_string();
        assert!(!integrity_str.contains("/home/"));
        assert!(!integrity_str.contains("C:\\Users\\"));
    }

    #[test]
    fn settings_set_ipc_enforces_ui_only_keys_and_cannot_mutate_runtime_state() {
        let (app, _dir) = build_test_app();
        let webview = WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .expect("create main webview");

        let seed = RuntimeSettings {
            kill_switch: false,
            bypass_mode: "all".into(),
            ..Default::default()
        };
        settings::write_runtime_settings(app.handle(), &seed).expect("seed runtime settings");

        let attempt = json!({
            "state": {
                "language": "tr",
                "killSwitch": true,
                "bypassMode": "whitelist",
            },
            "version": 2,
        });
        let set_res = invoke_json(
            &webview,
            "settings_set",
            json!({
                "key": "vane-settings",
                "value": attempt.to_string(),
            }),
        );
        assert!(set_res.is_ok(), "settings_set should succeed: {set_res:?}");

        let raw_opt = unwrap_json(invoke_json(
            &webview,
            "settings_get",
            json!({ "key": "vane-settings" }),
        ));
        let stored_str = raw_opt.as_str().expect("stored JSON string");
        let parsed: Value = serde_json::from_str(stored_str).expect("valid stored JSON");
        assert_eq!(parsed["state"]["language"], "tr");
        assert_eq!(parsed["state"]["killSwitch"], false);
        assert_eq!(parsed["state"]["bypassMode"], "all");

        let _ = invoke_json(
            &webview,
            "settings_remove",
            json!({ "key": "vane-settings" }),
        );
    }

    #[test]
    fn custom_preset_crud_and_builtin_protection_work_via_ipc() {
        let (app, _dir) = build_test_app();
        let webview = WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .expect("create main webview");

        let custom_id = format!("custom-ipc-test-{}", std::process::id());
        let custom_preset = Preset {
            id: custom_id.clone(),
            label: "IPC Test Preset".into(),
            description: "Created by command_integration_tests".into(),
            icon: "zap".into(),
            args: vec!["--wf-tcp=80,443".into(), "--dpi-desync=fake".into()],
            is_custom: true,
            priority: 10,
            category: Default::default(),
        };

        assert!(invoke_json(
            &webview,
            "save_custom_preset",
            json!({ "preset": custom_preset }),
        )
        .is_ok());

        let presets = unwrap_json(invoke_json(&webview, "list_presets", json!({})));
        assert!(presets
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == custom_id));

        // Built-in overwrite and delete must be rejected.
        let overwrite_builtin = Preset {
            id: "tr-1".into(),
            label: "Evil".into(),
            description: String::new(),
            icon: "zap".into(),
            args: vec!["--wf-tcp=443".into(), "--dpi-desync=fake".into()],
            is_custom: true,
            priority: 1,
            category: Default::default(),
        };
        assert!(invoke_json(
            &webview,
            "save_custom_preset",
            json!({ "preset": overwrite_builtin }),
        )
        .is_err());
        assert!(invoke_json(
            &webview,
            "delete_custom_preset",
            json!({ "presetId": "tr-1" }),
        )
        .is_err());

        // Delete custom preset cleanly.
        assert!(invoke_json(
            &webview,
            "delete_custom_preset",
            json!({ "presetId": custom_id }),
        )
        .is_ok());
        let after = unwrap_json(invoke_json(&webview, "list_presets", json!({})));
        assert!(!after
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == custom_id));
    }

    #[test]
    fn export_preset_ipc_writes_valid_vane_and_rejects_unsafe_inputs() {
        let (app, _dir) = build_test_app();
        let webview = WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .expect("create main webview");

        let export_path =
            std::env::temp_dir().join(format!("vane-ipc-export-{}.vane", std::process::id()));
        let content =
            json!({ "id": "p1", "label": "Exported", "args": ["--wf-tcp=443"] }).to_string();

        let ok = invoke_json(
            &webview,
            "export_preset",
            json!({
                "filePath": export_path.to_str().unwrap(),
                "content": content,
            }),
        );
        assert!(ok.is_ok(), "valid export should succeed: {ok:?}");
        let written = std::fs::read_to_string(&export_path).expect("read exported file");
        assert_eq!(written, content);
        let _ = std::fs::remove_file(&export_path);

        assert!(invoke_json(
            &webview,
            "export_preset",
            json!({
                "filePath": std::env::temp_dir().join("bad.json").to_str().unwrap(),
                "content": content,
            }),
        )
        .is_err());
        assert!(invoke_json(
            &webview,
            "export_preset",
            json!({
                "filePath": r"\\evil\share\preset.vane",
                "content": content,
            }),
        )
        .is_err());
        assert!(invoke_json(
            &webview,
            "export_preset",
            json!({
                "filePath": "../traversal.vane",
                "content": content,
            }),
        )
        .is_err());
        assert!(invoke_json(
            &webview,
            "export_preset",
            json!({
                "filePath": export_path.to_str().unwrap(),
                "content": "{not-valid-json",
            }),
        )
        .is_err());
    }

    #[test]
    fn clear_recent_logs_and_export_support_bundle_work_via_ipc() {
        let (app, _dir) = build_test_app();
        let webview = WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .expect("create main webview");

        let marker = format!("ipc-support-bundle-marker-{}", std::process::id());
        crate::logging::record_raw_log(format!(
            "[SYSTEM] {marker} socks5h://user:secret@127.0.0.1:1080 /home/alice/path"
        ));
        let before = unwrap_json(invoke_json(&webview, "get_recent_logs", json!({})));
        assert!(before
            .as_array()
            .is_some_and(|arr| arr.iter().any(|entry| entry.to_string().contains(&marker))));

        let bundle_path = std::env::temp_dir().join(format!(
            "vane-ipc-support-bundle-{}.json",
            std::process::id()
        ));
        let summary = unwrap_json(invoke_json(
            &webview,
            "export_support_bundle",
            json!({ "filePath": bundle_path.to_str().unwrap() }),
        ));
        assert!(summary["logCount"].as_u64().unwrap_or(0) >= 1);
        let written = std::fs::read_to_string(&bundle_path).expect("read support bundle");
        assert!(written.contains(&marker));
        assert!(!written.contains("user:secret"));
        assert!(!written.contains("/home/alice"));
        assert!(written.contains("socks5h://***@127.0.0.1:1080"));
        assert!(written.contains("/home/<redacted>/path"));
        let _ = std::fs::remove_file(&bundle_path);

        assert!(invoke_json(
            &webview,
            "export_support_bundle",
            json!({ "filePath": "../escape.json" }),
        )
        .is_err());
        assert!(invoke_json(
            &webview,
            "export_support_bundle",
            json!({ "filePath": std::env::temp_dir().join("wrong.vane").to_str().unwrap() }),
        )
        .is_err());

        assert!(invoke_json(&webview, "clear_recent_logs", json!({})).is_ok());
        let after = unwrap_json(invoke_json(&webview, "get_recent_logs", json!({})));
        assert!(after
            .as_array()
            .is_some_and(|arr| !arr.iter().any(|entry| entry.to_string().contains(&marker))));
    }
}
