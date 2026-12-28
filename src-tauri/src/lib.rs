use log::LevelFilter;
use std::sync::Mutex;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Listener, Manager};

pub mod autostart;
pub mod commands;
pub mod config;
pub mod coordinator;
pub mod diagnostics;
pub mod dns;
pub mod engine;
pub mod http;
pub mod ipc;
pub mod logging;
pub mod network;
pub mod platform;
pub mod presets;
pub mod privilege;
pub(crate) mod security;
pub mod settings;
pub mod tray;
pub mod updater;

#[cfg(test)]
mod characterization;

use crate::config::loader::ConfigLoader;
use crate::dns::ForwarderHandle;
use crate::engine::EngineManager;
use crate::network::spawn_network_watcher;

pub struct AppState {
    pub engine_manager: EngineManager,
    pub config_loader: Mutex<ConfigLoader>,
    /*
       Application-wide shared HTTP client.
       Reuses the connection pool to reduce TCP overhead.
    */
    pub http_client: reqwest::Client,
    /*
       Active DoH forwarder handle. None if the forwarder is not running.
       Wrapped in Mutex so commands can start/stop it from different threads.
    */
    pub forwarder: Mutex<Option<ForwarderHandle>>,
    pub coordinator: crate::coordinator::RuntimeCoordinator,
    pub dns_transaction_manager: std::sync::Arc<crate::dns::DnsTransactionManager>,
    pub cached_geoip: Mutex<Option<crate::commands::IpWhoIsResponse>>,
    pub last_main_destroyed: Mutex<Option<std::time::Instant>>,
}

pub(crate) fn build_app_state(loader: ConfigLoader, http_client: reqwest::Client) -> AppState {
    AppState {
        engine_manager: EngineManager::new(),
        config_loader: Mutex::new(loader),
        http_client,
        forwarder: Mutex::new(None),
        coordinator: crate::coordinator::RuntimeCoordinator::new(),
        dns_transaction_manager: std::sync::Arc::new(crate::dns::DnsTransactionManager::new()),
        cached_geoip: Mutex::new(None),
        last_main_destroyed: Mutex::new(None),
    }
}

pub(crate) fn should_autostart_dns_forwarder(settings: &crate::settings::RuntimeSettings) -> bool {
    settings.kill_switch || settings.dns_forwarder_enabled
}

pub(crate) fn should_prevent_exit_for_tray(code: Option<i32>) -> bool {
    code.is_none()
}

pub(crate) fn position_main_window(window: &tauri::WebviewWindow) {
    let _ = window.set_minimizable(false);
    let _ = window.set_maximizable(false);

    if let Ok(Some(monitor)) = window.current_monitor() {
        let screen_size = monitor.size();
        let scale = monitor.scale_factor();
        let w = (320.0 * scale) as u32;
        let h = (260.0 * scale) as u32;
        let margin_x = (24.0 * scale) as u32;
        let margin_y = (60.0 * scale) as u32;
        let pos = tauri::PhysicalPosition::new(
            screen_size.width.saturating_sub(w).saturating_sub(margin_x),
            screen_size
                .height
                .saturating_sub(h)
                .saturating_sub(margin_y),
        );
        let _ = window.set_position(pos);
    }
}

pub(crate) fn show_or_create_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        position_main_window(&window);
        let _ = window.show();
        let _ = window.set_focus();
        return;
    }

    match tauri::WebviewWindowBuilder::new(app, "main", tauri::WebviewUrl::App("index.html".into()))
        .title("Vane")
        .inner_size(320.0, 260.0)
        .min_inner_size(320.0, 260.0)
        .max_inner_size(320.0, 260.0)
        .resizable(false)
        .maximizable(false)
        .decorations(false)
        .transparent(true)
        .skip_taskbar(true)
        .visible(false)
        .build()
    {
        Ok(window) => {
            position_main_window(&window);
            let _ = window.show();
            let _ = window.set_focus();
        }
        Err(error) => {
            tracing::error!("Failed to recreate main widget window: {error}");
        }
    }
}

/// Automatically resumes DPI bypass after an --autostart launch.
/// Reads the persisted preset and starts the engine silently.
pub(crate) async fn autostart_engine_with_last_preset_inner(app: &AppHandle, state: &AppState) {
    let settings = match crate::settings::read_runtime_settings(app) {
        Ok(Some(settings)) => settings,
        Ok(None) => {
            tracing::info!("Auto-start: Saved settings were not found; engine will not start.");
            return;
        }
        Err(error) => {
            tracing::error!("Auto-start stopped to protect saved settings: {error}");
            return;
        }
    };
    let preset_id = settings.active_preset_id.clone();

    if !matches!(
        settings.bypass_mode.as_str(),
        "all" | "whitelist" | "blacklist"
    ) {
        tracing::error!("Auto-start: Saved Pattern mode is invalid; engine startup was cancelled.");
        return;
    }
    let raw_domains = if settings.bypass_mode == "whitelist" {
        &settings.whitelist_domains
    } else {
        &settings.blacklist_domains
    };
    let active_domains = match crate::config::domain::canonicalize_domain_rules(raw_domains) {
        Ok(domains) => domains.join("\n"),
        Err(error) => {
            tracing::error!("Auto-start: Saved Pattern domain is invalid; engine startup was cancelled: {error}");
            return;
        }
    };
    if settings.bypass_mode == "whitelist" && active_domains.is_empty() {
        tracing::error!(
            "Auto-start: Whitelist mode has no valid domains; engine startup was cancelled safely."
        );
        return;
    }
    crate::engine::manager::set_kill_switch_enabled(settings.kill_switch);
    if let Err(error) =
        crate::dns::forwarder::update_dns_settings_cache(crate::dns::forwarder::DnsSettings {
            protocol: if settings.dns_protocol == "dot" {
                "dot".into()
            } else {
                "doh".into()
            },
            adblock: settings.dns_ad_block,
            cache: settings.dns_cache,
            socks5_proxy: settings.proxy_socks5.clone(),
            health_check_targets: settings.health_check_targets.clone(),
        })
    {
        tracing::error!("Auto-start: Saved DNS runtime settings are invalid: {error}");
        return;
    }

    // Bounded network-ready wait on login before starting forwarder/engine.
    let backoff_secs = [1u64, 2, 4, 8, 10];
    let mut network_ready = tokio::task::spawn_blocking(crate::dns::get_active_adapters)
        .await
        .is_ok_and(|adapters| !adapters.is_empty());
    if !network_ready {
        for (attempt, delay) in backoff_secs.iter().enumerate() {
            tracing::info!(
                "Auto-start: Waiting for active network adapter (attempt {}/{}, backoff {}s)...",
                attempt + 1,
                backoff_secs.len(),
                delay
            );
            tokio::time::sleep(Duration::from_secs(*delay)).await;
            network_ready = tokio::task::spawn_blocking(crate::dns::get_active_adapters)
                .await
                .is_ok_and(|adapters| !adapters.is_empty());
            if network_ready {
                break;
            }
        }
    }
    if !network_ready {
        tracing::warn!(
            "Auto-start: No active network adapter detected after retries; proceeding best-effort."
        );
    }

    let preset = {
        let Ok(loader) = state.config_loader.lock() else {
            return;
        };
        loader.find_preset(&preset_id)
    };

    if should_autostart_dns_forwarder(&settings) {
        let endpoint = if settings.selected_dns_id == "google" {
            crate::dns::DoHEndpoint::Google
        } else {
            crate::dns::DoHEndpoint::Cloudflare
        };
        if let Err(error) =
            crate::commands::start_dns_forwarder_runtime(app, state, settings.watchdog, endpoint)
                .await
        {
            tracing::error!("Auto-start: DNS forwarder could not be restored; engine startup was cancelled: {error}");
            return;
        }
        tracing::info!("Auto-start: DNS forwarder and its saved runtime settings were restored.");
    }

    match preset {
        Some(p) => {
            tracing::info!(
                "Auto-start: '{}' preset'i otomatik devreye alınıyor.",
                p.label
            );
            if let Err(e) = state.engine_manager.start(&p, app).await {
                tracing::error!("Auto-start: Engine could not be started: {}", e);
                let rollback = crate::coordinator::disabled_dns_candidate();
                let _ = state
                    .dns_transaction_manager
                    .apply_candidate(rollback, app, state)
                    .await;
                crate::engine::manager::set_kill_switch_enabled(false);
                let _ = app.emit(crate::ipc::EVENT_DNS_STATUS_CHANGED, ());
                tracing::warn!("Auto-start rollback completed through DnsTransactionManager.");
            }
        }
        None => {
            tracing::warn!("Auto-start: Preset with ID '{}' not found.", preset_id);
        }
    }
}

pub fn run() {
    diagnostics::install_panic_hook();
    // NOTE: Do NOT call logging::init_logging() here.
    // tauri_plugin_log initialises the global tracing subscriber.
    // Calling try_init() a second time is a no-op in debug but causes a
    // silent crash (SetLogger error) in release builds running as Administrator.
    let builder = tauri::Builder::default()
        // Multi-instance prevention MUST be the very first plugin registered
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            tracing::warn!("Second Vane instance detected — bringing window to front.");
            show_or_create_main_window(app);
        }))
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(
            tauri_plugin_log::Builder::new()
                .level(LevelFilter::Info)
                // Keep only the latest log file to prevent unbounded disk growth.
                .rotation_strategy(tauri_plugin_log::RotationStrategy::KeepOne)
                // 10 MB per log file — sufficient for several days of operation.
                .max_file_size(10 * 1024 * 1024)
                .build(),
        )
        .setup(|app| {
            // Init our custom tracing subscriber *once*. The OnceLock guard in
            // logging.rs ensures this is a no-op on subsequent calls, preventing
            // the silent crash that plagued v1.0.8+ on Administrator sessions.
            logging::init_logging();
            logging::set_app_handle(app.handle().clone());

            // Phase 1: Load local and cached remote presets before AppState registration.
            let mut loader = ConfigLoader::new();
            if let Ok(app_data) = app.path().app_data_dir() {
                diagnostics::set_crash_report_dir(app_data.clone());
                let presets_path = app_data.join("presets");
                let _ = std::fs::create_dir_all(&presets_path);
                loader.load_custom_presets_from(&presets_path);
                if let Some(cached) = crate::presets::load_cached_presets(&app_data) {
                    loader.load_remote_presets(cached.presets);
                }
            }

            let http_client = reqwest::Client::builder()
                .timeout(Duration::from_secs(8))
                .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
                .pool_max_idle_per_host(2)
                .build()
                .unwrap_or_else(|e| {
                    // TLS initialization can fail on restricted Windows installations.
                    tracing::warn!("HTTP Client TLS initialization failed, using fallback: {}", e);
                    reqwest::Client::new()
                });
            let fetch_client = http_client.clone();

            if !app.manage(build_app_state(loader, http_client)) {
                return Err(std::io::Error::other(
                    "AppState was already managed before setup initialization",
                )
                .into());
            }

            let inst_id = crate::dns::get_or_create_installation_id(app.handle());
            let ks_recovery_ok = match crate::dns::recover_orphan_kill_switch_rules(app.handle(), &inst_id) {
                Ok(true) => {
                    tracing::warn!("Orphan DNS Kill Switch rules were removed and metadata was cleared.");
                    true
                }
                Ok(false) => true,
                Err(error) => {
                    tracing::error!("Startup DNS Kill Switch recovery needs attention; metadata was preserved: {error}");
                    false
                }
            };
            crate::engine::manager::set_kill_switch_enabled(false);
            match crate::platform::linux::recover_orphan_linux_filter_rules(app.handle(), &inst_id) {
                Ok(crate::platform::linux::LinuxFilterRecoveryOutcome::NoMetadata) => {}
                Ok(crate::platform::linux::LinuxFilterRecoveryOutcome::Recovered) => tracing::warn!(
                    "A previous Linux firewall shutdown was incomplete; owned rules were removed and metadata was cleared."
                ),
                Err(error) => tracing::error!(
                    "Startup Linux firewall recovery needs attention; metadata was preserved: {error}"
                ),
            }
            match crate::platform::linux::recover_orphan_dns_nat_rules(app.handle(), &inst_id) {
                Ok(true) => tracing::warn!(
                    "A previous Linux DNS NAT shutdown was incomplete; owned NAT rules were removed and metadata was cleared."
                ),
                Ok(false) => {}
                Err(error) => tracing::error!(
                    "Startup Linux DNS NAT recovery needs attention; metadata was preserved: {error}"
                ),
            }
            let state = app.state::<AppState>();
            state.coordinator.spawn_loop(app.handle().clone());
            if ks_recovery_ok {
                match tauri::async_runtime::block_on(
                    state.dns_transaction_manager.recover_stale_snapshot(app.handle()),
                ) {
                    Ok(true) => {
                        tracing::warn!(
                            structured = true,
                            "A previous DNS forwarder shutdown was incomplete; the saved system DNS configuration was restored and verified."
                        );
                        crate::ipc::emit_structured_log(
                            app.handle(),
                            crate::ipc::StructuredLogEvent::new(
                                crate::ipc::StructuredLogCode::DnsStartupRecoveryRestored,
                                crate::ipc::LogCategory::Dns,
                                crate::ipc::LogLevel::Warn,
                                std::collections::BTreeMap::new(),
                            ),
                        );
                    }
                    Ok(false) => {}
                    Err(error) => tracing::error!("Startup DNS recovery needs attention: {error}"),
                }
            } else {
                tracing::error!(
                    "Skipping stale DNS snapshot restore because Kill Switch orphan cleanup did not complete."
                );
            }

            // Hydrate backend DNS/Kill Switch runtime caches once from persisted settings so
            // subsequent explicit clears are never resurrected from stale settings.json fallbacks.
            if let Ok(Some(saved)) = crate::settings::read_runtime_settings(app.handle()) {
                state.coordinator.hydrate_settings(saved.clone());
                crate::engine::manager::set_kill_switch_enabled(saved.kill_switch);
                let hydrated = crate::dns::forwarder::DnsSettings {
                    protocol: saved.dns_protocol,
                    adblock: saved.dns_ad_block,
                    cache: saved.dns_cache,
                    socks5_proxy: saved.proxy_socks5,
                    health_check_targets: saved.health_check_targets,
                };
                if let Err(err) = crate::dns::forwarder::update_dns_settings_cache(hydrated) {
                    tracing::warn!(
                        "Startup DNS runtime cache hydration skipped invalid persisted settings: {err}"
                    );
                }
            }

            // ─── Feature 6B: Event-driven network watcher ─────────────────
/* 
   Replaces the previous 30-second polling loop.
   WM_DEVICECHANGE fires immediately on adapter changes -> zero CPU overhead. 
*/
            let watcher_handle = app.handle().clone();
            if let Err(e) = spawn_network_watcher(watcher_handle) {
                tracing::warn!("Network watcher could not start: {}", e);
            }

            // WinDivert automatically applies its filters to new adapters transparently without needing a restart.
            // Therefore, we just log the event. Frontend DNS/Network UI can listen to `network_changed` directly.
            app.listen("network_changed", |_event| {
                tracing::info!("Network change detected. Frontend UI will be updated.");
            });

            // Phase 2: Fetch remote presets in background (non-blocking).
            // If offline, the cached presets loaded above remain active.
            if let Ok(app_data) = app.path().app_data_dir() {
                let fetch_app = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    use crate::presets::{fetch_remote_presets, RemoteFetchOutcome};

                    let cached_ver = crate::presets::load_cached_presets(&app_data)
                        .map(|m| m.version);

                    match fetch_remote_presets(&fetch_client, cached_ver.as_deref()).await {
                        RemoteFetchOutcome::Updated(manifest, sig_text, raw_json) => {
                            let version = manifest.version.clone();
                            if let Err(error) =
                                crate::config::loader::validate_remote_presets(&manifest.presets)
                            {
                                tracing::error!(
                                    "Remote presets update rejected due to incompatible engine arguments: {error}"
                                );
                                return;
                            }
                            if let Err(error) = crate::presets::save_cached_presets_with_sig(
                                &manifest, &raw_json, &sig_text, &app_data,
                            )
                            .await
                            {
                                tracing::error!(
                                    "Verified remote presets could not be persisted: {error}"
                                );
                                return;
                            }
                            if let Some(app_state) = fetch_app.try_state::<AppState>() {
                                if let Ok(mut loader) = app_state.config_loader.lock() {
                                    loader.load_remote_presets(manifest.presets);
                                }
                            }
                            // Notify frontend — it will re-invoke list_presets
                            let _ = fetch_app.emit("remote_presets_updated", version);
                        }
                        RemoteFetchOutcome::Offline => {
                            tracing::warn!("Remote presets: Offline mode — using cache.");
                            let _ = fetch_app.emit("remote_presets_offline", ());
                        }
                        RemoteFetchOutcome::VersionUnchanged => {
                            tracing::debug!("Remote presets: Up to date, no update needed.");
                        }
                        RemoteFetchOutcome::ParseError(e) => {
                            tracing::error!("Remote presets parse error: {}", e);
                        }
                        RemoteFetchOutcome::SignatureInvalid => {
                            tracing::error!("CRITICAL WARNING: Remote presets (Gist) does not have a valid minisign signature!");
                        }
                        RemoteFetchOutcome::VersionDowngrade { incoming, floor } => {
                            tracing::error!(
                                "CRITICAL WARNING: Rejected remote presets downgrade v{incoming} < v{floor}"
                            );
                        }
                    }
                });
            }

            // Detect --autostart early so it's available both for window visibility
            // and for the engine auto-start task spawned after app.manage() below.
            let is_autostart = std::env::args()
                .any(|arg| arg == "--autostart" || arg == "--minimized");

            // Lock main widget position to the bottom right of the primary screen,
            // or destroy the initial hidden WebView on autostart to keep tray-only RAM usage minimal.
            if let Some(main_win) = app.get_webview_window("main") {
                if is_autostart {
                    let _ = main_win.destroy();
                } else {
                    position_main_window(&main_win);
                    let _ = main_win.show();
                    let _ = main_win.set_focus();
                }
            }

            // System Tray setup
            crate::tray::setup_tray(app)?;

            // Auto-start: if launched via Task Scheduler / systemd, resume the last DPI preset.
            if is_autostart {
                let autostart_handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    if let Some(state) = autostart_handle.try_state::<AppState>() {
                        state.coordinator.autostart().await;
                    }
                });
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::Destroyed = event {
                if window.label() == "main" {
                    if let Some(state) = window.app_handle().try_state::<AppState>() {
                        if let Ok(mut guard) = state.last_main_destroyed.lock() {
                            *guard = Some(std::time::Instant::now());
                        }
                    }
                    // RunEvent::Exit is the single shutdown owner. Closing the main widget
                    // destroys only its WebView while the tray keeps the app alive.
                    tracing::debug!(
                        "Main window destroyed; engine cleanup is deferred to application exit."
                    );
                }
            }
        })
        // Expose only commands actively invoked by the live WebView to minimize the IPC attack surface.
        .invoke_handler(tauri::generate_handler![
            commands::stop_engine,
            commands::get_engine_status,
            commands::get_runtime_snapshot,
            commands::set_active_preset,
            commands::set_dns_provider_selection,
            commands::get_advanced_capabilities,
            commands::list_presets,
            commands::save_custom_preset,
            commands::delete_custom_preset,
            commands::list_dns_providers,
            commands::get_network_adapters,
            commands::apply_dns_settings,
            commands::start_engine_with_dns_guard,
            commands::open_settings_window,
            commands::get_system_info,
            // Feature 2: Auto-Start
            commands::check_is_elevated,
            commands::set_autostart,
            commands::get_autostart_status,
            // Feature 3: Dynamic Remote Presets
            commands::refresh_remote_presets,
            // Feature 4: Updater
            updater::check_for_updates,
            updater::install_update,
            // Feature 8: DoH Forwarder
            commands::start_doh_forwarder,
            commands::stop_doh_forwarder,
            commands::get_doh_forwarder_status,
            commands::set_dns_watchdog,
            // Feature 9: Health Check
            commands::get_engine_health,
            commands::export_preset,
            // Utility
            commands::open_url,
            commands::get_geoip_data,
            commands::get_cached_geoip,
            commands::get_recent_logs,
            commands::clear_recent_logs,
            commands::export_support_bundle,
            commands::get_network_stats,
            commands::validate_socks5_proxy,
            commands::sync_dns_settings,
            commands::sync_bypass_config,
            commands::get_artifact_integrity_status,
            settings::settings_get,
            settings::settings_set,
            settings::settings_remove,
        ]);

    let app = builder
        .build(tauri::generate_context!())
        .expect("Tauri could not be started");

    app.run(
        |app_handle: &AppHandle, event: tauri::RunEvent| match event {
            tauri::RunEvent::ExitRequested { api, code, .. } => {
                if should_prevent_exit_for_tray(code) {
                    api.prevent_exit();
                }
            }
            tauri::RunEvent::Exit => {
                tracing::info!("Tauri application closing (RunEvent::Exit). Stopping engine...");
                if let Some(state) = app_handle.try_state::<AppState>() {
                    let cleanup_result = tauri::async_runtime::block_on(async {
                        tokio::time::timeout(Duration::from_secs(6), state.coordinator.shutdown())
                            .await
                    });
                    if cleanup_result.is_err() {
                        tracing::error!(
                            "Application exit RuntimeCoordinator shutdown timed out after 6s."
                        );
                    }
                }
            }
            _ => {}
        },
    );
}

#[cfg(test)]
mod startup_state_tests {
    use super::*;

    #[test]
    fn build_app_state_initializes_clean_default_runtime() {
        let state = build_app_state(ConfigLoader::new(), reqwest::Client::new());

        assert_eq!(
            state.engine_manager.current_status(),
            crate::engine::EngineStatus::Stopped
        );
        assert!(state.forwarder.lock().unwrap().is_none());
        assert!(state.cached_geoip.lock().unwrap().is_none());
        let snap = state
            .coordinator
            .snapshot(state.engine_manager.current_status());
        assert_eq!(snap.state_revision, 1);
        assert_eq!(snap.engine_status, crate::engine::EngineStatus::Stopped);
        assert!(!snap.kill_switch);
        assert!(!snap.dns_forwarder_enabled);
    }

    #[test]
    fn autostart_starts_forwarder_when_kill_switch_or_forwarder_enabled() {
        let neither = crate::settings::RuntimeSettings {
            dns_forwarder_enabled: false,
            kill_switch: false,
            ..Default::default()
        };
        assert!(!should_autostart_dns_forwarder(&neither));

        let forwarder_only = crate::settings::RuntimeSettings {
            dns_forwarder_enabled: true,
            kill_switch: false,
            ..Default::default()
        };
        assert!(should_autostart_dns_forwarder(&forwarder_only));

        let with_kill_switch = crate::settings::RuntimeSettings {
            dns_forwarder_enabled: false,
            kill_switch: true,
            ..Default::default()
        };
        assert!(should_autostart_dns_forwarder(&with_kill_switch));
    }

    #[test]
    fn tray_prevents_exit_only_when_no_explicit_exit_code_is_set() {
        assert!(should_prevent_exit_for_tray(None));
        assert!(!should_prevent_exit_for_tray(Some(0)));
        assert!(!should_prevent_exit_for_tray(Some(1)));
    }
}
