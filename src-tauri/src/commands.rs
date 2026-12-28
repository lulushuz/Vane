use crate::config::preset::Preset;
use crate::dns::{
    builtin_providers, get_active_adapters, is_using_trusted_dns, ApplyDnsResult, DnsProvider,
    DoHEndpoint, NetworkAdapter, DEFAULT_HEALTH_CHECK_TARGET, DOH_FORWARDER_DEFAULT_PORT,
};
use crate::engine::{EngineError, EngineStatus};
use crate::ipc::IpcError;
use crate::privilege::checker::is_elevated;
use crate::AppState;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager, State};

// ─── Macro: Map Mutex lock error to EngineError ────────────────────────────
macro_rules! lock_or_err {
    ($mutex:expr) => {
        $mutex
            .lock()
            .map_err(|_| EngineError::IoError("Config lock poisoned".into()))
    };
}

#[tauri::command]
pub async fn stop_engine(state: State<'_, AppState>) -> Result<(), EngineError> {
    state.coordinator.stop_engine().await
}

#[tauri::command]
pub fn get_engine_status(state: State<'_, AppState>) -> EngineStatus {
    state.engine_manager.current_status()
}

#[tauri::command]
pub fn get_advanced_capabilities() -> crate::config::validator::AdvancedCapabilities {
    crate::config::validator::AdvancedCapabilities::for_current_platform()
}

#[tauri::command]
pub fn list_presets(state: State<'_, AppState>) -> Result<Vec<Preset>, EngineError> {
    let loader = lock_or_err!(state.config_loader)?;
    Ok(loader.all_presets())
}

#[tauri::command]
pub fn save_custom_preset(
    preset: Preset,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), EngineError> {
    let app_data = app
        .path()
        .app_data_dir()
        .map_err(|e| EngineError::IoError(e.to_string()))?;
    let custom_dir = app_data.join("presets");
    std::fs::create_dir_all(&custom_dir).map_err(|e| EngineError::IoError(e.to_string()))?;

    lock_or_err!(state.config_loader)?.save_custom_preset(preset, &custom_dir)?;
    let _ = app.emit("presets_changed", ());
    Ok(())
}

#[tauri::command]
pub fn delete_custom_preset(
    preset_id: String,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), EngineError> {
    let custom_dir = app
        .path()
        .app_data_dir()
        .map_err(|e| EngineError::IoError(e.to_string()))?
        .join("presets");

    lock_or_err!(state.config_loader)?.delete_custom_preset(&preset_id, &custom_dir)?;
    let _ = app.emit("presets_changed", ());
    Ok(())
}

#[tauri::command]
pub fn list_dns_providers() -> Vec<DnsProvider> {
    builtin_providers()
}

#[tauri::command]
pub fn get_network_adapters() -> Vec<NetworkAdapter> {
    get_active_adapters()
}

fn validate_plain_dns_ipv4(raw: &str, allow_empty: bool) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return if allow_empty {
            Ok(())
        } else {
            Err("Primary DNS address cannot be empty.".into())
        };
    }
    let ip: std::net::Ipv4Addr = trimmed
        .parse()
        .map_err(|_| format!("Invalid IPv4 DNS address: '{trimmed}'."))?;
    if ip.is_unspecified() || ip.is_loopback() || ip.is_broadcast() || ip.is_multicast() {
        return Err(format!(
            "DNS address '{trimmed}' is reserved and cannot be used as a system DNS server."
        ));
    }
    Ok(())
}

#[tauri::command]
pub async fn apply_dns_settings(
    primary: String,
    secondary: String,
    state: State<'_, AppState>,
) -> Result<ApplyDnsResult, String> {
    state.coordinator.apply_plain_dns(primary, secondary).await
}

pub(crate) async fn apply_dns_settings_inner(
    primary: String,
    secondary: String,
    app: &AppHandle,
    state: &AppState,
) -> Result<ApplyDnsResult, String> {
    if state
        .forwarder
        .lock()
        .map(|guard| guard.is_some())
        .unwrap_or(true)
    {
        return Ok(ApplyDnsResult {
            success: false,
            applied_adapters: Vec::new(),
            error: Some(
                "Stop the local DNS forwarder before changing the system DNS provider.".into(),
            ),
        });
    }
    let primary = primary.trim().to_string();
    let secondary = secondary.trim().to_string();
    if let Err(err) = validate_plain_dns_ipv4(&primary, false)
        .and_then(|()| validate_plain_dns_ipv4(&secondary, true))
    {
        return Ok(ApplyDnsResult {
            success: false,
            applied_adapters: vec![],
            error: Some(err),
        });
    }
    match state
        .dns_transaction_manager
        .apply_plain_system_dns(&primary, &secondary, app, state)
        .await
    {
        Ok(result) => {
            if result.success {
                let _ = app.emit("dns_status_changed", ());
            }
            Ok(result)
        }
        Err(error) => Ok(ApplyDnsResult {
            success: false,
            applied_adapters: vec![],
            error: Some(error),
        }),
    }
}

#[tauri::command]
pub async fn start_engine_with_dns_guard(
    preset_id: String,
    state: State<'_, AppState>,
) -> Result<EngineStatus, EngineError> {
    state.coordinator.start_engine(preset_id).await
}

pub(crate) async fn start_engine_with_dns_guard_inner(
    preset_id: String,
    app: &AppHandle,
    state: &AppState,
) -> Result<EngineStatus, EngineError> {
    let mut auto_started_forwarder = false;
    {
        let forwarder_active = state
            .forwarder
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false);
        let dns_ok = if forwarder_active {
            true
        } else {
            tokio::task::spawn_blocking(is_using_trusted_dns)
                .await
                .unwrap_or(false)
        };
        if !dns_ok {
            let runtime = crate::settings::read_runtime_settings(app)
                .ok()
                .flatten()
                .unwrap_or_default();
            let endpoint = if runtime.selected_dns_id == "google" {
                DoHEndpoint::Google
            } else {
                DoHEndpoint::Cloudflare
            };
            match start_dns_forwarder_runtime(app, state, runtime.watchdog, endpoint).await {
                Ok(_) => {
                    auto_started_forwarder = true;
                    crate::ipc::emit_structured_log(
                        app,
                        crate::ipc::StructuredLogEvent::new(
                            crate::ipc::StructuredLogCode::DnsAutoGuardApplied,
                            crate::ipc::LogCategory::Dns,
                            crate::ipc::LogLevel::Info,
                            std::collections::BTreeMap::new(),
                        ),
                    );
                }
                Err(e) => {
                    let mut params = std::collections::BTreeMap::new();
                    params.insert("error".into(), e);
                    crate::ipc::emit_structured_log(
                        app,
                        crate::ipc::StructuredLogEvent::new(
                            crate::ipc::StructuredLogCode::DnsAutoGuardFailed,
                            crate::ipc::LogCategory::Dns,
                            crate::ipc::LogLevel::Warn,
                            params,
                        ),
                    );
                }
            }
        }
    }

    let preset = {
        let loader = lock_or_err!(state.config_loader)?;
        loader
            .find_preset(&preset_id)
            .ok_or(EngineError::InvalidPreset(preset_id))?
    };
    let start_res = state.engine_manager.start(&preset, app).await;
    match start_res {
        Ok(()) => {}
        Err(EngineError::AlreadyRunning) => {
            tracing::info!(
                structured = true,
                "Engine already running with active configuration, returning current status idempotently."
            );
            crate::ipc::emit_structured_log(
                app,
                crate::ipc::StructuredLogEvent::new(
                    crate::ipc::StructuredLogCode::EngineAlreadyRunning,
                    crate::ipc::LogCategory::Engine,
                    crate::ipc::LogLevel::Info,
                    std::collections::BTreeMap::new(),
                ),
            );
        }
        Err(e) => {
            if auto_started_forwarder {
                tracing::warn!(
                    "Engine start failed after auto-starting DNS forwarder; rolling back forwarder/Kill Switch."
                );
                let _ = state
                    .dns_transaction_manager
                    .apply_candidate(crate::coordinator::disabled_dns_candidate(), app, state)
                    .await;
                let _ = crate::settings::patch_runtime_fields(
                    app,
                    &[("dnsForwarderEnabled", serde_json::Value::Bool(false))],
                );
                let _ = app.emit(crate::ipc::EVENT_DNS_STATUS_CHANGED, ());
                let _ = app.emit("sync_dns_forwarder_enabled", false);
            }
            return Err(e);
        }
    }

    let status = state.engine_manager.current_status();

    let _ = app.emit("dns_status_changed", ());

    Ok(status)
}

#[tauri::command]
pub async fn open_settings_window(app: AppHandle) -> Result<(), String> {
    if let Some(window) = app.get_webview_window("settings") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    } else {
        let _ = tauri::WebviewWindowBuilder::new(
            &app,
            "settings",
            tauri::WebviewUrl::App("index.html".into()),
        )
        .title("Vane - Settings")
        .inner_size(750.0, 550.0)
        .min_inner_size(750.0, 550.0)
        .center()
        .resizable(true)
        .decorations(false)
        .transparent(true)
        .skip_taskbar(false)
        .build()
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub fn get_system_info() -> serde_json::Value {
    let os = std::env::consts::OS;
    let default_model = if cfg!(target_os = "windows") {
        "Windows Desktop"
    } else {
        "Linux Desktop"
    };
    let device_model = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .or_else(|_| {
            std::fs::read_to_string("/etc/hostname")
                .map(|s| s.trim().to_string())
                .and_then(|s| {
                    if s.is_empty() {
                        Err(std::io::Error::new(std::io::ErrorKind::NotFound, "empty"))
                    } else {
                        Ok(s)
                    }
                })
        })
        .unwrap_or_else(|_| default_model.into());

    serde_json::json!({
        "os": os,
        "device_model": device_model,
    })
}

pub(crate) fn reject_unsafe_export_prefix(raw_path: &str) -> Result<(), String> {
    if raw_path.is_empty() {
        return Err("Export path cannot be empty.".into());
    }
    if raw_path.contains('\0') {
        return Err("Export path contains a null byte.".into());
    }
    if raw_path.contains("..") {
        return Err("Path traversal detected in export path.".into());
    }
    // Block UNC, verbatim, and device-namespace paths BEFORE calling canonicalize()
    // so Windows cannot initiate outbound SMB connections (NTLMv2 leak / SSRF).
    if raw_path.starts_with(r"\\")
        || raw_path.starts_with("//")
        || raw_path.starts_with(r"\\?\")
        || raw_path.starts_with(r"\\.\")
    {
        return Err("Network/UNC/device export paths are forbidden.".into());
    }
    for component in std::path::Path::new(raw_path).components() {
        if let std::path::Component::Prefix(prefix) = component {
            match prefix.kind() {
                std::path::Prefix::UNC(..)
                | std::path::Prefix::VerbatimUNC(..)
                | std::path::Prefix::DeviceNS(..) => {
                    return Err("Network/UNC/device export paths are forbidden.".into());
                }
                _ => {}
            }
        }
    }
    Ok(())
}

pub fn resolve_safe_export_path<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    raw_path: &str,
    allowed_ext: &str,
) -> Result<std::path::PathBuf, String> {
    reject_unsafe_export_prefix(raw_path)?;

    let input_path = std::path::Path::new(raw_path);

    let ext = input_path
        .extension()
        .and_then(|v| v.to_str())
        .unwrap_or("");
    let expected_dot_ext = format!(".{allowed_ext}");
    let valid_extension =
        ext.eq_ignore_ascii_case(allowed_ext) || raw_path.ends_with(&expected_dot_ext);
    if !valid_extension {
        return Err(format!("Export must use the .{allowed_ext} extension."));
    }

    let file_name = input_path
        .file_name()
        .ok_or_else(|| "Invalid file path: missing file name.".to_string())?;

    let file_name_str = file_name.to_string_lossy();
    if file_name_str.contains('/') || file_name_str.contains('\\') || file_name_str.contains('\0') {
        return Err("Invalid characters in file name.".into());
    }

    let Some(target_parent) = input_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        let base_dir = app
            .path()
            .download_dir()
            .or_else(|_| app.path().document_dir())
            .unwrap_or_else(|_| std::env::temp_dir());
        return Ok(base_dir.join(file_name));
    };
    let target_parent_canonical = target_parent
        .canonicalize()
        .map_err(|e| format!("Invalid export path: parent directory must exist: {e}"))?;

    let mut safe_roots = Vec::new();
    if let Ok(p) = app.path().download_dir() {
        safe_roots.push(p);
    }
    if let Ok(p) = app.path().document_dir() {
        safe_roots.push(p);
    }
    if let Ok(p) = app.path().desktop_dir() {
        safe_roots.push(p);
    }
    safe_roots.push(std::env::temp_dir());

    let is_safe = safe_roots.iter().any(|root| {
        if let Ok(root_canonical) = root.canonicalize() {
            target_parent_canonical.starts_with(&root_canonical)
        } else {
            target_parent_canonical.starts_with(root)
        }
    });

    if !is_safe {
        return Err("Unauthorized export path: path must reside within user downloads, documents, desktop, or temporary directories.".into());
    }

    Ok(target_parent_canonical.join(file_name))
}

#[tauri::command]
pub fn export_preset(app: AppHandle, file_path: String, content: String) -> Result<(), String> {
    let path = resolve_safe_export_path(&app, &file_path, "vane")?;

    if content.len() > 1024 * 1024 {
        return Err("Preset export exceeds the 1 MiB safety limit.".into());
    }
    let parsed: serde_json::Value = serde_json::from_str(&content)
        .map_err(|error| format!("Preset export is not valid JSON: {error}"))?;
    if !parsed.is_object() {
        return Err("Preset export must contain a JSON object.".into());
    }
    crate::settings::atomic_replace_bytes(&path, content.as_bytes())
        .map_err(|error| format!("Could not export preset: {error}"))
}

#[tauri::command]
pub fn check_is_elevated() -> bool {
    is_elevated()
}

#[tauri::command]
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
pub async fn set_autostart(enabled: bool, app: AppHandle) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    if !is_elevated() {
        return Err(
            "Administrator privileges are required for task scheduler registration.".into(),
        );
    }

    #[cfg(target_os = "linux")]
    {
        tokio::task::spawn_blocking(move || {
            if enabled {
                crate::platform::linux::capabilities::ensure_linux_capabilities(&app).map_err(
                    |e| format!("Failed to configure privileged network helper for autostart: {e}"),
                )?;
                let exe_str = crate::autostart::resolve_current_autostart_executable()?;
                crate::autostart::enable_autostart(&exe_str)
            } else {
                crate::autostart::disable_autostart()
            }
        })
        .await
        .map_err(|e| format!("Autostart task failed: {e}"))?
    }

    #[cfg(not(target_os = "linux"))]
    {
        tokio::task::spawn_blocking(move || {
            if enabled {
                let exe_path = std::env::current_exe()
                    .map_err(|e| format!("Could not get application path: {}", e))?;
                let exe_str = exe_path
                    .to_str()
                    .ok_or("Application path contains invalid unicode.")?;
                crate::autostart::enable_autostart(exe_str)
            } else {
                crate::autostart::disable_autostart()
            }
        })
        .await
        .map_err(|e| format!("Autostart task failed: {e}"))?
    }
}

#[tauri::command]
pub fn get_autostart_status() -> bool {
    crate::autostart::is_autostart_enabled()
}

#[tauri::command]
pub async fn refresh_remote_presets(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    use crate::presets::{fetch_remote_presets, RemoteFetchOutcome};

    let app_data = app.path().app_data_dir().map_err(|e| e.to_string())?;

    let cached_version = crate::presets::load_cached_presets(&app_data).map(|m| m.version);

    match fetch_remote_presets(&state.http_client, cached_version.as_deref()).await {
        RemoteFetchOutcome::Updated(manifest, sig_text, raw_json) => {
            let version = manifest.version.clone();
            crate::config::loader::validate_remote_presets(&manifest.presets).map_err(|error| {
                format!("Signed remote preset update is incompatible with this engine: {error}")
            })?;
            crate::presets::save_cached_presets_with_sig(
                &manifest, &raw_json, &sig_text, &app_data,
            )
            .await
            .map_err(|error| format!("Verified remote presets could not be persisted: {error}"))?;

            lock_or_err!(state.config_loader)
                .map_err(|e| e.to_string())?
                .load_remote_presets(manifest.presets);

            let _ = app.emit("remote_presets_updated", &version);
            Ok(version)
        }
        RemoteFetchOutcome::VersionUnchanged => Ok("unchanged".into()),
        RemoteFetchOutcome::Offline => {
            let _ = app.emit("remote_presets_offline", ());
            Err("Offline: Remote presets are unreachable.".into())
        }
        RemoteFetchOutcome::ParseError(e) => Err(format!("Parse error: {}", e)),
        RemoteFetchOutcome::SignatureInvalid => {
            Err("CRITICAL: Security Signature invalid! (CVE-5 Protection)".into())
        }
        RemoteFetchOutcome::VersionDowngrade { incoming, floor } => Err(format!(
            "Remote preset downgrade rejected: v{incoming} is older than required floor v{floor}."
        )),
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ForwarderStatus {
    pub active: bool,
    pub port: u16,
    pub endpoint: String,
    pub protocol: String,
    pub adblock: bool,
    pub cache: bool,
    pub watchdog_enabled: bool,
}

fn forwarder_status(
    active: bool,
    port: u16,
    endpoint: String,
    watchdog_enabled: bool,
    app: &AppHandle,
) -> ForwarderStatus {
    let settings = crate::dns::forwarder::read_dns_settings(app);
    ForwarderStatus {
        active,
        port,
        endpoint,
        protocol: settings.protocol,
        adblock: settings.adblock,
        cache: settings.cache,
        watchdog_enabled,
    }
}

#[tauri::command]
pub async fn start_doh_forwarder(
    watchdog: bool,
    state: State<'_, AppState>,
) -> Result<ForwarderStatus, String> {
    state.coordinator.start_forwarder(watchdog, None).await
}

pub(crate) async fn start_dns_forwarder_runtime(
    app: &AppHandle,
    state: &AppState,
    watchdog: bool,
    endpoint: DoHEndpoint,
) -> Result<ForwarderStatus, String> {
    let settings = crate::dns::forwarder::read_dns_settings(app);
    let socks5 = socks_candidate_from_str(&settings.socks5_proxy)?;
    let kill_switch = crate::engine::manager::kill_switch_enabled();
    let candidate = crate::dns::DnsConfigCandidate {
        enabled: true,
        protocol: settings.protocol.clone(),
        provider: Some(match endpoint {
            DoHEndpoint::Cloudflare => "cloudflare".into(),
            DoHEndpoint::Google => "google".into(),
        }),
        adblock: settings.adblock,
        cache_enabled: settings.cache,
        socks5,
        kill_switch,
        health_check_targets: settings.health_check_targets.clone(),
    };
    state
        .dns_transaction_manager
        .apply_candidate(candidate, app, state)
        .await?;

    let mut guard = state
        .forwarder
        .lock()
        .map_err(|_| "Forwarder lock poisoned.".to_string())?;
    let handle = guard
        .as_mut()
        .ok_or_else(|| "DNS transaction completed without an owned forwarder.".to_string())?;
    let health_target = settings
        .health_check_targets
        .first()
        .cloned()
        .unwrap_or_else(|| DEFAULT_HEALTH_CHECK_TARGET.to_string());
    handle.set_watchdog(
        watchdog,
        state.http_client.clone(),
        settings.protocol.clone(),
        health_target,
        app.clone(),
    );
    let status = forwarder_status(
        true,
        handle.port,
        handle.endpoint.url().to_string(),
        watchdog,
        app,
    );
    drop(guard);
    if let Err(err) = crate::settings::patch_runtime_fields(
        app,
        &[("dnsForwarderEnabled", serde_json::Value::Bool(true))],
    ) {
        tracing::warn!("Could not persist dnsForwarderEnabled=true: {err}");
    }
    let _ = app.emit(crate::ipc::EVENT_DNS_STATUS_CHANGED, ());
    let _ = app.emit("sync_dns_forwarder_enabled", true);
    Ok(status)
}
#[tauri::command]
pub async fn stop_doh_forwarder(state: State<'_, AppState>) -> Result<(), String> {
    state.coordinator.stop_forwarder().await
}

pub(crate) async fn stop_doh_forwarder_inner(
    app: &AppHandle,
    state: &AppState,
) -> Result<(), String> {
    let candidate = crate::dns::DnsConfigCandidate {
        enabled: false,
        protocol: "doh".into(),
        provider: Some("cloudflare".into()),
        adblock: false,
        cache_enabled: false,
        socks5: None,
        kill_switch: false,
        health_check_targets: crate::dns::forwarder::current_health_check_targets(),
    };
    state
        .dns_transaction_manager
        .apply_candidate(candidate, app, state)
        .await?;
    if let Err(err) = crate::settings::patch_runtime_fields(
        app,
        &[
            ("killSwitch", serde_json::Value::Bool(false)),
            ("dnsForwarderEnabled", serde_json::Value::Bool(false)),
        ],
    ) {
        tracing::warn!("Could not persist stopped DNS/Kill Switch flags: {err}");
    }
    let _ = app.emit("dns_status_changed", ());
    let _ = app.emit("sync_kill_switch", false);
    let _ = app.emit("sync_dns_forwarder_enabled", false);
    Ok(())
}
#[tauri::command]
pub fn get_doh_forwarder_status(app: AppHandle, state: State<'_, AppState>) -> ForwarderStatus {
    let guard = state.forwarder.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some(h) => forwarder_status(
            true,
            h.port,
            h.endpoint.url().to_string(),
            h.watchdog_enabled,
            &app,
        ),
        None => forwarder_status(
            false,
            DOH_FORWARDER_DEFAULT_PORT,
            DoHEndpoint::Cloudflare.url().to_string(),
            false,
            &app,
        ),
    }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthStatus {
    pub healthy: bool,
    pub latency_ms: u64,
    pub checked_at: String,
    pub target: String,
}

const MAX_HEALTH_TARGETS: usize = 16;

fn canonicalize_health_targets(raw_targets: &[String]) -> Vec<String> {
    let mut actual_targets = Vec::new();
    for t in raw_targets {
        let clean = t
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .to_lowercase();
        if clean.is_empty() || clean.starts_with("*.") {
            continue;
        }
        if let Ok(mut canonical) = crate::config::domain::canonicalize_domain_rules(&[clean]) {
            if let Some(domain) = canonical.pop() {
                if !actual_targets.contains(&domain) {
                    actual_targets.push(domain);
                    if actual_targets.len() >= MAX_HEALTH_TARGETS {
                        break;
                    }
                }
            }
        }
    }
    if actual_targets.is_empty() {
        actual_targets.push(DEFAULT_HEALTH_CHECK_TARGET.to_string());
    }
    actual_targets
}

#[tauri::command]
pub async fn get_engine_health(
    targets: Option<Vec<String>>,
    _state: State<'_, AppState>,
) -> Result<HealthStatus, String> {
    let raw_targets = targets.unwrap_or_default();
    if raw_targets.len() > MAX_HEALTH_TARGETS {
        return Err(format!(
            "Too many health targets (maximum {MAX_HEALTH_TARGETS} allowed)."
        ));
    }
    let actual_targets = canonicalize_health_targets(&raw_targets);

    let mut tasks = Vec::new();

    for target in actual_targets.iter().take(MAX_HEALTH_TARGETS) {
        let host = target.clone();
        tasks.push(async move {
            // SSRF / internal IP guard: verify that resolved addresses are public internet IPs
            let lookup = tokio::time::timeout(
                Duration::from_millis(2000),
                tokio::net::lookup_host(format!("{host}:443")),
            )
            .await;
            let public_addr = match lookup {
                Ok(Ok(mut addrs)) => addrs.find(|addr| crate::http::is_public_ip(addr.ip())),
                _ => None,
            };
            let Some(safe_addr) = public_addr else {
                return (false, 0);
            };

            let Ok(client) = reqwest::Client::builder()
                .resolve(&host, safe_addr)
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_millis(2500))
                .build()
            else {
                return (false, 0);
            };

            let start = std::time::Instant::now();
            let res = client.head(format!("https://{host}/")).send().await;
            let is_ok = res.is_ok();
            let latency = start.elapsed().as_millis() as u64;
            (is_ok, latency)
        });
    }

    let results = futures::future::join_all(tasks).await;

    let mut healthy_count = 0;
    let mut min_latency: u64 = 0;

    for (ok, latency) in results {
        if ok {
            healthy_count += 1;
            if min_latency == 0 || latency < min_latency {
                min_latency = latency;
            }
        }
    }

    let is_healthy = healthy_count > 0;
    let latency_ms = if is_healthy { min_latency } else { 0 };

    let now = {
        use std::time::{SystemTime, UNIX_EPOCH};
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let h = (secs % 86400) / 3600;
        let m = (secs % 3600) / 60;
        let s = secs % 60;
        format!("{:02}:{:02}:{:02} UTC", h, m, s)
    };

    let display_target = if actual_targets.len() == 1 {
        actual_targets[0].clone()
    } else {
        format!("{} Sites", actual_targets.len())
    };

    Ok(HealthStatus {
        healthy: is_healthy,
        latency_ms,
        checked_at: now,
        target: display_target,
    })
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
pub struct IpWhoIsConnection {
    pub isp: Option<String>,
    pub org: Option<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, Debug)]
pub struct IpWhoIsResponse {
    pub ip: Option<String>,
    pub success: bool,
    pub city: Option<String>,
    pub country: Option<String>,
    pub connection: Option<IpWhoIsConnection>,
}

#[tauri::command]
pub async fn get_geoip_data(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<IpWhoIsResponse, String> {
    const MAX_GEOIP_BYTES: usize = 64 * 1024;
    let saved_proxy = crate::dns::forwarder::read_dns_settings(&app).socks5_proxy;
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5));
    if !saved_proxy.trim().is_empty() {
        let normalized = crate::dns::forwarder::normalize_socks5_proxy(&saved_proxy)?;
        let proxy = reqwest::Proxy::all(format!("socks5h://{normalized}"))
            .map_err(|e| format!("SOCKS5 proxy configuration is invalid: {e}"))?;
        builder = builder.proxy(proxy);
    }
    let client = builder.build().map_err(|e| e.to_string())?;
    let response = client
        .get("https://ipwho.is/")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!(
            "GeoIP lookup failed with HTTP {}",
            response.status()
        ));
    }
    let body = crate::dns::forwarder::read_bounded_dns_response(response, MAX_GEOIP_BYTES)
        .await
        .map_err(|error| match error {
            crate::dns::forwarder::BoundedResponseError::TooLarge => {
                "GeoIP response exceeded the 64 KiB safety limit.".to_string()
            }
            crate::dns::forwarder::BoundedResponseError::Body(msg) => msg,
        })?;
    let data = serde_json::from_slice::<IpWhoIsResponse>(&body).map_err(|e| e.to_string())?;
    if data.success {
        if let Ok(mut guard) = state.cached_geoip.lock() {
            *guard = Some(data.clone());
        }
    }

    Ok(data)
}

#[tauri::command]
pub fn get_cached_geoip(state: State<'_, AppState>) -> Option<IpWhoIsResponse> {
    state.cached_geoip.lock().ok().and_then(|g| g.clone())
}

#[tauri::command]
pub fn get_recent_logs() -> Vec<crate::logging::ReplayLogEntry> {
    crate::logging::recent_logs()
}

pub(crate) fn validate_open_url(url: &str) -> Result<reqwest::Url, String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "The URL is invalid.".to_string())?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        return Err("Security policy: only absolute HTTPS URLs are allowed.".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "Security policy: URLs containing embedded credentials are not allowed.".into(),
        );
    }
    Ok(parsed)
}

#[tauri::command]
pub fn open_url(app: AppHandle, url: String) -> Result<(), String> {
    let parsed = validate_open_url(&url)?;
    use tauri_plugin_opener::OpenerExt;
    app.opener()
        .open_url(parsed.as_str(), None::<String>)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_network_stats() -> (u64, u64) {
    crate::network::get_total_network_bytes()
}

#[tauri::command]
pub async fn set_dns_watchdog(
    enabled: bool,
    state: State<'_, AppState>,
) -> Result<ForwarderStatus, String> {
    state.coordinator.set_watchdog(enabled).await
}

pub(crate) async fn set_dns_watchdog_inner(
    enabled: bool,
    app: &AppHandle,
    state: &AppState,
) -> Result<ForwarderStatus, String> {
    let settings = crate::dns::forwarder::read_dns_settings(app);
    let health_target = settings
        .health_check_targets
        .first()
        .cloned()
        .unwrap_or_else(|| DEFAULT_HEALTH_CHECK_TARGET.to_string());
    let status = {
        let mut guard = state
            .forwarder
            .lock()
            .map_err(|_| "Forwarder lock poisoned.".to_string())?;
        if let Some(handle) = guard.as_mut() {
            handle.set_watchdog(
                enabled,
                state.http_client.clone(),
                settings.protocol.clone(),
                health_target,
                app.clone(),
            );
            Some(forwarder_status(
                true,
                handle.port,
                handle.endpoint.url().to_string(),
                enabled,
                app,
            ))
        } else {
            None
        }
    };
    let Some(status) = status else {
        tracing::info!(
            structured = true,
            "DNS watchdog preference updated; forwarder is not running."
        );
        crate::ipc::emit_structured_log(
            app,
            crate::ipc::StructuredLogEvent::new(
                if enabled {
                    crate::ipc::StructuredLogCode::DnsWatchdogEnabled
                } else {
                    crate::ipc::StructuredLogCode::DnsWatchdogDisabled
                },
                crate::ipc::LogCategory::Dns,
                crate::ipc::LogLevel::Info,
                std::collections::BTreeMap::new(),
            ),
        );
        return Ok(forwarder_status(
            false,
            DOH_FORWARDER_DEFAULT_PORT,
            DoHEndpoint::Cloudflare.url().to_string(),
            false,
            app,
        ));
    };
    tracing::info!(
        structured = true,
        "DNS watchdog runtime state was updated without restarting the forwarder: enabled={enabled}."
    );
    crate::ipc::emit_structured_log(
        app,
        crate::ipc::StructuredLogEvent::new(
            if enabled {
                crate::ipc::StructuredLogCode::DnsWatchdogEnabled
            } else {
                crate::ipc::StructuredLogCode::DnsWatchdogDisabled
            },
            crate::ipc::LogCategory::Dns,
            crate::ipc::LogLevel::Info,
            std::collections::BTreeMap::new(),
        ),
    );
    let _ = app.emit(crate::ipc::EVENT_DNS_STATUS_CHANGED, ());
    Ok(status)
}

#[tauri::command]
pub fn validate_socks5_proxy(proxy: String) -> Result<String, String> {
    crate::dns::forwarder::normalize_socks5_proxy(&proxy)
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsConfigStatus {
    pub protocol: String,
    pub adblock: bool,
    pub cache: bool,
    pub socks5_proxy: String,
    pub forwarder_active: bool,
    pub config_revision: u64,
    pub config_fingerprint: String,
    pub stage: crate::dns::DnsApplyStage,
    pub applied_revision: Option<u64>,
    pub applied_fingerprint: Option<String>,
    pub forwarder_state: crate::dns::DnsForwarderState,
    pub kill_switch_applied: bool,
    pub rollback_performed: bool,
    pub rollback_succeeded: bool,
    pub superseded: bool,
}

fn socks_candidate_from_str(raw: &str) -> Result<Option<crate::dns::DnsSocksCandidate>, String> {
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let normalized = crate::dns::forwarder::normalize_socks5_proxy(raw)?;
    let (host, port_str) = normalized
        .rsplit_once(':')
        .ok_or_else(|| "Invalid format".to_string())?;
    let port = port_str
        .parse::<u16>()
        .map_err(|_| "Invalid port".to_string())?;
    let clean_host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    Ok(Some(crate::dns::DnsSocksCandidate {
        host: clean_host,
        port,
        username: None,
        password: None,
    }))
}

fn current_dns_provider_name(app: &AppHandle, state: &AppState) -> String {
    if let Ok(guard) = state.forwarder.lock() {
        if let Some(handle) = guard.as_ref() {
            return match handle.endpoint {
                DoHEndpoint::Cloudflare => "cloudflare".into(),
                DoHEndpoint::Google => "google".into(),
            };
        }
    }
    if let Ok(Some(settings)) = crate::settings::read_runtime_settings(app) {
        if settings.selected_dns_id == "google" {
            return "google".into();
        }
    }
    "cloudflare".into()
}

fn canonicalize_valid_subset(domains: &[String]) -> Vec<String> {
    let valid_raw: Vec<String> = domains
        .iter()
        .filter(|d| {
            crate::config::domain::canonicalize_domain_rules(std::slice::from_ref(d)).is_ok()
        })
        .cloned()
        .collect();
    crate::config::domain::canonicalize_domain_rules(&valid_raw).unwrap_or_default()
}

pub(crate) struct DnsSyncRequest {
    pub protocol: String,
    pub adblock: bool,
    pub cache: bool,
    pub socks5_proxy: String,
    pub health_check_targets: Vec<String>,
    pub emit_event: Option<bool>,
    pub provider: Option<String>,
    pub kill_switch: Option<bool>,
    pub enabled: Option<bool>,
}

#[tauri::command]
#[allow(clippy::too_many_arguments)] // Flat arguments preserve the existing Tauri IPC contract.
pub async fn sync_dns_settings(
    protocol: String,
    adblock: bool,
    cache: bool,
    socks5_proxy: String,
    health_check_targets: Vec<String>,
    emit_event: Option<bool>,
    provider: Option<String>,
    kill_switch: Option<bool>,
    enabled: Option<bool>,
    state: State<'_, AppState>,
) -> Result<DnsConfigStatus, IpcError> {
    state
        .coordinator
        .apply_dns(DnsSyncRequest {
            protocol,
            adblock,
            cache,
            socks5_proxy,
            health_check_targets,
            emit_event,
            provider,
            kill_switch,
            enabled,
        })
        .await
}

pub(crate) async fn sync_dns_settings_inner(
    request: DnsSyncRequest,
    app: &AppHandle,
    state: &AppState,
) -> Result<DnsConfigStatus, IpcError> {
    const OPERATION: &str = "sync_dns_settings";
    let DnsSyncRequest {
        protocol,
        adblock,
        cache,
        socks5_proxy,
        health_check_targets,
        emit_event,
        provider,
        kill_switch,
        enabled,
    } = request;

    let socks_cand = socks_candidate_from_str(&socks5_proxy)
        .map_err(|e| IpcError::validation(OPERATION, "SOCKS5_PROXY_INVALID", e))?;

    let (forwarder_currently_active, prev_watchdog) = state
        .forwarder
        .lock()
        .map(|guard| (guard.is_some(), guard.as_ref().map(|h| h.watchdog_enabled)))
        .unwrap_or((false, None));
    let is_enabled = enabled.unwrap_or(forwarder_currently_active);
    let effective_provider = provider.or_else(|| Some(current_dns_provider_name(app, state)));
    let effective_kill_switch =
        kill_switch.unwrap_or_else(crate::engine::manager::kill_switch_enabled);

    let candidate = crate::dns::DnsConfigCandidate {
        enabled: is_enabled,
        protocol: protocol.clone(),
        provider: effective_provider,
        adblock,
        cache_enabled: cache,
        socks5: socks_cand,
        kill_switch: effective_kill_switch,
        health_check_targets: health_check_targets.clone(),
    };

    let prev_socks5 = crate::dns::forwarder::read_dns_settings(app).socks5_proxy;
    if !is_enabled && !forwarder_currently_active {
        let rev = state.dns_transaction_manager.next_revision();
        let verified = crate::dns::verify_dns_config(candidate, rev)
            .map_err(|e| IpcError::validation(OPERATION, "DNS_CONFIG_INVALID", e.to_string()))?;
        let settings = crate::dns::forwarder::DnsSettings {
            protocol: verified.protocol.as_str().to_string(),
            adblock: verified.adblock,
            cache: verified.cache_enabled,
            socks5_proxy: verified
                .socks5
                .as_ref()
                .map(|s| format!("{}:{}", s.host, s.port))
                .unwrap_or_default(),
            health_check_targets: verified.health_check_targets.clone(),
        };
        crate::dns::forwarder::update_dns_settings_cache(settings.clone())
            .map_err(|e| IpcError::validation(OPERATION, "DNS_CONFIG_INVALID", e))?;
        if settings.socks5_proxy != prev_socks5 {
            if let Ok(mut cached) = state.cached_geoip.lock() {
                *cached = None;
            }
        }
        if let Some(ks) = kill_switch {
            crate::engine::manager::set_kill_switch_enabled(ks);
            if let Err(err) = crate::settings::patch_runtime_fields(
                app,
                &[("killSwitch", serde_json::Value::Bool(ks))],
            ) {
                tracing::warn!("Could not persist killSwitch preference: {err}");
            }
        }
        let result = DnsConfigStatus {
            protocol: settings.protocol,
            adblock: settings.adblock,
            cache: settings.cache,
            socks5_proxy: settings.socks5_proxy,
            forwarder_active: false,
            config_revision: rev.get(),
            config_fingerprint: verified.fingerprint.as_str().to_string(),
            stage: crate::dns::DnsApplyStage::Prepared,
            applied_revision: None,
            applied_fingerprint: None,
            forwarder_state: crate::dns::DnsForwarderState::Stopped,
            kill_switch_applied: false,
            rollback_performed: false,
            rollback_succeeded: false,
            superseded: false,
        };
        if emit_event.unwrap_or(true) {
            if let Err(error) = app.emit("dns_config_synced", result.clone()) {
                tracing::warn!(
                    "DNS preferences saved, but the cross-window notification failed: {error}"
                );
            }
        }
        return Ok(result);
    }

    let outcome = state
        .dns_transaction_manager
        .apply_candidate(candidate.clone(), app, state)
        .await
        .map_err(|e| IpcError::runtime(OPERATION, "DNS_TRANSACTION_FAILED", e))?;

    let forwarder_active = outcome.forwarder_state == crate::dns::DnsForwarderState::Ready;
    let applied_cfg = if outcome.stage == crate::dns::DnsApplyStage::RolledBack {
        state
            .dns_transaction_manager
            .runtime_state()
            .lock()
            .ok()
            .and_then(|s| s.applied().cloned())
    } else {
        None
    };

    let (status_protocol, status_adblock, status_cache, status_socks5, effective_targets) =
        if let Some(ref applied) = applied_cfg {
            (
                applied.verified.protocol.as_str().to_string(),
                applied.verified.adblock,
                applied.verified.cache_enabled,
                applied
                    .verified
                    .socks5
                    .as_ref()
                    .map(|s| format!("{}:{}", s.host, s.port))
                    .unwrap_or_default(),
                applied.verified.health_check_targets.clone(),
            )
        } else {
            (
                candidate.protocol.clone(),
                adblock,
                cache,
                socks5_proxy,
                health_check_targets,
            )
        };

    if forwarder_active {
        let effective_watchdog = prev_watchdog
            .or_else(|| {
                crate::settings::read_runtime_settings(app)
                    .ok()
                    .flatten()
                    .map(|s| s.watchdog)
            })
            .unwrap_or(false);
        let target = effective_targets
            .first()
            .cloned()
            .unwrap_or_else(|| DEFAULT_HEALTH_CHECK_TARGET.to_string());
        if let Ok(mut guard) = state.forwarder.lock() {
            if let Some(handle) = guard.as_mut() {
                handle.set_watchdog(
                    effective_watchdog,
                    state.http_client.clone(),
                    status_protocol.clone(),
                    target,
                    app.clone(),
                );
            }
        }
    }

    let result = DnsConfigStatus {
        protocol: status_protocol,
        adblock: status_adblock,
        cache: status_cache,
        socks5_proxy: status_socks5,
        forwarder_active,
        config_revision: outcome.config_revision,
        config_fingerprint: outcome.config_fingerprint,
        stage: outcome.stage,
        applied_revision: outcome.applied_revision,
        applied_fingerprint: outcome.applied_fingerprint,
        forwarder_state: outcome.forwarder_state,
        kill_switch_applied: outcome.kill_switch_applied,
        rollback_performed: outcome.rollback_performed,
        rollback_succeeded: outcome.rollback_succeeded,
        superseded: outcome.superseded,
    };

    if result.socks5_proxy != prev_socks5 {
        if let Ok(mut cached) = state.cached_geoip.lock() {
            *cached = None;
        }
    }
    if outcome.stage == crate::dns::DnsApplyStage::RolledBack {
        if let Err(err) = crate::settings::patch_runtime_fields(
            app,
            &[
                (
                    "dnsProtocol",
                    serde_json::Value::String(result.protocol.clone()),
                ),
                ("dnsAdBlock", serde_json::Value::Bool(result.adblock)),
                ("dnsCache", serde_json::Value::Bool(result.cache)),
                (
                    "proxySocks5",
                    serde_json::Value::String(result.socks5_proxy.clone()),
                ),
                (
                    "dnsForwarderEnabled",
                    serde_json::Value::Bool(result.forwarder_active),
                ),
            ],
        ) {
            tracing::warn!("Could not persist rolled-back DNS settings: {err}");
        }
    }

    if emit_event.unwrap_or(true) {
        if let Err(error) = app.emit("dns_config_synced", result.clone()) {
            tracing::warn!(
                "DNS settings were applied, but the cross-window notification failed: {error}"
            );
        }
    }

    Ok(result)
}

#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BypassApplyStage {
    Prepared,
    ProcessStarted,
    RolledBack,
    Superseded,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BypassConfigStatus {
    pub mode: String,
    pub domain_count: usize,
    pub config_revision: u64,
    pub config_fingerprint: String,
    pub stage: BypassApplyStage,
    pub applied_revision: Option<u64>,
    pub applied_fingerprint: Option<String>,
    pub engine_restarted: bool,
    pub engine_running: bool,
    pub rollback_performed: bool,
    pub rollback_succeeded: bool,
    pub superseded: bool,
    pub whitelist_domains: Vec<String>,
    pub blacklist_domains: Vec<String>,
    pub canonical_whitelist_domains: Vec<String>,
    pub canonical_blacklist_domains: Vec<String>,
    pub active_preset_id: String,
}

pub(crate) fn merge_restored_domain_lists(
    restored_mode: &str,
    active_domains: Vec<String>,
    previous_runtime: Option<&crate::settings::RuntimeSettings>,
) -> (Vec<String>, Vec<String>) {
    let prev_wl = previous_runtime
        .map(|s| s.whitelist_domains.clone())
        .unwrap_or_default();
    let prev_bl = previous_runtime
        .map(|s| s.blacklist_domains.clone())
        .unwrap_or_default();
    match restored_mode {
        "whitelist" => (active_domains, prev_bl),
        "blacklist" => (prev_wl, active_domains),
        _ => (prev_wl, prev_bl),
    }
}

pub(crate) struct BypassSyncRequest {
    pub mode: String,
    pub list: String,
    pub proxy: String,
    pub kill_switch: bool,
    pub whitelist_domains: Vec<String>,
    pub blacklist_domains: Vec<String>,
    pub active_preset_id: String,
}

#[tauri::command]
#[allow(clippy::too_many_arguments)] // Flat arguments preserve the existing Tauri IPC contract.
pub async fn sync_bypass_config(
    mode: String,
    list: String,
    proxy: String,
    kill_switch: bool,
    whitelist_domains: Vec<String>,
    blacklist_domains: Vec<String>,
    active_preset_id: String,
    state: State<'_, AppState>,
) -> Result<BypassConfigStatus, IpcError> {
    state
        .coordinator
        .apply_bypass(BypassSyncRequest {
            mode,
            list,
            proxy,
            kill_switch,
            whitelist_domains,
            blacklist_domains,
            active_preset_id,
        })
        .await
}

pub(crate) async fn sync_bypass_config_inner(
    request: BypassSyncRequest,
    app: &AppHandle,
    state: &AppState,
) -> Result<BypassConfigStatus, IpcError> {
    const OPERATION: &str = "sync_bypass_config";
    let BypassSyncRequest {
        mode,
        list,
        proxy,
        kill_switch,
        whitelist_domains,
        blacklist_domains,
        active_preset_id,
    } = request;

    if mode != "all" && mode != "whitelist" && mode != "blacklist" {
        return Err(IpcError::validation(
            OPERATION,
            "INVALID_BYPASS_MODE",
            format!("Unsupported bypass mode: {mode}"),
        ));
    }

    let _proxy = crate::dns::forwarder::normalize_socks5_proxy(&proxy)
        .map_err(|error| IpcError::validation(OPERATION, "INVALID_PROXY", error))?;

    let (canonical_whitelist, canonical_blacklist) = match mode.as_str() {
        "whitelist" => (
            crate::config::domain::canonicalize_domain_rules(&whitelist_domains).map_err(
                |error| {
                    IpcError::validation(
                        OPERATION,
                        "INVALID_WHITELIST_DOMAIN",
                        format!("Invalid whitelist domain: {error}"),
                    )
                },
            )?,
            canonicalize_valid_subset(&blacklist_domains),
        ),
        "blacklist" => (
            canonicalize_valid_subset(&whitelist_domains),
            crate::config::domain::canonicalize_domain_rules(&blacklist_domains).map_err(
                |error| {
                    IpcError::validation(
                        OPERATION,
                        "INVALID_BLACKLIST_DOMAIN",
                        format!("Invalid blacklist domain: {error}"),
                    )
                },
            )?,
        ),
        _ => (
            canonicalize_valid_subset(&whitelist_domains),
            canonicalize_valid_subset(&blacklist_domains),
        ),
    };

    if mode == "whitelist" && canonical_whitelist.is_empty() {
        return Err(IpcError::validation(
            OPERATION,
            "WHITELIST_EMPTY",
            "Whitelist mode requires at least one valid domain; the running engine was left unchanged.",
        ));
    }

    let canonical_list = match mode.as_str() {
        "whitelist" => canonical_whitelist.join("\n"),
        "blacklist" => canonical_blacklist.join("\n"),
        _ => String::new(),
    };

    if list.trim() != canonical_list {
        tracing::warn!(
            "Pattern list received from the interface did not match the canonical domain rules; the verified domain arrays were used."
        );
    }

    let preset = state
        .config_loader
        .lock()
        .map_err(|_| {
            IpcError::runtime(
                OPERATION,
                "INTERNAL_STATE_ERROR",
                "Preset loader lock is poisoned.",
            )
        })?
        .find_preset(&active_preset_id)
        .ok_or_else(|| {
            IpcError::validation(
                OPERATION,
                "PRESET_NOT_FOUND",
                format!(
                    "Active preset '{}' was not found; Pattern restart was cancelled.",
                    active_preset_id
                ),
            )
        })?;

    let revision = state
        .engine_manager
        .runtime_config_state()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .advance_requested_revision()
        .map_err(|err| IpcError::runtime(OPERATION, "REVISION_OVERFLOW", err.to_string()))?;

    let candidate = crate::engine::runtime_config::candidate_from_preset_and_sources(
        &preset,
        &mode,
        &canonical_list,
        kill_switch,
    );

    let verified_config = crate::engine::runtime_config::verify_runtime_config(candidate, revision)
        .map_err(|err| IpcError::validation(OPERATION, "VERIFICATION_FAILED", err.to_string()))?;

    let tx_lock = state.engine_manager.pattern_transaction_lock();
    let _tx_guard = tx_lock.lock().await;

    let requested_rev = {
        let rc_state = state.engine_manager.runtime_config_state();
        let st = rc_state.lock().unwrap_or_else(|p| p.into_inner());
        st.latest_requested_revision()
    };

    if revision.get() < requested_rev.get() {
        return Ok(BypassConfigStatus {
            mode: mode.clone(),
            domain_count: match mode.as_str() {
                "whitelist" => canonical_whitelist.len(),
                "blacklist" => canonical_blacklist.len(),
                _ => 0,
            },
            config_revision: revision.get(),
            config_fingerprint: verified_config.fingerprint.to_string(),
            stage: BypassApplyStage::Superseded,
            applied_revision: state
                .engine_manager
                .applied_config()
                .map(|a| a.verified.revision.get()),
            applied_fingerprint: state
                .engine_manager
                .applied_config()
                .map(|a| a.verified.fingerprint.to_string()),
            engine_restarted: false,
            engine_running: matches!(
                state.engine_manager.current_status(),
                crate::engine::EngineStatus::Ready { .. }
            ),
            rollback_performed: false,
            rollback_succeeded: false,
            superseded: true,
            whitelist_domains: canonical_whitelist.clone(),
            blacklist_domains: canonical_blacklist.clone(),
            canonical_whitelist_domains: canonical_whitelist.clone(),
            canonical_blacklist_domains: canonical_blacklist.clone(),
            active_preset_id,
        });
    }

    let previous_settings_snapshot = crate::settings::snapshot_store(app)
        .map_err(|error| IpcError::runtime(OPERATION, "SETTINGS_SNAPSHOT_FAILED", error))?;
    let previous_runtime_settings = crate::settings::read_runtime_settings(app)
        .map_err(|error| IpcError::runtime(OPERATION, "SETTINGS_SNAPSHOT_FAILED", error))?;
    let previous_applied = state.engine_manager.applied_config();

    state
        .engine_manager
        .runtime_config_state()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .set_desired(verified_config.clone());

    crate::engine::manager::set_kill_switch_enabled(kill_switch);

    let restore_pre_restart_state = || {
        if let Some(prev) = previous_applied.as_ref() {
            crate::engine::manager::set_kill_switch_enabled(prev.verified.bypass.kill_switch);
        } else if let Some(prev) = previous_runtime_settings.as_ref() {
            crate::engine::manager::set_kill_switch_enabled(prev.kill_switch);
        } else {
            crate::engine::manager::set_kill_switch_enabled(false);
        }
        if let Err(restore_error) =
            crate::settings::restore_store_snapshot(app, &previous_settings_snapshot)
        {
            tracing::error!(
                "Failed to restore settings snapshot after pre-restart sync_bypass_config error: {restore_error}"
            );
        }
    };

    let app_data_dir = match app.path().app_data_dir() {
        Ok(dir) => dir,
        Err(e) => {
            restore_pre_restart_state();
            return Err(IpcError::runtime(
                OPERATION,
                "DATA_DIR_ERROR",
                e.to_string(),
            ));
        }
    };

    let (prepared_config, active_filename) =
        match crate::engine::pattern_transaction::prepare_runtime_config_for_transaction(
            verified_config.clone(),
            &app_data_dir,
        ) {
            Ok(result) => result,
            Err(e) => {
                restore_pre_restart_state();
                return Err(IpcError::runtime(
                    OPERATION,
                    "HOSTLIST_ERROR",
                    e.to_string(),
                ));
            }
        };

    state
        .engine_manager
        .runtime_config_state()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .set_prepared(prepared_config.clone());

    let is_running = matches!(
        state.engine_manager.current_status(),
        crate::engine::EngineStatus::Ready { .. }
    );

    if is_running {
        let forwarder_active = state
            .forwarder
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false);
        let active_ks_applied = state
            .dns_transaction_manager
            .runtime_state()
            .lock()
            .ok()
            .and_then(|s| s.applied().map(|a| a.verified.kill_switch))
            .unwrap_or(false);
        let dns_ks_ok = if kill_switch {
            forwarder_active && active_ks_applied
        } else {
            !active_ks_applied
        };
        if let Some(prev) = previous_applied.as_ref() {
            if prev.verified.fingerprint == verified_config.fingerprint && dns_ks_ok {
                let result = BypassConfigStatus {
                    mode: mode.clone(),
                    domain_count: match mode.as_str() {
                        "whitelist" => canonical_whitelist.len(),
                        "blacklist" => canonical_blacklist.len(),
                        _ => 0,
                    },
                    config_revision: revision.get(),
                    config_fingerprint: verified_config.fingerprint.to_string(),
                    stage: BypassApplyStage::ProcessStarted,
                    applied_revision: Some(prev.verified.revision.get()),
                    applied_fingerprint: Some(prev.verified.fingerprint.to_string()),
                    engine_restarted: false,
                    engine_running: true,
                    rollback_performed: false,
                    rollback_succeeded: false,
                    superseded: false,
                    whitelist_domains: canonical_whitelist.clone(),
                    blacklist_domains: canonical_blacklist.clone(),
                    canonical_whitelist_domains: canonical_whitelist.clone(),
                    canonical_blacklist_domains: canonical_blacklist.clone(),
                    active_preset_id,
                };
                return Ok(result);
            }
        }
    }

    if !is_running {
        let _ = crate::engine::pattern_transaction::clean_stale_hostlists(
            &app_data_dir,
            active_filename.as_deref(),
            None,
        );
        let result = BypassConfigStatus {
            mode: mode.clone(),
            domain_count: match mode.as_str() {
                "whitelist" => canonical_whitelist.len(),
                "blacklist" => canonical_blacklist.len(),
                _ => 0,
            },
            config_revision: revision.get(),
            config_fingerprint: verified_config.fingerprint.to_string(),
            stage: BypassApplyStage::Prepared,
            applied_revision: None,
            applied_fingerprint: None,
            engine_restarted: false,
            engine_running: false,
            rollback_performed: false,
            rollback_succeeded: false,
            superseded: false,
            whitelist_domains: canonical_whitelist.clone(),
            blacklist_domains: canonical_blacklist.clone(),
            canonical_whitelist_domains: canonical_whitelist.clone(),
            canonical_blacklist_domains: canonical_blacklist.clone(),
            active_preset_id,
        };

        let mut log_params = std::collections::BTreeMap::new();
        log_params.insert("mode".into(), result.mode.clone());
        log_params.insert("count".into(), result.domain_count.to_string());
        log_params.insert("restarted".into(), result.engine_restarted.to_string());
        crate::ipc::emit_structured_log(
            app,
            crate::ipc::StructuredLogEvent::new(
                crate::ipc::StructuredLogCode::PatternSaved,
                crate::ipc::LogCategory::Pattern,
                crate::ipc::LogLevel::Info,
                log_params,
            ),
        );
        let _ = app.emit("bypass_config_synced", result.clone());
        return Ok(result);
    }

    let mut started_forwarder_for_ks = false;
    let mut ks_toggled_on_running_forwarder: Option<(bool, bool)> = None;
    {
        let forwarder_active = match state.forwarder.lock() {
            Ok(guard) => guard.is_some(),
            Err(_) => {
                restore_pre_restart_state();
                return Err(IpcError::runtime(
                    OPERATION,
                    "INTERNAL_STATE_ERROR",
                    "Forwarder lock poisoned.",
                ));
            }
        };
        let active_ks_applied = state
            .dns_transaction_manager
            .runtime_state()
            .lock()
            .ok()
            .and_then(|s| s.applied().map(|a| a.verified.kill_switch))
            .unwrap_or(false);

        if kill_switch && !forwarder_active {
            let runtime = match crate::settings::read_runtime_settings(app) {
                Ok(settings) => settings.unwrap_or_default(),
                Err(error) => {
                    restore_pre_restart_state();
                    return Err(IpcError::runtime(OPERATION, "SETTINGS_READ_FAILED", error));
                }
            };
            let endpoint = if runtime.selected_dns_id == "google" {
                DoHEndpoint::Google
            } else {
                DoHEndpoint::Cloudflare
            };
            if let Err(error) =
                start_dns_forwarder_runtime(app, state, runtime.watchdog, endpoint).await
            {
                restore_pre_restart_state();
                return Err(IpcError::runtime(
                    OPERATION,
                    "DNS_FORWARDER_START_FAILED",
                    error,
                ));
            }
            started_forwarder_for_ks = true;
        } else if forwarder_active && active_ks_applied != kill_switch {
            let dns_settings = crate::dns::forwarder::read_dns_settings(app);
            let provider = current_dns_provider_name(app, state);
            let socks5 = match socks_candidate_from_str(&dns_settings.socks5_proxy) {
                Ok(val) => val,
                Err(error) => {
                    restore_pre_restart_state();
                    return Err(IpcError::validation(
                        OPERATION,
                        "SOCKS5_PROXY_INVALID",
                        error,
                    ));
                }
            };
            let prev_watchdog = state
                .forwarder
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|h| h.watchdog_enabled))
                .unwrap_or(false);
            let candidate = crate::dns::DnsConfigCandidate {
                enabled: true,
                protocol: dns_settings.protocol.clone(),
                provider: Some(provider),
                adblock: dns_settings.adblock,
                cache_enabled: dns_settings.cache,
                socks5,
                kill_switch,
                health_check_targets: dns_settings.health_check_targets.clone(),
            };
            if let Err(error) = state
                .dns_transaction_manager
                .apply_candidate(candidate, app, state)
                .await
            {
                restore_pre_restart_state();
                return Err(IpcError::runtime(
                    OPERATION,
                    "DNS_KILL_SWITCH_UPDATE_FAILED",
                    error,
                ));
            }
            ks_toggled_on_running_forwarder = Some((active_ks_applied, prev_watchdog));
            if let Ok(mut guard) = state.forwarder.lock() {
                if let Some(handle) = guard.as_mut() {
                    let target = dns_settings
                        .health_check_targets
                        .first()
                        .cloned()
                        .unwrap_or_else(|| DEFAULT_HEALTH_CHECK_TARGET.to_string());
                    handle.set_watchdog(
                        prev_watchdog,
                        state.http_client.clone(),
                        dns_settings.protocol,
                        target,
                        app.clone(),
                    );
                }
            }
        }
    }

    let rollback_dns_ks_change = || async {
        if started_forwarder_for_ks {
            let rollback_dns = crate::dns::DnsConfigCandidate {
                enabled: false,
                protocol: "doh".into(),
                provider: Some(current_dns_provider_name(app, state)),
                adblock: false,
                cache_enabled: false,
                socks5: None,
                kill_switch: false,
                health_check_targets: crate::dns::forwarder::current_health_check_targets(),
            };
            let _ = state
                .dns_transaction_manager
                .apply_candidate(rollback_dns, app, state)
                .await;
            let _ = crate::settings::patch_runtime_fields(
                app,
                &[("dnsForwarderEnabled", serde_json::Value::Bool(false))],
            );
            let _ = app.emit("sync_dns_forwarder_enabled", false);
        } else if let Some((prev_ks, prev_watchdog)) = ks_toggled_on_running_forwarder {
            let dns_settings = crate::dns::forwarder::read_dns_settings(app);
            let provider = current_dns_provider_name(app, state);
            if let Ok(socks5) = socks_candidate_from_str(&dns_settings.socks5_proxy) {
                let rollback_dns = crate::dns::DnsConfigCandidate {
                    enabled: true,
                    protocol: dns_settings.protocol.clone(),
                    provider: Some(provider),
                    adblock: dns_settings.adblock,
                    cache_enabled: dns_settings.cache,
                    socks5,
                    kill_switch: prev_ks,
                    health_check_targets: dns_settings.health_check_targets.clone(),
                };
                if state
                    .dns_transaction_manager
                    .apply_candidate(rollback_dns, app, state)
                    .await
                    .is_ok()
                {
                    if let Ok(mut guard) = state.forwarder.lock() {
                        if let Some(handle) = guard.as_mut() {
                            let target = dns_settings
                                .health_check_targets
                                .first()
                                .cloned()
                                .unwrap_or_else(|| DEFAULT_HEALTH_CHECK_TARGET.to_string());
                            handle.set_watchdog(
                                prev_watchdog,
                                state.http_client.clone(),
                                dns_settings.protocol,
                                target,
                                app.clone(),
                            );
                        }
                    }
                }
            }
        }
    };

    crate::ipc::emit_structured_log(
        app,
        crate::ipc::StructuredLogEvent::new(
            crate::ipc::StructuredLogCode::PatternRestartingEngine,
            crate::ipc::LogCategory::Pattern,
            crate::ipc::LogLevel::Info,
            std::collections::BTreeMap::new(),
        ),
    );
    if let Err(error) = state.engine_manager.stop(app).await {
        rollback_dns_ks_change().await;
        restore_pre_restart_state();
        return Err(IpcError::runtime(
            OPERATION,
            "ENGINE_STOP_FAILED",
            format!("Failed to stop engine before Pattern restart: {error}"),
        ));
    }

    let candidate_start_res = state
        .engine_manager
        .start_prepared_config(prepared_config, app)
        .await;

    match candidate_start_res {
        Ok(applied_config) => {
            let _ = state
                .engine_manager
                .runtime_config_state()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .commit_applied(applied_config.clone());

            let _ = crate::engine::pattern_transaction::clean_stale_hostlists(
                &app_data_dir,
                active_filename.as_deref(),
                None,
            );

            let result = BypassConfigStatus {
                mode: mode.clone(),
                domain_count: match mode.as_str() {
                    "whitelist" => canonical_whitelist.len(),
                    "blacklist" => canonical_blacklist.len(),
                    _ => 0,
                },
                config_revision: revision.get(),
                config_fingerprint: verified_config.fingerprint.to_string(),
                stage: BypassApplyStage::ProcessStarted,
                applied_revision: Some(applied_config.verified.revision.get()),
                applied_fingerprint: Some(applied_config.verified.fingerprint.to_string()),
                engine_restarted: true,
                engine_running: true,
                rollback_performed: false,
                rollback_succeeded: false,
                superseded: false,
                whitelist_domains: canonical_whitelist.clone(),
                blacklist_domains: canonical_blacklist.clone(),
                canonical_whitelist_domains: canonical_whitelist.clone(),
                canonical_blacklist_domains: canonical_blacklist.clone(),
                active_preset_id,
            };

            let mut log_params = std::collections::BTreeMap::new();
            log_params.insert("mode".into(), result.mode.clone());
            log_params.insert("count".into(), result.domain_count.to_string());
            log_params.insert("restarted".into(), result.engine_restarted.to_string());
            crate::ipc::emit_structured_log(
                app,
                crate::ipc::StructuredLogEvent::new(
                    crate::ipc::StructuredLogCode::PatternSaved,
                    crate::ipc::LogCategory::Pattern,
                    crate::ipc::LogLevel::Info,
                    log_params,
                ),
            );
            let _ = app.emit("bypass_config_synced", result.clone());
            Ok(result)
        }
        Err(candidate_err) => {
            tracing::warn!(
                "Candidate engine start failed: {candidate_err}. Initiating transactional rollback to previous configuration..."
            );

            rollback_dns_ks_change().await;
            if let Some(prev) = previous_applied.as_ref() {
                crate::engine::manager::set_kill_switch_enabled(prev.verified.bypass.kill_switch);
            } else if let Some(prev) = previous_runtime_settings.as_ref() {
                crate::engine::manager::set_kill_switch_enabled(prev.kill_switch);
            } else {
                crate::engine::manager::set_kill_switch_enabled(false);
            }

            crate::settings::restore_store_snapshot(app, &previous_settings_snapshot).map_err(
                |restore_error| {
                    IpcError::runtime(
                        OPERATION,
                        "PATTERN_SETTINGS_ROLLBACK_FAILED",
                        format!(
                            "Candidate start failed ({candidate_err}) AND canonical settings rollback failed: {restore_error}"
                        ),
                    )
                },
            )?;

            let restored_runtime_settings = crate::settings::read_runtime_settings(app).map_err(
                |readback_error| {
                    IpcError::runtime(
                        OPERATION,
                        "PATTERN_SETTINGS_ROLLBACK_FAILED",
                        format!(
                            "Candidate start failed ({candidate_err}) AND restored settings readback failed: {readback_error}"
                        ),
                    )
                },
            )?;
            if restored_runtime_settings != previous_runtime_settings {
                return Err(IpcError::runtime(
                    OPERATION,
                    "PATTERN_SETTINGS_ROLLBACK_FAILED",
                    format!(
                        "Candidate start failed ({candidate_err}) AND restored runtime settings do not match the pre-mutation snapshot."
                    ),
                ));
            }

            if let Some(prev_applied) = previous_applied {
                let (prev_prep, _prev_filename) =
                    crate::engine::pattern_transaction::prepare_runtime_config_for_transaction(
                        prev_applied.verified.clone(),
                        &app_data_dir,
                    )
                    .map_err(|e| {
                        IpcError::runtime(OPERATION, "ROLLBACK_HOSTLIST_ERROR", e.to_string())
                    })?;

                match state
                    .engine_manager
                    .start_prepared_config(prev_prep, app)
                    .await
                {
                    Ok(restored_applied) => {
                        state
                            .engine_manager
                            .runtime_config_state()
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .restore_applied(restored_applied.clone());

                        if let Some(c_fn) = active_filename {
                            let _ = std::fs::remove_file(app_data_dir.join(c_fn));
                        }

                        let restored_mode = restored_applied.verified.bypass.mode.to_string();
                        let restored_domains = restored_applied.verified.bypass.domains.clone();
                        let (restored_whitelist, restored_blacklist) = merge_restored_domain_lists(
                            &restored_mode,
                            restored_domains,
                            restored_runtime_settings.as_ref(),
                        );
                        let result = BypassConfigStatus {
                            mode: restored_applied.verified.bypass.mode.to_string(),
                            domain_count: restored_applied.verified.bypass.domain_count,
                            config_revision: revision.get(),
                            config_fingerprint: verified_config.fingerprint.to_string(),
                            stage: BypassApplyStage::RolledBack,
                            applied_revision: Some(restored_applied.verified.revision.get()),
                            applied_fingerprint: Some(
                                restored_applied.verified.fingerprint.to_string(),
                            ),
                            engine_restarted: true,
                            engine_running: true,
                            rollback_performed: true,
                            rollback_succeeded: true,
                            superseded: false,
                            whitelist_domains: restored_whitelist.clone(),
                            blacklist_domains: restored_blacklist.clone(),
                            canonical_whitelist_domains: restored_whitelist,
                            canonical_blacklist_domains: restored_blacklist,
                            active_preset_id: restored_applied.verified.preset.id.clone(),
                        };

                        let _ = app.emit(crate::ipc::EVENT_BYPASS_CONFIG_SYNCED, result.clone());
                        return Ok(result);
                    }
                    Err(rollback_err) => {
                        state
                            .engine_manager
                            .runtime_config_state()
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .clear_applied();
                        return Err(IpcError::runtime(
                            OPERATION,
                            "ENGINE_ROLLBACK_FAILED",
                            format!(
                                "Candidate start failed ({candidate_err}) AND rollback start failed: {rollback_err}"
                            ),
                        ));
                    }
                }
            }

            state
                .engine_manager
                .runtime_config_state()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clear_applied();

            Err(IpcError::runtime(
                OPERATION,
                "ENGINE_START_FAILED",
                format!("Candidate engine start failed: {candidate_err}"),
            ))
        }
    }
}

#[tauri::command]
pub async fn get_artifact_integrity_status(
    app: AppHandle,
) -> Result<crate::security::ArtifactIntegrityStatusDto, EngineError> {
    use crate::security::{
        ArtifactIntegrityError, ArtifactIntegrityVerifier, ArtifactPlatform,
        Sha256ArtifactIntegrityVerifier,
    };

    let resource_root = app
        .path()
        .resource_dir()
        .map_err(|e| EngineError::IoError(format!("Failed to resolve resource dir: {e}")))?;

    let verifier = Sha256ArtifactIntegrityVerifier::from_embedded()?;
    let current_platform = ArtifactPlatform::current()
        .map(|p| format!("{p:?}"))
        .unwrap_or_else(|| "unknown".into());

    match verifier.verify_current_platform_group(&resource_root) {
        Ok(group) => Ok(crate::security::ArtifactIntegrityStatusDto {
            status: "verified".into(),
            target: current_platform,
            verified_artifacts: group.dependencies.len() + 1,
            failed_artifact_id: None,
            error_code: None,
            last_verified_at: Some(
                std::time::SystemTime::now()
                    .duration_since(std::time::SystemTime::UNIX_EPOCH)
                    .map(|d| d.as_secs().to_string())
                    .unwrap_or_default(),
            ),
        }),
        Err(err) => {
            let (status_str, failed_id) = match &err {
                ArtifactIntegrityError::Io(path, io_err)
                    if io_err.kind() == std::io::ErrorKind::NotFound =>
                {
                    (
                        "missing",
                        path.file_name().map(|n| n.to_string_lossy().to_string()),
                    )
                }
                ArtifactIntegrityError::ArtifactHashMismatch { id, .. } => {
                    ("modified", Some(id.clone()))
                }
                ArtifactIntegrityError::ArtifactSizeMismatch { id, .. } => {
                    ("modified", Some(id.clone()))
                }
                _ => ("invalid_manifest", None),
            };

            Ok(crate::security::ArtifactIntegrityStatusDto {
                status: status_str.into(),
                target: current_platform,
                verified_artifacts: 0,
                failed_artifact_id: failed_id,
                error_code: Some(format!("{err:?}")),
                last_verified_at: Some(
                    std::time::SystemTime::now()
                        .duration_since(std::time::SystemTime::UNIX_EPOCH)
                        .map(|d| d.as_secs().to_string())
                        .unwrap_or_default(),
                ),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_safe_export_path_prevents_path_traversal() {
        let app = tauri::test::mock_app();
        let handle = app.handle();

        // Relative path traversal
        assert!(resolve_safe_export_path(handle, "../evil.vane", "vane").is_err());
        assert!(resolve_safe_export_path(handle, "foo/../../evil.vane", "vane").is_err());

        // Absolute path outside allowed user directories
        assert!(resolve_safe_export_path(handle, "/etc/passwd.vane", "vane").is_err());
        assert!(resolve_safe_export_path(handle, "/etc/shadow", "vane").is_err());
        assert!(resolve_safe_export_path(handle, "/bin/sh.vane", "vane").is_err());

        // Wrong extension
        assert!(resolve_safe_export_path(handle, "preset.json", "vane").is_err());

        // Safe bare filename resolves inside safe directory
        let safe = resolve_safe_export_path(handle, "my-preset.vane", "vane").unwrap();
        assert!(safe.ends_with("my-preset.vane"));

        // Safe path in temp directory
        let temp_file = std::env::temp_dir().join("safe-test.vane");
        let safe_temp =
            resolve_safe_export_path(handle, temp_file.to_str().unwrap(), "vane").unwrap();
        assert_eq!(safe_temp.file_name().unwrap(), "safe-test.vane");
    }

    #[test]
    fn reject_unsafe_export_prefix_blocks_unc_and_device_paths() {
        for bad in [
            r"\\attacker\share\x.vane",
            "//attacker/share/x.vane",
            r"\\?\UNC\attacker\share\x.vane",
            r"\\.\pipe\vane.vane",
            "../x.vane",
            "",
        ] {
            assert!(
                reject_unsafe_export_prefix(bad).is_err(),
                "unsafe export prefix was accepted: {bad}"
            );
        }
        assert!(reject_unsafe_export_prefix("my-preset.vane").is_ok());
    }

    #[test]
    fn validate_open_url_rejects_userinfo_and_non_https() {
        assert!(validate_open_url("https://user:pass@example.com").is_err());
        assert!(validate_open_url("https://user@example.com").is_err());
        assert!(validate_open_url("http://example.com").is_err());
        assert!(validate_open_url("file:///etc/passwd").is_err());
        assert!(validate_open_url("https://github.com/lulushuz/Vane").is_ok());
    }

    #[test]
    fn validate_plain_dns_ipv4_allows_all_providers_and_custom_ips_but_rejects_reserved() {
        for (primary, secondary) in [
            ("1.1.1.1", "1.0.0.1"),
            ("8.8.8.8", "8.8.4.4"),
            ("9.9.9.9", "149.112.112.112"),
            ("208.67.222.222", "208.67.220.220"),
            ("94.140.14.14", "94.140.15.15"),
            ("45.90.28.167", "45.90.30.167"),
            ("77.88.8.8", "77.88.8.1"),
            ("194.242.2.4", "194.242.2.5"),
            ("1.1.1.2", "9.9.9.11"),
            ("1.1.1.1", ""),
        ] {
            assert!(
                validate_plain_dns_ipv4(primary, false).is_ok(),
                "rejected valid primary {primary}"
            );
            assert!(
                validate_plain_dns_ipv4(secondary, true).is_ok(),
                "rejected valid secondary {secondary}"
            );
        }
        for bad in [
            "",
            "127.0.0.1",
            "127.0.0.53",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "not-an-ip",
            "::1",
        ] {
            assert!(
                validate_plain_dns_ipv4(bad, false).is_err(),
                "accepted invalid primary {bad}"
            );
        }
    }

    #[test]
    fn merge_restored_domain_lists_preserves_inactive_list() {
        let prev = crate::settings::RuntimeSettings {
            whitelist_domains: vec!["wl.example".into()],
            blacklist_domains: vec!["bl.example".into()],
            ..Default::default()
        };
        assert_eq!(
            merge_restored_domain_lists(
                "whitelist",
                vec!["restored-wl.example".into()],
                Some(&prev)
            ),
            (
                vec!["restored-wl.example".into()],
                vec!["bl.example".into()]
            )
        );
        assert_eq!(
            merge_restored_domain_lists(
                "blacklist",
                vec!["restored-bl.example".into()],
                Some(&prev)
            ),
            (
                vec!["wl.example".into()],
                vec!["restored-bl.example".into()]
            )
        );
        assert_eq!(
            merge_restored_domain_lists("all", vec![], Some(&prev)),
            (vec!["wl.example".into()], vec!["bl.example".into()])
        );
    }

    #[test]
    fn canonicalize_health_targets_keeps_valid_entries_when_one_is_invalid() {
        let targets = vec![
            "not a valid host".into(),
            "https://discord.com/app".into(),
            "*.wildcard.example".into(),
            "example.com:443".into(),
            "discord.com".into(),
        ];
        assert_eq!(
            canonicalize_health_targets(&targets),
            vec!["discord.com".to_string(), "example.com".to_string()]
        );
        assert_eq!(
            canonicalize_health_targets(&["invalid!!".into()]),
            vec![DEFAULT_HEALTH_CHECK_TARGET.to_string()]
        );
    }
}
