use crate::dns::DEFAULT_HEALTH_CHECK_TARGET;
use crate::engine::EngineError;
use crate::privilege::checker::is_elevated;
use crate::AppState;
use std::time::Duration;
use tauri::{AppHandle, Manager, State};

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

#[tauri::command]
pub fn clear_recent_logs() {
    crate::logging::clear_recent_logs();
}

#[tauri::command]
pub async fn export_support_bundle<R: tauri::Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppState>,
    file_path: String,
) -> Result<crate::diagnostics::SupportBundleSummary, String> {
    const MAX_BUNDLE_BYTES: usize = 2 * 1024 * 1024;
    let path = super::presets::resolve_safe_export_path(&app, &file_path, "json")?;
    let integrity = compute_artifact_integrity_status(&app).map_err(|e| e.to_string())?;
    let last_crash_report = app
        .path()
        .app_data_dir()
        .ok()
        .and_then(|dir| crate::diagnostics::read_last_crash_report(&dir));
    let recent_logs = crate::logging::recent_logs();
    let log_count = recent_logs.len();
    let has_crash_report = last_crash_report.is_some();
    let settings = state.coordinator.current_settings();
    let bundle = crate::diagnostics::build_redacted_support_bundle(
        state.engine_manager.current_status(),
        &settings,
        is_elevated(),
        crate::autostart::is_autostart_enabled(),
        &integrity,
        last_crash_report,
        recent_logs,
    );
    let bytes = serde_json::to_vec_pretty(&bundle)
        .map_err(|e| format!("Failed to serialize support bundle: {e}"))?;
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err("Support bundle exceeds the 2 MiB safety limit.".into());
    }
    crate::settings::atomic_replace_bytes(&path, &bytes)
        .map_err(|e| format!("Could not export support bundle: {e}"))?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "vane-support-bundle.json".into());
    Ok(crate::diagnostics::SupportBundleSummary {
        file_name,
        log_count,
        has_crash_report,
    })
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

fn compute_artifact_integrity_status<R: tauri::Runtime>(
    app: &AppHandle<R>,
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
            let (status_str, failed_id, error_code) = match &err {
                ArtifactIntegrityError::Io(path, io_err)
                    if io_err.kind() == std::io::ErrorKind::NotFound =>
                {
                    (
                        "missing",
                        path.file_name().map(|n| n.to_string_lossy().to_string()),
                        "artifact_not_found",
                    )
                }
                ArtifactIntegrityError::Io(path, _) => (
                    "invalid_manifest",
                    path.file_name().map(|n| n.to_string_lossy().to_string()),
                    "artifact_io_error",
                ),
                ArtifactIntegrityError::ArtifactHashMismatch { id, .. } => {
                    ("modified", Some(id.clone()), "artifact_hash_mismatch")
                }
                ArtifactIntegrityError::ArtifactSizeMismatch { id, .. } => {
                    ("modified", Some(id.clone()), "artifact_size_mismatch")
                }
                ArtifactIntegrityError::ArtifactNotRegularFile(path) => (
                    "modified",
                    path.file_name().map(|n| n.to_string_lossy().to_string()),
                    "artifact_not_regular_file",
                ),
                ArtifactIntegrityError::ArtifactOutsideResourceRoot(_) => {
                    ("invalid_manifest", None, "artifact_outside_resource_root")
                }
                ArtifactIntegrityError::SymbolicLinkRejected(path) => (
                    "modified",
                    path.file_name().map(|n| n.to_string_lossy().to_string()),
                    "artifact_symlink_rejected",
                ),
                ArtifactIntegrityError::ArtifactChangedDuringVerification(path) => (
                    "modified",
                    path.file_name().map(|n| n.to_string_lossy().to_string()),
                    "artifact_toctou_changed",
                ),
                ArtifactIntegrityError::RequiredDependencyMissing(id) => {
                    ("missing", Some(id.clone()), "required_dependency_missing")
                }
                ArtifactIntegrityError::InvalidExecutablePermissions(path, _) => (
                    "modified",
                    path.file_name().map(|n| n.to_string_lossy().to_string()),
                    "invalid_executable_permissions",
                ),
                ArtifactIntegrityError::ManifestParseFailed(_) => {
                    ("invalid_manifest", None, "manifest_parse_failed")
                }
            };

            Ok(crate::security::ArtifactIntegrityStatusDto {
                status: status_str.into(),
                target: current_platform,
                verified_artifacts: 0,
                failed_artifact_id: failed_id,
                error_code: Some(error_code.into()),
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

#[tauri::command]
pub async fn get_artifact_integrity_status<R: tauri::Runtime>(
    app: AppHandle<R>,
) -> Result<crate::security::ArtifactIntegrityStatusDto, EngineError> {
    compute_artifact_integrity_status(&app)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_open_url_rejects_userinfo_and_non_https() {
        assert!(validate_open_url("https://user:pass@example.com").is_err());
        assert!(validate_open_url("https://user@example.com").is_err());
        assert!(validate_open_url("http://example.com").is_err());
        assert!(validate_open_url("file:///etc/passwd").is_err());
        assert!(validate_open_url("https://github.com/lulushuz/Vane").is_ok());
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
