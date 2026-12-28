use serde::Serialize;
use tauri::{AppHandle, Manager};
use tauri_plugin_updater::UpdaterExt;

/// Simplified update info returned to the frontend.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub version: String,
    pub body: Option<String>,
    pub download_url: String,
}

/// Checks for a new application update from the configured endpoint.
///
/// Returns `None` if the app is already up to date.
/// Returns `Some(UpdateInfo)` if a newer version is available.
#[tauri::command]
pub async fn check_for_updates(app: AppHandle) -> Result<Option<UpdateInfo>, String> {
    let updater = app
        .updater()
        .map_err(|e| format!("Failed to initialize updater: {}", e))?;

    match updater.check().await {
        Ok(Some(update)) => {
            tracing::info!("New version available: {}", update.version);
            Ok(Some(UpdateInfo {
                version: update.version.clone(),
                body: update.body.clone(),
                download_url: update.download_url.to_string(),
            }))
        }
        Ok(None) => {
            tracing::debug!("Application is up to date.");
            Ok(None)
        }
        Err(e) => {
            // Non-fatal: update check failure should not break the app.
            tracing::warn!("Update check failed: {}", e);
            Err(format!("Update check failed: {}", e))
        }
    }
}

/// Returns true when the current installation supports Tauri in-place self-updates.
/// On Linux, only AppImage builds support self-update; `.deb`/`.rpm` installs must
/// upgrade via the system package manager or download a new package from GitHub Releases.
pub(crate) fn can_self_update_on_current_install(os: &str, appimage_env: Option<&str>) -> bool {
    match os {
        "windows" | "macos" => true,
        "linux" => appimage_env.is_some_and(|v| !v.trim().is_empty()),
        _ => false,
    }
}

/// Downloads and installs the available update, then restarts the application.
///
/// Should only be called after `check_for_updates` returned `Some(...)`.
#[tauri::command]
pub async fn install_update(app: AppHandle) -> Result<(), String> {
    let appimage_env = std::env::var("APPIMAGE").ok();
    if !can_self_update_on_current_install(std::env::consts::OS, appimage_env.as_deref()) {
        return Err(
            "In-app updates on Linux are supported for AppImage builds only. Please download the latest .deb/.rpm package from GitHub Releases."
                .to_string(),
        );
    }

    let updater = app
        .updater()
        .map_err(|e| format!("Failed to initialize updater: {}", e))?;

    let update = updater
        .check()
        .await
        .map_err(|e| format!("Failed to get update: {}", e))?
        .ok_or_else(|| "No update found.".to_string())?;

    tracing::info!("Downloading update: v{}", update.version);

    // Download and verify signature BEFORE stopping the engine or DNS forwarder,
    // so failed downloads never disconnect the user.
    let bytes = update
        .download(|_chunk_len, _content_len| {}, || {})
        .await
        .map_err(|e| format!("Failed to download update: {}", e))?;

    if let Some(state) = app.try_state::<crate::AppState>() {
        tracing::info!("Stopping engine and cleaning up DNS/Kill Switch before update install...");
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(6),
            state.coordinator.shutdown(),
        )
        .await;
    }

    update
        .install(&bytes)
        .map_err(|e| format!("Failed to install update: {}", e))?;

    tracing::info!("Update installed, restarting application...");
    app.restart();
}

#[cfg(test)]
mod tests {
    use super::can_self_update_on_current_install;

    #[test]
    fn self_update_gate_allows_windows_macos_and_linux_appimage_only() {
        assert!(can_self_update_on_current_install("windows", None));
        assert!(can_self_update_on_current_install("macos", None));
        assert!(can_self_update_on_current_install(
            "linux",
            Some("/home/user/Vane.AppImage")
        ));
        assert!(!can_self_update_on_current_install("linux", None));
        assert!(!can_self_update_on_current_install("linux", Some("")));
        assert!(!can_self_update_on_current_install("linux", Some("   ")));
    }
}
