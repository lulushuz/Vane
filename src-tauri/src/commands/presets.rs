use crate::config::preset::Preset;
use crate::engine::EngineError;
use crate::AppState;
use tauri::{AppHandle, Emitter, Manager, State};

#[tauri::command]
pub fn list_presets(state: State<'_, AppState>) -> Result<Vec<Preset>, EngineError> {
    let loader = lock_or_err!(state.config_loader)?;
    Ok(loader.all_presets())
}

#[tauri::command]
pub fn save_custom_preset<R: tauri::Runtime>(
    preset: Preset,
    app: AppHandle<R>,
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
pub fn delete_custom_preset<R: tauri::Runtime>(
    preset_id: String,
    app: AppHandle<R>,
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

pub(crate) fn resolve_safe_export_path<R: tauri::Runtime>(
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
pub fn export_preset<R: tauri::Runtime>(
    app: AppHandle<R>,
    file_path: String,
    content: String,
) -> Result<(), String> {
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
}
