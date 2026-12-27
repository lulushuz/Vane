use crate::diagnostics::event::DiagnosticEvent;
use crate::diagnostics::health::SystemHealthSnapshot;
use crate::diagnostics::redaction::DiagnosticRedactor;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;

const DIAGNOSTIC_SCHEMA_VERSION: &str = "1.0";
const MAX_BUNDLE_SIZE_BYTES: usize = 5 * 1024 * 1024; // 5 MiB

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticsBundle {
    pub schema_version: String,
    pub app_version: String,
    pub platform: String,
    pub timestamp_ms: u64,
    pub health_snapshot: SystemHealthSnapshot,
    pub events: Vec<DiagnosticEvent>,
    pub dropped_event_count: u64,
    pub original_event_count: usize,
    pub exported_event_count: usize,
    pub truncated_count: usize,
    pub truncated: bool,
    pub secret_scanner_passed: bool,
}

pub fn create_diagnostics_bundle(
    health_snapshot: SystemHealthSnapshot,
    mut events: Vec<DiagnosticEvent>,
    dropped_count: u64,
) -> DiagnosticsBundle {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    // Sanitize string fields in events using DiagnosticRedactor
    for evt in &mut events {
        for val in evt.fields.values_mut() {
            if let crate::diagnostics::event::SafeDiagnosticValue::Text(t) = val {
                *t = DiagnosticRedactor::sanitize_text(t);
            }
        }
    }

    let original_event_count = events.len();
    let mut bundle = DiagnosticsBundle {
        schema_version: DIAGNOSTIC_SCHEMA_VERSION.into(),
        app_version: env!("CARGO_PKG_VERSION").into(),
        platform: std::env::consts::OS.into(),
        timestamp_ms: now_ms,
        health_snapshot,
        events,
        dropped_event_count: dropped_count,
        original_event_count,
        exported_event_count: original_event_count,
        truncated_count: 0,
        truncated: false,
        secret_scanner_passed: false,
    };

    while serde_json::to_vec_pretty(&bundle)
        .map(|bytes| bytes.len() > MAX_BUNDLE_SIZE_BYTES)
        .unwrap_or(true)
        && !bundle.events.is_empty()
    {
        let remove_count = (bundle.events.len() / 4).max(1);
        bundle.events.drain(..remove_count);
        bundle.truncated = true;
        bundle.exported_event_count = bundle.events.len();
        bundle.truncated_count = original_event_count - bundle.events.len();
    }

    bundle.secret_scanner_passed = final_privacy_scan(&bundle).is_ok();

    bundle
}

pub fn export_bundle_to_file(bundle: &DiagnosticsBundle, target_path: &Path) -> Result<(), String> {
    if target_path.extension().and_then(|value| value.to_str()) != Some("json")
        || !target_path
            .file_name()
            .and_then(|value| value.to_str())
            .is_some_and(|name| name.ends_with(".vane-diag.json"))
    {
        return Err("Diagnostics exports must use the .vane-diag.json extension".into());
    }
    if target_path.exists() {
        return Err("Refusing to overwrite an existing diagnostics file".into());
    }
    final_privacy_scan(bundle)?;
    let json_bytes = serde_json::to_vec_pretty(bundle)
        .map_err(|e| format!("Failed to serialize bundle: {e}"))?;
    if json_bytes.len() > MAX_BUNDLE_SIZE_BYTES {
        return Err("Serialized diagnostics bundle exceeds the 5 MiB limit".into());
    }

    static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let file_name = target_path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("bundle.vane-diag.json");
    let nonce: u128 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temp_path = target_path.with_file_name(format!(
        ".{file_name}.tmp-{}-{nonce}-{seq}",
        std::process::id()
    ));
    {
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temp_path)
            .map_err(|e| format!("Failed to create temporary bundle file: {e}"))?;
        if let Err(error) = file.write_all(&json_bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = std::fs::remove_file(&temp_path);
            return Err(format!("Failed to write bundle file: {error}"));
        }
    }

    // Atomic commit without overwriting an existing file.
    #[cfg(unix)]
    let commit_res = {
        let link_res = std::fs::hard_link(&temp_path, target_path);
        let _ = std::fs::remove_file(&temp_path);
        link_res.map_err(|e| format!("Failed to commit diagnostics bundle without overwrite: {e}"))
    };
    #[cfg(target_os = "windows")]
    let commit_res = {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH};
        let source: Vec<u16> = temp_path.as_os_str().encode_wide().chain(Some(0)).collect();
        let dest: Vec<u16> = target_path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let res = unsafe {
            MoveFileExW(
                PCWSTR(source.as_ptr()),
                PCWSTR(dest.as_ptr()),
                MOVEFILE_WRITE_THROUGH,
            )
            .map_err(|e| format!("Failed to commit diagnostics bundle without overwrite: {e}"))
        };
        if res.is_err() {
            let _ = std::fs::remove_file(&temp_path);
        }
        res
    };
    #[cfg(not(any(unix, target_os = "windows")))]
    let commit_res = {
        let res = std::fs::rename(&temp_path, target_path)
            .map_err(|e| format!("Failed to rename temporary bundle file: {e}"));
        if res.is_err() {
            let _ = std::fs::remove_file(&temp_path);
        }
        res
    };
    commit_res?;

    Ok(())
}

fn final_privacy_scan(bundle: &DiagnosticsBundle) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(bundle)
        .map_err(|error| format!("Failed to serialize diagnostics bundle for scanning: {error}"))?;
    if bytes.len() > MAX_BUNDLE_SIZE_BYTES {
        return Err("Serialized diagnostics bundle exceeds the 5 MiB limit".into());
    }
    let text = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
    const FORBIDDEN: &[&str] = &[
        "-----begin private key-----",
        "-----begin rsa private key-----",
        "authorization: bearer ",
        "password=",
        "proxy-authorization",
        "\\\\?\\",
        "\\\\.\\",
        "c:\\\\users\\\\",
        "/home/",
        "/users/",
        "http://",
        "https://",
        "bearer ",
        "proxy://",
        "\"token\"",
        "\"password\"",
        "\"environment_variables\"",
        "-----begin ",
        " --",
    ];
    if let Some(pattern) = FORBIDDEN.iter().find(|pattern| text.contains(**pattern)) {
        return Err(format!(
            "Diagnostics privacy scan rejected forbidden pattern: {pattern}"
        ));
    }
    static IPV4: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("valid IPv4 scanner")
    });
    static IPV6_CANDIDATE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\[?[0-9a-f:]*:[0-9a-f:]*(?:%[a-z0-9_.-]+)?\]?")
            .expect("valid IPv6 candidate scanner")
    });
    static DOMAIN: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"(?i)\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+\.[a-z]{2,63}\b",
        )
        .expect("valid domain scanner")
    });
    let has_ipv6 = IPV6_CANDIDATE
        .find_iter(&text)
        .any(|m| crate::diagnostics::redaction::is_valid_ipv6_token(m.as_str()));
    if IPV4.is_match(&text) || has_ipv6 || DOMAIN.is_match(&text) {
        return Err("Diagnostics privacy scan rejected network identifier".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::{
        DiagnosticComponent, DiagnosticEventCode, DiagnosticSeverity, HealthState,
        SafeDiagnosticValue, SubsystemHealth, SystemHealthSnapshot,
    };

    fn sample_snapshot() -> SystemHealthSnapshot {
        SystemHealthSnapshot {
            overall: HealthState::Healthy,
            subsystems: vec![SubsystemHealth {
                name: "storage".into(),
                state: HealthState::Healthy,
                message: "ok".into(),
                last_checked_ms: 1,
            }],
            timestamp_ms: 1,
        }
    }

    #[test]
    fn redactor_and_privacy_scan_allow_redacted_secrets_and_timestamps_but_reject_ipv6() {
        let evt = DiagnosticEvent::new(
            DiagnosticComponent::System,
            DiagnosticEventCode::HealthCheckLocal,
            DiagnosticSeverity::Info,
        )
        .with_field(
            "detail",
            SafeDiagnosticValue::Text("at 12:34:56 login password=secret123 failed".into()),
        );
        let bundle = create_diagnostics_bundle(sample_snapshot(), vec![evt], 0);
        assert!(bundle.secret_scanner_passed);
        assert!(final_privacy_scan(&bundle).is_ok());

        for ipv6 in [
            "2001:db8::1",
            "fe80::1",
            "::1",
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
        ] {
            let mut raw = bundle.clone();
            raw.events.push(
                DiagnosticEvent::new(
                    DiagnosticComponent::System,
                    DiagnosticEventCode::HealthCheckLocal,
                    DiagnosticSeverity::Info,
                )
                .with_field("raw_ip", SafeDiagnosticValue::Text(ipv6.into())),
            );
            assert!(
                final_privacy_scan(&raw).is_err(),
                "privacy scan failed to reject IPv6 {ipv6}"
            );
        }
    }
}
