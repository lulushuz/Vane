use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CRASH_REPORT_BYTES: usize = 16 * 1024;
const CRASH_REPORTS_DIR_NAME: &str = "crash-reports";
const LAST_CRASH_FILE_NAME: &str = "last-crash.json";

static CRASH_REPORT_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);
static PANIC_HOOK_INSTALLED: OnceLock<()> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrashReport {
    pub schema_version: u32,
    pub timestamp_unix: u64,
    pub app_version: String,
    pub os: String,
    pub arch: String,
    pub thread: String,
    pub location: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SupportBundleSummary {
    pub file_name: String,
    pub log_count: usize,
    pub has_crash_report: bool,
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn redact_url_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = scheme_pos + 3;
        out.push_str(&rest[..after_scheme]);
        let tail = &rest[after_scheme..];
        let auth_end = tail
            .find(['/', '?', '#', ' ', '\t', '\r', '\n', '"', '\'', ')', ']'])
            .unwrap_or(tail.len());
        let authority = &tail[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("***@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &tail[auth_end..];
    }
    out.push_str(rest);
    out
}

fn redact_path_prefix(input: &str, marker: &str, replacement_prefix: &str, sep: char) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let lower_marker = marker.to_ascii_lowercase();
    while !rest.is_empty() {
        let found = if marker
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        {
            rest.to_ascii_lowercase().find(&lower_marker)
        } else {
            rest.find(marker)
        };
        let Some(pos) = found else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..pos]);
        let after = &rest[pos + marker.len()..];
        let seg_end = after
            .find(|c: char| c == sep || c == '/' || c == '\\' || c.is_whitespace() || c == '"')
            .unwrap_or(after.len());
        if seg_end > 0 {
            out.push_str(replacement_prefix);
            rest = &after[seg_end..];
        } else {
            out.push_str(&rest[pos..pos + marker.len()]);
            rest = after;
        }
    }
    out
}

pub fn redact_sensitive_text(input: &str) -> String {
    let mut redacted = redact_url_credentials(input);
    redacted = redact_path_prefix(&redacted, "/home/", "/home/<redacted>", '/');
    redacted = redact_path_prefix(&redacted, "/Users/", "/Users/<redacted>", '/');
    // Mask Windows drive-letter profile paths (case-insensitive) such as C:\Users\alice\ or d:/Users/bob/.
    let mut win_out = String::with_capacity(redacted.len());
    let bytes = redacted.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 9 <= bytes.len()
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/')
        {
            let slice = &redacted[i + 3..];
            if slice.len() >= 6 && slice[..6].eq_ignore_ascii_case("users\\")
                || slice.len() >= 6 && slice[..6].eq_ignore_ascii_case("users/")
            {
                let sep = if slice.as_bytes()[5] == b'/' {
                    '/'
                } else {
                    '\\'
                };
                let after = &slice[6..];
                let seg_end = after
                    .find(|c: char| {
                        c == '\\' || c == '/' || c.is_whitespace() || c == '"' || c == '\''
                    })
                    .unwrap_or(after.len());
                if seg_end > 0 {
                    win_out.push(bytes[i] as char);
                    win_out.push(':');
                    win_out.push(bytes[i + 2] as char);
                    win_out.push_str("Users");
                    win_out.push(sep);
                    win_out.push_str("<redacted>");
                    i += 3 + 6 + seg_end;
                    continue;
                }
            }
        }
        let ch = redacted[i..].chars().next().unwrap();
        win_out.push(ch);
        i += ch.len_utf8();
    }
    win_out
}

pub fn set_crash_report_dir(app_data_dir: PathBuf) {
    if let Ok(mut guard) = CRASH_REPORT_DIR.lock() {
        *guard = Some(app_data_dir);
    }
}

pub fn write_crash_report_to_dir(
    app_data_dir: &Path,
    report: &CrashReport,
) -> std::io::Result<PathBuf> {
    let dir = app_data_dir.join(CRASH_REPORTS_DIR_NAME);
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(LAST_CRASH_FILE_NAME);
    let mut bytes = serde_json::to_vec_pretty(report)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if bytes.len() > MAX_CRASH_REPORT_BYTES {
        let mut truncated = report.clone();
        truncated.message = truncated.message.chars().take(1024).collect();
        bytes = serde_json::to_vec_pretty(&truncated)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        bytes.truncate(MAX_CRASH_REPORT_BYTES);
    }
    crate::settings::atomic_replace_bytes(&path, &bytes).map_err(std::io::Error::other)?;
    Ok(path)
}

pub fn read_last_crash_report(app_data_dir: &Path) -> Option<CrashReport> {
    let path = app_data_dir
        .join(CRASH_REPORTS_DIR_NAME)
        .join(LAST_CRASH_FILE_NAME);
    let raw = std::fs::read(&path).ok()?;
    if raw.len() > MAX_CRASH_REPORT_BYTES {
        return None;
    }
    let mut report: CrashReport = serde_json::from_slice(&raw).ok()?;
    report.message = redact_sensitive_text(&report.message);
    report.location = report.location.map(|loc| redact_sensitive_text(&loc));
    Some(report)
}

fn extract_panic_message(info: &std::panic::PanicHookInfo<'_>) -> String {
    let raw = if let Some(s) = info.payload().downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = info.payload().downcast_ref::<String>() {
        s.clone()
    } else {
        "<non-string panic>".to_string()
    };
    redact_sensitive_text(&raw)
}

pub fn install_panic_hook() {
    PANIC_HOOK_INSTALLED.get_or_init(|| {
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let thread = std::thread::current()
                .name()
                .unwrap_or("unnamed")
                .to_string();
            let location = info.location().map(|loc| {
                redact_sensitive_text(&format!("{}:{}:{}", loc.file(), loc.line(), loc.column()))
            });
            let message = extract_panic_message(info);
            let report = CrashReport {
                schema_version: 1,
                timestamp_unix: unix_timestamp_secs(),
                app_version: env!("CARGO_PKG_VERSION").to_string(),
                os: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                thread,
                location: location.clone(),
                message: message.clone(),
            };
            if let Ok(guard) = CRASH_REPORT_DIR.lock() {
                if let Some(dir) = guard.as_ref() {
                    let _ = write_crash_report_to_dir(dir, &report);
                }
            }
            let loc_suffix = location.map(|l| format!(" at {l}")).unwrap_or_default();
            crate::logging::try_record_raw_log(format!("[ERROR] PANIC{loc_suffix}: {message}"));
            prev_hook(info);
        }));
    });
}

pub fn build_redacted_support_bundle(
    engine_status: crate::engine::EngineStatus,
    settings: &crate::settings::RuntimeSettings,
    elevated: bool,
    autostart_enabled: bool,
    artifact_integrity: &crate::security::ArtifactIntegrityStatusDto,
    last_crash_report: Option<CrashReport>,
    recent_logs: Vec<crate::logging::ReplayLogEntry>,
) -> serde_json::Value {
    let redacted_status = match engine_status {
        crate::engine::EngineStatus::Error { message, code } => {
            crate::engine::EngineStatus::Error {
                message: redact_sensitive_text(&message),
                code,
            }
        }
        other => other,
    };

    let redacted_logs: Vec<serde_json::Value> = recent_logs
        .into_iter()
        .map(|entry| match entry {
            crate::logging::ReplayLogEntry::Raw { timestamp_ms, line } => serde_json::json!({
                "kind": "raw",
                "timestampMs": timestamp_ms,
                "line": redact_sensitive_text(&line),
            }),
            crate::logging::ReplayLogEntry::Structured(mut ev) => {
                for value in ev.params.values_mut() {
                    *value = redact_sensitive_text(value);
                }
                serde_json::json!({
                    "kind": "structured",
                    "code": ev.code,
                    "category": ev.category,
                    "level": ev.level,
                    "timestampMs": ev.timestamp_ms,
                    "params": ev.params,
                })
            }
        })
        .collect();

    let redacted_crash = last_crash_report.map(|mut report| {
        report.message = redact_sensitive_text(&report.message);
        report.location = report.location.map(|loc| redact_sensitive_text(&loc));
        report
    });

    serde_json::json!({
        "schemaVersion": 1,
        "generatedAtUnix": unix_timestamp_secs(),
        "appVersion": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "elevated": elevated,
        "autostartEnabled": autostart_enabled,
        "engineStatus": redacted_status,
        "runtimeSettings": {
            "activePresetId": settings.active_preset_id,
            "bypassMode": settings.bypass_mode,
            "whitelistDomainCount": settings.whitelist_domains.len(),
            "blacklistDomainCount": settings.blacklist_domains.len(),
            "dnsProtocol": settings.dns_protocol,
            "dnsAdBlock": settings.dns_ad_block,
            "dnsCache": settings.dns_cache,
            "proxyConfigured": !settings.proxy_socks5.trim().is_empty(),
            "killSwitch": settings.kill_switch,
            "watchdog": settings.watchdog,
            "dnsForwarderEnabled": settings.dns_forwarder_enabled,
            "healthCheckTargetCount": settings.health_check_targets.len(),
            "selectedDnsId": settings.selected_dns_id,
        },
        "artifactIntegrity": artifact_integrity,
        "lastCrashReport": redacted_crash,
        "recentLogs": redacted_logs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::characterization::TempTestDir;
    use std::collections::BTreeMap;

    #[test]
    fn redacts_url_credentials_and_user_home_paths() {
        let input = "proxy=socks5h://alice:s3cr3t@127.0.0.1:1080 unix=/home/alice/project mac=/Users/bob/app win=C:\\Users\\charlie\\AppData\\Vane win2=d:/Users/dana/file";
        let out = redact_sensitive_text(input);
        assert!(!out.contains("alice"));
        assert!(!out.contains("s3cr3t"));
        assert!(!out.contains("bob"));
        assert!(!out.contains("charlie"));
        assert!(!out.contains("dana"));
        assert!(out.contains("socks5h://***@127.0.0.1:1080"));
        assert!(out.contains("/home/<redacted>/project"));
        assert!(out.contains("/Users/<redacted>/app"));
        assert!(out.contains(r"C:\Users\<redacted>\AppData\Vane"));
        assert!(out.contains("d:/Users/<redacted>/file"));
    }

    #[test]
    fn writes_and_reads_crash_report_round_trip_with_redaction() {
        let dir = TempTestDir::new("crash-report");
        let report = CrashReport {
            schema_version: 1,
            timestamp_unix: 1700000000,
            app_version: "0.3.1".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            thread: "main".into(),
            location: Some("/home/alice/src/main.rs:12:5".into()),
            message: "boom socks5h://user:pass@127.0.0.1:1080".into(),
        };
        let path = write_crash_report_to_dir(dir.path(), &report).expect("write crash report");
        assert!(path.exists());
        let read = read_last_crash_report(dir.path()).expect("read crash report");
        assert_eq!(
            read.location.as_deref(),
            Some("/home/<redacted>/src/main.rs:12:5")
        );
        assert!(!read.message.contains("user:pass"));
        assert!(read.message.contains("***@127.0.0.1:1080"));
    }

    #[test]
    fn support_bundle_excludes_sensitive_user_data_and_redacts_logs() {
        let settings = crate::settings::RuntimeSettings {
            bypass_mode: "whitelist".into(),
            whitelist_domains: vec!["private-example.org".into()],
            blacklist_domains: vec!["secret-site.net".into()],
            proxy_socks5: "socks5h://user:secretpass@127.0.0.1:1080".into(),
            dns_custom_primary: "9.9.9.9".into(),
            dns_custom_secondary: "149.112.112.112".into(),
            health_check_targets: vec!["hidden-health.example".into()],
            ..Default::default()
        };
        let mut params = BTreeMap::new();
        params.insert("error".into(), "failed at C:\\Users\\alice\\cfg".into());
        let logs = vec![
            crate::logging::ReplayLogEntry::Raw {
                timestamp_ms: 1,
                line: "err /home/alice/secret socks5h://u:p@1.2.3.4:1080".into(),
            },
            crate::logging::ReplayLogEntry::Structured(crate::ipc::StructuredLogEvent::new(
                crate::ipc::StructuredLogCode::DnsAutoGuardFailed,
                crate::ipc::LogCategory::Dns,
                crate::ipc::LogLevel::Warn,
                params,
            )),
        ];
        let integrity = crate::security::ArtifactIntegrityStatusDto {
            status: "missing".into(),
            target: "LinuxX64".into(),
            verified_artifacts: 0,
            failed_artifact_id: Some("nfqws".into()),
            error_code: Some("artifact_not_found".into()),
            last_verified_at: Some("1700000000".into()),
        };

        let bundle = build_redacted_support_bundle(
            crate::engine::EngineStatus::Error {
                message: "crash in /home/alice/bin".into(),
                code: Some("ERR".into()),
            },
            &settings,
            false,
            true,
            &integrity,
            None,
            logs,
        );
        let serialized = bundle.to_string();
        assert!(!serialized.contains("private-example.org"));
        assert!(!serialized.contains("secret-site.net"));
        assert!(!serialized.contains("secretpass"));
        assert!(!serialized.contains("u:p@"));
        assert!(!serialized.contains("hidden-health.example"));
        assert!(!serialized.contains("9.9.9.9"));
        assert!(!serialized.contains("/home/alice"));
        assert!(!serialized.contains("C:\\\\Users\\\\alice"));
        assert!(!serialized.contains("cachedGeoip"));
        assert!(!serialized.contains("deviceModel"));
        assert_eq!(bundle["runtimeSettings"]["proxyConfigured"], true);
        assert_eq!(bundle["runtimeSettings"]["whitelistDomainCount"], 1);
        assert_eq!(bundle["runtimeSettings"]["blacklistDomainCount"], 1);
    }
}
