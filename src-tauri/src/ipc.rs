use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::Emitter;

pub const EVENT_DNS_AUTO_APPLIED: &str = "dns_auto_applied";
pub const EVENT_DNS_STATUS_CHANGED: &str = "dns_status_changed";
pub const EVENT_BYPASS_CONFIG_SYNCED: &str = "bypass_config_synced";
pub const EVENT_DNS_CONFIG_SYNCED: &str = "dns_config_synced";
pub const EVENT_LOG_STRUCTURED: &str = "log_structured";
pub const EVENT_RUNTIME_STATE_CHANGED: &str = "runtime_state_changed";
pub const DNS_WATCHDOG_ROLLBACK_CODE: &str = "DNS_WATCHDOG_TRANSACTION_ROLLBACK_COMPLETED";

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeSnapshot {
    pub state_revision: u64,
    pub engine_status: crate::engine::EngineStatus,
    pub active_preset_id: String,
    pub bypass_mode: String,
    pub whitelist_domains: Vec<String>,
    pub blacklist_domains: Vec<String>,
    pub dns_protocol: String,
    pub dns_ad_block: bool,
    pub dns_cache: bool,
    pub proxy_socks5: String,
    pub kill_switch: bool,
    pub watchdog: bool,
    pub dns_forwarder_enabled: bool,
    pub health_check_targets: Vec<String>,
    pub selected_dns_id: String,
    pub dns_custom_primary: String,
    pub dns_custom_secondary: String,
}

impl RuntimeSnapshot {
    pub fn from_settings(
        state_revision: u64,
        engine_status: crate::engine::EngineStatus,
        settings: &crate::settings::RuntimeSettings,
    ) -> Self {
        Self {
            state_revision,
            engine_status,
            active_preset_id: settings.active_preset_id.clone(),
            bypass_mode: settings.bypass_mode.clone(),
            whitelist_domains: settings.whitelist_domains.clone(),
            blacklist_domains: settings.blacklist_domains.clone(),
            dns_protocol: settings.dns_protocol.clone(),
            dns_ad_block: settings.dns_ad_block,
            dns_cache: settings.dns_cache,
            proxy_socks5: settings.proxy_socks5.clone(),
            kill_switch: settings.kill_switch,
            watchdog: settings.watchdog,
            dns_forwarder_enabled: settings.dns_forwarder_enabled,
            health_check_targets: settings.health_check_targets.clone(),
            selected_dns_id: settings.selected_dns_id.clone(),
            dns_custom_primary: settings.dns_custom_primary.clone(),
            dns_custom_secondary: settings.dns_custom_secondary.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LogCategory {
    Engine,
    Dns,
    Pattern,
    Security,
    System,
    Adblock,
    Update,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StructuredLogCode {
    EngineStarted,
    EngineStopped,
    EngineAlreadyRunning,
    EngineStartFailedKillSwitchRollback,
    EngineStopKillSwitchCleanupFailed,
    DnsAutoGuardApplied,
    DnsAutoGuardFailed,
    DnsForwarderVerified,
    DnsForwarderStopped,
    DnsForwarderAlreadyActive,
    DnsForwarderRestarted,
    DnsForwarderStartedForKillSwitch,
    DnsStartupRecoveryRestored,
    DnsWatchdogEnabled,
    DnsWatchdogDisabled,
    DnsWatchdogProbeFailed,
    DnsWatchdogRollbackTriggered,
    DnsWatchdogRollbackCompleted,
    DnsCacheEnabled,
    DnsCacheDisabled,
    DnsSocks5hVerified,
    DnsKillSwitchApplied,
    DnsKillSwitchCleanupCompleted,
    PatternVerifiedAll,
    PatternVerifiedWhitelist,
    PatternVerifiedBlacklist,
    PatternSaved,
    PatternRestartingEngine,
    SettingsBackupRecovered,
    NetworkChanged,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StructuredLogEvent {
    pub code: StructuredLogCode,
    pub category: LogCategory,
    pub level: LogLevel,
    pub timestamp_ms: u64,
    pub params: BTreeMap<String, String>,
}

impl StructuredLogEvent {
    pub fn new(
        code: StructuredLogCode,
        category: LogCategory,
        level: LogLevel,
        params: BTreeMap<String, String>,
    ) -> Self {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        Self {
            code,
            category,
            level,
            timestamp_ms,
            params,
        }
    }
}

pub fn emit_structured_log(app: &tauri::AppHandle, event: StructuredLogEvent) {
    crate::logging::record_structured_log(event.clone());
    let _ = app.emit(EVENT_LOG_STRUCTURED, event);
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IpcError {
    pub code: &'static str,
    pub message: String,
    pub operation: &'static str,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_revision: Option<u64>,
}

impl IpcError {
    pub fn validation(
        operation: &'static str,
        code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            operation,
            retryable: false,
            config_revision: None,
        }
    }

    pub fn runtime(
        operation: &'static str,
        code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            operation,
            retryable: true,
            config_revision: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_error_serializes_as_stable_ipc_contract() {
        let error = IpcError::validation(
            "sync_bypass_config",
            "WHITELIST_EMPTY",
            "Whitelist requires a domain.",
        );

        assert_eq!(
            serde_json::to_value(error).expect("serialize IPC error"),
            serde_json::json!({
                "code": "WHITELIST_EMPTY",
                "message": "Whitelist requires a domain.",
                "operation": "sync_bypass_config",
                "retryable": false
            })
        );
    }

    #[test]
    fn structured_log_event_serializes_with_stable_codes_and_params() {
        let mut params = BTreeMap::new();
        params.insert("preset".into(), "default".into());
        params.insert("pid".into(), "4242".into());

        let event = StructuredLogEvent::new(
            StructuredLogCode::EngineStarted,
            LogCategory::Engine,
            LogLevel::Info,
            params,
        );
        let json = serde_json::to_value(&event).expect("serialize structured log");
        assert_eq!(json["code"], "ENGINE_STARTED");
        assert_eq!(json["category"], "ENGINE");
        assert_eq!(json["level"], "info");
        assert_eq!(json["params"]["preset"], "default");
        assert_eq!(json["params"]["pid"], "4242");
        assert!(json["timestampMs"].is_number());
    }
}
