use crate::dns::{
    builtin_providers, get_active_adapters, ApplyDnsResult, DnsProvider, DoHEndpoint,
    NetworkAdapter, DEFAULT_HEALTH_CHECK_TARGET, DOH_FORWARDER_DEFAULT_PORT,
};
use crate::ipc::IpcError;
use crate::AppState;
use tauri::{AppHandle, Emitter, State};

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
    let _ = app.emit(crate::ipc::EVENT_DNS_STATUS_CHANGED, ());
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
    let _ = app.emit("dns_status_changed", ());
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

pub(crate) fn socks_candidate_from_str(
    raw: &str,
) -> Result<Option<crate::dns::DnsSocksCandidate>, String> {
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

pub(crate) fn current_dns_provider_name(app: &AppHandle, state: &AppState) -> String {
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

#[derive(Debug)]
pub(crate) enum ReconcileKillSwitchError {
    InvalidSocks5(String),
    TransactionFailed(String),
}

impl std::fmt::Display for ReconcileKillSwitchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSocks5(msg) | Self::TransactionFailed(msg) => f.write_str(msg),
        }
    }
}

pub(crate) async fn reconcile_running_forwarder_kill_switch(
    app: &AppHandle,
    state: &AppState,
    target_kill_switch: bool,
) -> Result<bool, ReconcileKillSwitchError> {
    let dns_settings = crate::dns::forwarder::read_dns_settings(app);
    let provider = current_dns_provider_name(app, state);
    let socks5 = socks_candidate_from_str(&dns_settings.socks5_proxy)
        .map_err(ReconcileKillSwitchError::InvalidSocks5)?;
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
        kill_switch: target_kill_switch,
        health_check_targets: dns_settings.health_check_targets.clone(),
    };
    let outcome = state
        .dns_transaction_manager
        .apply_candidate(candidate, app, state)
        .await
        .map_err(ReconcileKillSwitchError::TransactionFailed)?;

    let (active_protocol, active_targets) = state
        .dns_transaction_manager
        .runtime_state()
        .lock()
        .ok()
        .and_then(|s| {
            s.applied().map(|a| {
                (
                    a.verified.protocol.as_str().to_string(),
                    a.verified.health_check_targets.clone(),
                )
            })
        })
        .unwrap_or_else(|| {
            (
                dns_settings.protocol.clone(),
                dns_settings.health_check_targets.clone(),
            )
        });

    if let Ok(mut guard) = state.forwarder.lock() {
        if let Some(handle) = guard.as_mut() {
            let target = active_targets
                .first()
                .cloned()
                .unwrap_or_else(|| DEFAULT_HEALTH_CHECK_TARGET.to_string());
            handle.set_watchdog(
                prev_watchdog,
                state.http_client.clone(),
                active_protocol,
                target,
                app.clone(),
            );
        }
    }

    if outcome.stage == crate::dns::DnsApplyStage::RolledBack
        || outcome.stage == crate::dns::DnsApplyStage::Superseded
        || outcome.kill_switch_applied != target_kill_switch
    {
        let _ = app.emit(crate::ipc::EVENT_DNS_STATUS_CHANGED, ());
        return Err(ReconcileKillSwitchError::TransactionFailed(format!(
            "DNS Kill Switch update did not reach target state (stage={:?}, applied={}, expected={}).",
            outcome.stage, outcome.kill_switch_applied, target_kill_switch
        )));
    }

    let _ = app.emit(crate::ipc::EVENT_DNS_STATUS_CHANGED, ());
    Ok(prev_watchdog)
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
        let effective_watchdog =
            prev_watchdog.unwrap_or_else(|| state.coordinator.current_settings().watchdog);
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

    if emit_event.unwrap_or(true) {
        if let Err(error) = app.emit("dns_config_synced", result.clone()) {
            tracing::warn!(
                "DNS settings were applied, but the cross-window notification failed: {error}"
            );
        }
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
