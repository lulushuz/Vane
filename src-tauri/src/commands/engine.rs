use crate::dns::{is_using_trusted_dns, DoHEndpoint};
use crate::engine::{EngineError, EngineStatus};
use crate::ipc::IpcError;
use crate::AppState;
use tauri::{AppHandle, Emitter, State};

use super::dns::{reconcile_running_forwarder_kill_switch, start_dns_forwarder_runtime};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EngineStartDnsAction {
    None,
    StartForwarder,
    ReconcileKillSwitchOnRunningForwarder,
}

pub(crate) fn plan_engine_start_dns_action(
    forwarder_active: bool,
    trusted_plain_dns: bool,
    kill_switch_desired: bool,
    kill_switch_applied: bool,
) -> EngineStartDnsAction {
    if !forwarder_active {
        if !trusted_plain_dns || kill_switch_desired {
            EngineStartDnsAction::StartForwarder
        } else {
            EngineStartDnsAction::None
        }
    } else if kill_switch_desired != kill_switch_applied {
        EngineStartDnsAction::ReconcileKillSwitchOnRunningForwarder
    } else {
        EngineStartDnsAction::None
    }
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
pub fn get_runtime_snapshot(state: State<'_, AppState>) -> crate::ipc::RuntimeSnapshot {
    state
        .coordinator
        .snapshot(state.engine_manager.current_status())
}

#[tauri::command]
pub async fn set_active_preset(
    preset_id: String,
    state: State<'_, AppState>,
) -> Result<crate::ipc::RuntimeSnapshot, IpcError> {
    state.coordinator.set_active_preset(preset_id).await
}

#[tauri::command]
pub async fn set_dns_provider_selection(
    selected_dns_id: String,
    custom_primary: String,
    custom_secondary: String,
    state: State<'_, AppState>,
) -> Result<crate::ipc::RuntimeSnapshot, IpcError> {
    state
        .coordinator
        .set_dns_provider_selection(selected_dns_id, custom_primary, custom_secondary)
        .await
}

#[tauri::command]
pub fn get_advanced_capabilities() -> crate::config::validator::AdvancedCapabilities {
    crate::config::validator::AdvancedCapabilities::for_current_platform()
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
    let mut reconciled_ks_prev: Option<bool> = None;
    let kill_switch_desired = state.coordinator.current_settings().kill_switch;
    {
        let runtime = state.coordinator.current_settings();
        let forwarder_active = state
            .forwarder
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false);
        let kill_switch_applied = state
            .dns_transaction_manager
            .runtime_state()
            .lock()
            .ok()
            .and_then(|s| s.applied().map(|a| a.verified.kill_switch))
            .unwrap_or(false);
        let trusted_plain_dns = if forwarder_active {
            true
        } else {
            tokio::task::spawn_blocking(is_using_trusted_dns)
                .await
                .unwrap_or(false)
        };
        match plan_engine_start_dns_action(
            forwarder_active,
            trusted_plain_dns,
            kill_switch_desired,
            kill_switch_applied,
        ) {
            EngineStartDnsAction::StartForwarder => {
                crate::engine::manager::set_kill_switch_enabled(kill_switch_desired);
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
                        params.insert("error".into(), e.clone());
                        crate::ipc::emit_structured_log(
                            app,
                            crate::ipc::StructuredLogEvent::new(
                                crate::ipc::StructuredLogCode::DnsAutoGuardFailed,
                                crate::ipc::LogCategory::Dns,
                                crate::ipc::LogLevel::Warn,
                                params,
                            ),
                        );
                        if kill_switch_desired {
                            return Err(EngineError::ConfigParseError(format!(
                                "DNS Kill Switch requires the encrypted local DNS forwarder to be running: {e}"
                            )));
                        }
                    }
                }
            }
            EngineStartDnsAction::ReconcileKillSwitchOnRunningForwarder => {
                crate::engine::manager::set_kill_switch_enabled(kill_switch_desired);
                match reconcile_running_forwarder_kill_switch(app, state, kill_switch_desired).await
                {
                    Ok(_) => {
                        reconciled_ks_prev = Some(kill_switch_applied);
                    }
                    Err(err) => {
                        crate::engine::manager::set_kill_switch_enabled(kill_switch_applied);
                        let msg = err.to_string();
                        let mut params = std::collections::BTreeMap::new();
                        params.insert("error".into(), msg.clone());
                        crate::ipc::emit_structured_log(
                            app,
                            crate::ipc::StructuredLogEvent::new(
                                crate::ipc::StructuredLogCode::DnsAutoGuardFailed,
                                crate::ipc::LogCategory::Dns,
                                crate::ipc::LogLevel::Warn,
                                params,
                            ),
                        );
                        if kill_switch_desired {
                            return Err(EngineError::ConfigParseError(format!(
                                "DNS Kill Switch could not be applied on the running DNS forwarder: {msg}"
                            )));
                        }
                    }
                }
            }
            EngineStartDnsAction::None => {}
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
                // Restore the user's desired Kill Switch preference; applied firewall state is still None.
                crate::engine::manager::set_kill_switch_enabled(kill_switch_desired);
                let _ = app.emit(crate::ipc::EVENT_DNS_STATUS_CHANGED, ());
            } else if let Some(prev_ks) = reconciled_ks_prev {
                tracing::warn!(
                    "Engine start failed after reconciling DNS Kill Switch; restoring previous Kill Switch state."
                );
                let _ = reconcile_running_forwarder_kill_switch(app, state, prev_ks).await;
                crate::engine::manager::set_kill_switch_enabled(prev_ks);
            }
            return Err(e);
        }
    }

    let status = state.engine_manager.current_status();

    let _ = app.emit("dns_status_changed", ());

    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_engine_start_dns_action_exhaustive_16_state_matrix() {
        for forwarder_active in [false, true] {
            for trusted_plain_dns in [false, true] {
                for kill_switch_desired in [false, true] {
                    for kill_switch_applied in [false, true] {
                        let actual = plan_engine_start_dns_action(
                            forwarder_active,
                            trusted_plain_dns,
                            kill_switch_desired,
                            kill_switch_applied,
                        );
                        let expected = if !forwarder_active {
                            if !trusted_plain_dns || kill_switch_desired {
                                EngineStartDnsAction::StartForwarder
                            } else {
                                EngineStartDnsAction::None
                            }
                        } else if kill_switch_desired != kill_switch_applied {
                            EngineStartDnsAction::ReconcileKillSwitchOnRunningForwarder
                        } else {
                            EngineStartDnsAction::None
                        };
                        assert_eq!(
                            actual, expected,
                            "state=(forwarder={forwarder_active}, trusted={trusted_plain_dns}, ks_desired={kill_switch_desired}, ks_applied={kill_switch_applied})"
                        );
                    }
                }
            }
        }
    }
}
