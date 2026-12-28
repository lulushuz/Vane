use crate::dns::{is_using_trusted_dns, DoHEndpoint};
use crate::engine::{EngineError, EngineStatus};
use crate::ipc::IpcError;
use crate::AppState;
use tauri::{AppHandle, Emitter, State};

use super::dns::start_dns_forwarder_runtime;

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
            let runtime = state.coordinator.current_settings();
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
                let _ = app.emit(crate::ipc::EVENT_DNS_STATUS_CHANGED, ());
            }
            return Err(e);
        }
    }

    let status = state.engine_manager.current_status();

    let _ = app.emit("dns_status_changed", ());

    Ok(status)
}
