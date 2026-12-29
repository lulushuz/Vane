use crate::dns::DoHEndpoint;
use crate::ipc::IpcError;
use crate::AppState;
use tauri::{AppHandle, Emitter, Manager, State};

use super::dns::{
    current_dns_provider_name, reconcile_running_forwarder_kill_switch,
    start_dns_forwarder_runtime, ReconcileKillSwitchError,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BypassKillSwitchSyncAction {
    None,
    StartForwarderWithKillSwitch,
    ReconcileRunningForwarder { target_kill_switch: bool },
}

pub(crate) fn plan_bypass_kill_switch_sync_action(
    engine_running: bool,
    forwarder_active: bool,
    kill_switch_desired: bool,
    kill_switch_applied: bool,
) -> BypassKillSwitchSyncAction {
    if forwarder_active {
        if kill_switch_applied != kill_switch_desired {
            BypassKillSwitchSyncAction::ReconcileRunningForwarder {
                target_kill_switch: kill_switch_desired,
            }
        } else {
            BypassKillSwitchSyncAction::None
        }
    } else if engine_running && kill_switch_desired {
        BypassKillSwitchSyncAction::StartForwarderWithKillSwitch
    } else {
        BypassKillSwitchSyncAction::None
    }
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
    let previous_ks = state.coordinator.current_settings().kill_switch;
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
            crate::engine::manager::set_kill_switch_enabled(previous_ks);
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

    let is_running = matches!(
        state.engine_manager.current_status(),
        crate::engine::EngineStatus::Ready { .. }
    );

    if is_running {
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
        if let BypassKillSwitchSyncAction::ReconcileRunningForwarder { target_kill_switch } =
            plan_bypass_kill_switch_sync_action(
                false,
                forwarder_active,
                kill_switch,
                active_ks_applied,
            )
        {
            if let Err(err) =
                reconcile_running_forwarder_kill_switch(app, state, target_kill_switch).await
            {
                restore_pre_restart_state();
                return match err {
                    ReconcileKillSwitchError::InvalidSocks5(error) => Err(IpcError::validation(
                        OPERATION,
                        "SOCKS5_PROXY_INVALID",
                        error,
                    )),
                    ReconcileKillSwitchError::TransactionFailed(error) => Err(IpcError::runtime(
                        OPERATION,
                        "DNS_KILL_SWITCH_UPDATE_FAILED",
                        error,
                    )),
                };
            }
        }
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
    let mut ks_toggled_on_running_forwarder: Option<bool> = None;
    match plan_bypass_kill_switch_sync_action(
        true,
        forwarder_active,
        kill_switch,
        active_ks_applied,
    ) {
        BypassKillSwitchSyncAction::StartForwarderWithKillSwitch => {
            let runtime = state.coordinator.current_settings();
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
        }
        BypassKillSwitchSyncAction::ReconcileRunningForwarder { target_kill_switch } => {
            if let Err(err) =
                reconcile_running_forwarder_kill_switch(app, state, target_kill_switch).await
            {
                restore_pre_restart_state();
                return match err {
                    ReconcileKillSwitchError::InvalidSocks5(error) => Err(IpcError::validation(
                        OPERATION,
                        "SOCKS5_PROXY_INVALID",
                        error,
                    )),
                    ReconcileKillSwitchError::TransactionFailed(error) => Err(IpcError::runtime(
                        OPERATION,
                        "DNS_KILL_SWITCH_UPDATE_FAILED",
                        error,
                    )),
                };
            }
            ks_toggled_on_running_forwarder = Some(active_ks_applied);
        }
        BypassKillSwitchSyncAction::None => {}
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
        } else if let Some(prev_ks) = ks_toggled_on_running_forwarder {
            let _ = reconcile_running_forwarder_kill_switch(app, state, prev_ks).await;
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
                crate::engine::manager::set_kill_switch_enabled(previous_ks);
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn plan_bypass_kill_switch_sync_action_exhaustive_16_state_matrix() {
        for engine_running in [false, true] {
            for forwarder_active in [false, true] {
                for kill_switch_desired in [false, true] {
                    for kill_switch_applied in [false, true] {
                        let actual = plan_bypass_kill_switch_sync_action(
                            engine_running,
                            forwarder_active,
                            kill_switch_desired,
                            kill_switch_applied,
                        );
                        let expected = if forwarder_active {
                            if kill_switch_applied != kill_switch_desired {
                                BypassKillSwitchSyncAction::ReconcileRunningForwarder {
                                    target_kill_switch: kill_switch_desired,
                                }
                            } else {
                                BypassKillSwitchSyncAction::None
                            }
                        } else if engine_running && kill_switch_desired {
                            BypassKillSwitchSyncAction::StartForwarderWithKillSwitch
                        } else {
                            BypassKillSwitchSyncAction::None
                        };
                        assert_eq!(
                            actual, expected,
                            "state=(engine={engine_running}, forwarder={forwarder_active}, ks_desired={kill_switch_desired}, ks_applied={kill_switch_applied})"
                        );
                    }
                }
            }
        }
    }
}
