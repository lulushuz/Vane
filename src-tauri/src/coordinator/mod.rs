use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::{mpsc, oneshot};

use crate::commands::{
    BypassApplyStage, BypassConfigStatus, BypassSyncRequest, DnsConfigStatus, DnsSyncRequest,
    ForwarderStatus,
};
use crate::dns::{ApplyDnsResult, DnsApplyStage, DoHEndpoint};
use crate::engine::{EngineError, EngineStatus};
use crate::ipc::{IpcError, RuntimeSnapshot, EVENT_RUNTIME_STATE_CHANGED};
use crate::settings::RuntimeSettings;

const COORDINATOR_QUEUE_CAPACITY: usize = 64;

enum CoordinatorCommand {
    StartEngine {
        preset_id: String,
        reply: oneshot::Sender<Result<EngineStatus, EngineError>>,
    },
    StopEngine {
        reply: oneshot::Sender<Result<(), EngineError>>,
    },
    ApplyBypass {
        request: BypassSyncRequest,
        reply: oneshot::Sender<Result<BypassConfigStatus, IpcError>>,
    },
    ApplyDns {
        request: DnsSyncRequest,
        reply: oneshot::Sender<Result<DnsConfigStatus, IpcError>>,
    },
    ApplyPlainDns {
        primary: String,
        secondary: String,
        reply: oneshot::Sender<Result<ApplyDnsResult, String>>,
    },
    StartForwarder {
        watchdog: bool,
        endpoint: Option<DoHEndpoint>,
        reply: oneshot::Sender<Result<ForwarderStatus, String>>,
    },
    StopForwarder {
        reply: oneshot::Sender<Result<(), String>>,
    },
    SetWatchdog {
        enabled: bool,
        reply: oneshot::Sender<Result<ForwarderStatus, String>>,
    },
    SetActivePreset {
        preset_id: String,
        reply: oneshot::Sender<Result<RuntimeSnapshot, IpcError>>,
    },
    SetDnsProviderSelection {
        selected_dns_id: String,
        custom_primary: String,
        custom_secondary: String,
        reply: oneshot::Sender<Result<RuntimeSnapshot, IpcError>>,
    },
    WatchdogRollback {
        reply: oneshot::Sender<bool>,
    },
    HandleEngineCrash {
        crashed_pid: u32,
        generation: u64,
    },
    ExecuteCrashRestart {
        token: u64,
        attempt: u32,
        max_attempts: u32,
    },
    Autostart {
        reply: oneshot::Sender<()>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

pub struct RuntimeCoordinator {
    tx: mpsc::Sender<CoordinatorCommand>,
    rx: Mutex<Option<mpsc::Receiver<CoordinatorCommand>>>,
    runtime_settings: Mutex<RuntimeSettings>,
    state_revision: AtomicU64,
}

impl Default for RuntimeCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeCoordinator {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel(COORDINATOR_QUEUE_CAPACITY);
        Self {
            tx,
            rx: Mutex::new(Some(rx)),
            runtime_settings: Mutex::new(RuntimeSettings::default()),
            state_revision: AtomicU64::new(1),
        }
    }

    pub fn hydrate_settings(&self, settings: RuntimeSettings) {
        if let Ok(mut guard) = self.runtime_settings.lock() {
            *guard = settings;
        }
    }

    pub fn current_settings(&self) -> RuntimeSettings {
        self.runtime_settings
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn snapshot(&self, engine_status: EngineStatus) -> RuntimeSnapshot {
        let settings = self.current_settings();
        let revision = self.state_revision.load(Ordering::SeqCst);
        RuntimeSnapshot::from_settings(revision, engine_status, &settings)
    }

    pub(crate) fn publish_snapshot(
        &self,
        app: &AppHandle,
        state: &crate::AppState,
        mutate: impl FnOnce(&mut RuntimeSettings),
        persist: bool,
    ) -> RuntimeSnapshot {
        let updated = {
            let mut guard = self
                .runtime_settings
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            mutate(&mut guard);
            guard.clone()
        };
        if persist {
            if let Err(err) = crate::settings::write_runtime_settings(app, &updated) {
                tracing::warn!("Could not persist authoritative RuntimeSettings: {err}");
            }
        }
        let revision = self.state_revision.fetch_add(1, Ordering::SeqCst) + 1;
        let snapshot = RuntimeSnapshot::from_settings(
            revision,
            state.engine_manager.current_status(),
            &updated,
        );
        let _ = app.emit(EVENT_RUNTIME_STATE_CHANGED, &snapshot);
        snapshot
    }

    pub fn spawn_loop(&self, app: AppHandle) {
        let maybe_rx = self.rx.lock().ok().and_then(|mut guard| guard.take());
        let Some(mut rx) = maybe_rx else {
            return;
        };
        tauri::async_runtime::spawn(async move {
            tracing::info!("RuntimeCoordinator actor loop started.");
            let mut crash_tracker = crate::engine::recovery::CrashRestartTracker::new();
            let mut user_desired_running = false;
            let mut active_engine_generation = 0u64;
            let mut recovery_token = 0u64;
            let mut recovery_cancel: Option<oneshot::Sender<()>> = None;

            let cancel_pending_recovery =
                |token: &mut u64, cancel: &mut Option<oneshot::Sender<()>>| {
                    *token = token.wrapping_add(1);
                    if let Some(tx) = cancel.take() {
                        let _ = tx.send(());
                    }
                };

            let schedule_restart = |attempt: u32,
                                    max_attempts: u32,
                                    delay: std::time::Duration,
                                    crashed_pid: Option<u32>,
                                    token: &mut u64,
                                    cancel: &mut Option<oneshot::Sender<()>>,
                                    app: &AppHandle,
                                    state: &crate::AppState| {
                cancel_pending_recovery(token, cancel);
                let scheduled_token = *token;
                let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
                *cancel = Some(cancel_tx);
                state.engine_manager.set_recovering_status(
                    attempt,
                    max_attempts,
                    delay.as_secs(),
                    app,
                );
                state
                    .coordinator
                    .publish_snapshot(app, state, |_| {}, false);
                let mut params = std::collections::BTreeMap::new();
                if let Some(pid) = crashed_pid {
                    params.insert("pid".into(), pid.to_string());
                }
                params.insert("attempt".into(), attempt.to_string());
                params.insert("maxAttempts".into(), max_attempts.to_string());
                params.insert("delaySecs".into(), delay.as_secs().to_string());
                crate::ipc::emit_structured_log(
                    app,
                    crate::ipc::StructuredLogEvent::new(
                        crate::ipc::StructuredLogCode::EngineCrashRestartScheduled,
                        crate::ipc::LogCategory::Engine,
                        crate::ipc::LogLevel::Warn,
                        params,
                    ),
                );
                let tx = state.coordinator.tx.clone();
                tauri::async_runtime::spawn(async move {
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {
                            let _ = tx.send(CoordinatorCommand::ExecuteCrashRestart {
                                token: scheduled_token,
                                attempt,
                                max_attempts,
                            }).await;
                        }
                        _ = &mut cancel_rx => {}
                    }
                });
            };

            while let Some(cmd) = rx.recv().await {
                let Some(state) = app.try_state::<crate::AppState>() else {
                    tracing::error!("RuntimeCoordinator received command before AppState existed.");
                    continue;
                };
                match cmd {
                    CoordinatorCommand::StartEngine { preset_id, reply } => {
                        cancel_pending_recovery(&mut recovery_token, &mut recovery_cancel);
                        crash_tracker.reset();
                        let res = crate::commands::start_engine_with_dns_guard_inner(
                            preset_id.clone(),
                            &app,
                            state.inner(),
                        )
                        .await;
                        let live_forwarder =
                            state.forwarder.lock().map(|g| g.is_some()).unwrap_or(false);
                        let live_ks = crate::engine::manager::kill_switch_enabled();
                        match &res {
                            Ok(_) => {
                                user_desired_running = true;
                                active_engine_generation =
                                    state.engine_manager.current_generation();
                                crash_tracker.mark_ready(std::time::Instant::now());
                                state.coordinator.publish_snapshot(
                                    &app,
                                    state.inner(),
                                    |s| {
                                        s.active_preset_id = preset_id;
                                        s.dns_forwarder_enabled = live_forwarder;
                                        s.kill_switch = live_ks;
                                    },
                                    true,
                                );
                            }
                            Err(ref err) => {
                                user_desired_running = false;
                                if !matches!(err, EngineError::NotRunning)
                                    && !matches!(
                                        state.engine_manager.current_status(),
                                        EngineStatus::Error { .. }
                                    )
                                {
                                    state.engine_manager.set_error_status(
                                        err.to_string(),
                                        Some(err.code().into()),
                                        &app,
                                    );
                                }
                                // Do not persist transient rollback state over saved kill_switch/forwarder prefs.
                                state.coordinator.publish_snapshot(
                                    &app,
                                    state.inner(),
                                    |s| {
                                        s.dns_forwarder_enabled = live_forwarder;
                                    },
                                    false,
                                );
                            }
                        }
                        let _ = reply.send(res);
                    }
                    CoordinatorCommand::StopEngine { reply } => {
                        cancel_pending_recovery(&mut recovery_token, &mut recovery_cancel);
                        user_desired_running = false;
                        crash_tracker.reset();
                        let res = state.engine_manager.stop(&app).await;
                        state
                            .coordinator
                            .publish_snapshot(&app, state.inner(), |_| {}, false);
                        let _ = reply.send(res);
                    }
                    CoordinatorCommand::ApplyBypass { request, reply } => {
                        let req_ks = request.kill_switch;
                        let res =
                            crate::commands::sync_bypass_config_inner(request, &app, state.inner())
                                .await;
                        if let Ok(ref status) = res {
                            if status.stage != BypassApplyStage::Superseded && !status.superseded {
                                if status.engine_running {
                                    active_engine_generation =
                                        state.engine_manager.current_generation();
                                    crash_tracker.mark_ready(std::time::Instant::now());
                                }
                                let live_forwarder =
                                    state.forwarder.lock().map(|g| g.is_some()).unwrap_or(false);
                                let next_ks = if status.stage == BypassApplyStage::RolledBack {
                                    crate::engine::manager::kill_switch_enabled()
                                } else {
                                    req_ks
                                };
                                state.coordinator.publish_snapshot(
                                    &app,
                                    state.inner(),
                                    |s| {
                                        s.bypass_mode = status.mode.clone();
                                        s.whitelist_domains = status.whitelist_domains.clone();
                                        s.blacklist_domains = status.blacklist_domains.clone();
                                        s.kill_switch = next_ks;
                                        s.active_preset_id = status.active_preset_id.clone();
                                        s.dns_forwarder_enabled = live_forwarder;
                                    },
                                    true,
                                );
                            }
                        }
                        let _ = reply.send(res);
                    }
                    CoordinatorCommand::ApplyDns { request, reply } => {
                        let req_ks = request.kill_switch;
                        let req_targets = request.health_check_targets.clone();
                        let res =
                            crate::commands::sync_dns_settings_inner(request, &app, state.inner())
                                .await;
                        if let Ok(ref status) = res {
                            if status.stage != DnsApplyStage::Superseded && !status.superseded {
                                let live_ks = crate::engine::manager::kill_switch_enabled();
                                let rolled_back = status.stage == DnsApplyStage::RolledBack;
                                state.coordinator.publish_snapshot(
                                    &app,
                                    state.inner(),
                                    |s| {
                                        s.dns_protocol = status.protocol.clone();
                                        s.dns_ad_block = status.adblock;
                                        s.dns_cache = status.cache;
                                        s.proxy_socks5 = status.socks5_proxy.clone();
                                        s.dns_forwarder_enabled = status.forwarder_active;
                                        if rolled_back {
                                            s.kill_switch = live_ks;
                                        } else {
                                            if let Some(ks) = req_ks {
                                                s.kill_switch = ks;
                                            }
                                            if !req_targets.is_empty() {
                                                s.health_check_targets = req_targets;
                                            }
                                        }
                                    },
                                    true,
                                );
                            }
                        }
                        let _ = reply.send(res);
                    }
                    CoordinatorCommand::ApplyPlainDns {
                        primary,
                        secondary,
                        reply,
                    } => {
                        let res = crate::commands::apply_dns_settings_inner(
                            primary,
                            secondary,
                            &app,
                            state.inner(),
                        )
                        .await;
                        let _ = reply.send(res);
                    }
                    CoordinatorCommand::StartForwarder {
                        watchdog,
                        endpoint,
                        reply,
                    } => {
                        let resolved_endpoint = endpoint.unwrap_or_else(|| {
                            if state.coordinator.current_settings().selected_dns_id == "google" {
                                DoHEndpoint::Google
                            } else {
                                DoHEndpoint::Cloudflare
                            }
                        });
                        let res = crate::commands::start_dns_forwarder_runtime(
                            &app,
                            state.inner(),
                            watchdog,
                            resolved_endpoint,
                        )
                        .await;
                        if res.is_ok() {
                            state.coordinator.publish_snapshot(
                                &app,
                                state.inner(),
                                |s| {
                                    s.dns_forwarder_enabled = true;
                                    s.watchdog = watchdog;
                                },
                                true,
                            );
                        }
                        let _ = reply.send(res);
                    }
                    CoordinatorCommand::StopForwarder { reply } => {
                        let res =
                            crate::commands::stop_doh_forwarder_inner(&app, state.inner()).await;
                        if res.is_ok() {
                            state.coordinator.publish_snapshot(
                                &app,
                                state.inner(),
                                |s| {
                                    s.dns_forwarder_enabled = false;
                                    s.kill_switch = false;
                                },
                                true,
                            );
                        }
                        let _ = reply.send(res);
                    }
                    CoordinatorCommand::SetWatchdog { enabled, reply } => {
                        let res =
                            crate::commands::set_dns_watchdog_inner(enabled, &app, state.inner())
                                .await;
                        if res.is_ok() {
                            state.coordinator.publish_snapshot(
                                &app,
                                state.inner(),
                                |s| {
                                    s.watchdog = enabled;
                                },
                                true,
                            );
                        }
                        let _ = reply.send(res);
                    }
                    CoordinatorCommand::SetActivePreset { preset_id, reply } => {
                        let exists = state
                            .config_loader
                            .lock()
                            .map(|loader| loader.find_preset(&preset_id).is_some())
                            .unwrap_or(false);
                        let res = if !exists {
                            Err(IpcError::validation(
                                "set_active_preset",
                                "PRESET_NOT_FOUND",
                                format!("Preset '{preset_id}' was not found."),
                            ))
                        } else {
                            Ok(state.coordinator.publish_snapshot(
                                &app,
                                state.inner(),
                                |s| {
                                    s.active_preset_id = preset_id;
                                },
                                true,
                            ))
                        };
                        let _ = reply.send(res);
                    }
                    CoordinatorCommand::SetDnsProviderSelection {
                        selected_dns_id,
                        custom_primary,
                        custom_secondary,
                        reply,
                    } => {
                        let snap = state.coordinator.publish_snapshot(
                            &app,
                            state.inner(),
                            |s| {
                                s.selected_dns_id = selected_dns_id;
                                s.dns_custom_primary = custom_primary;
                                s.dns_custom_secondary = custom_secondary;
                            },
                            true,
                        );
                        let _ = reply.send(Ok(snap));
                    }
                    CoordinatorCommand::WatchdogRollback { reply } => {
                        let disabled = disabled_dns_candidate();
                        let ok = state
                            .dns_transaction_manager
                            .apply_candidate(disabled, &app, state.inner())
                            .await
                            .is_ok();
                        if ok {
                            state.coordinator.publish_snapshot(
                                &app,
                                state.inner(),
                                |s| {
                                    s.kill_switch = false;
                                    s.dns_forwarder_enabled = false;
                                },
                                true,
                            );
                        }
                        let _ = reply.send(ok);
                    }
                    CoordinatorCommand::HandleEngineCrash {
                        crashed_pid,
                        generation,
                    } => {
                        if !user_desired_running || generation != active_engine_generation {
                            tracing::debug!(
                                crashed_pid,
                                generation,
                                active_engine_generation,
                                user_desired_running,
                                "Ignoring stale or user-stopped engine crash notification."
                            );
                            continue;
                        }
                        match crash_tracker.record_crash(std::time::Instant::now()) {
                            crate::engine::recovery::CrashRecoveryDecision::Restart {
                                attempt,
                                max_attempts,
                                delay,
                            } => {
                                schedule_restart(
                                    attempt,
                                    max_attempts,
                                    delay,
                                    Some(crashed_pid),
                                    &mut recovery_token,
                                    &mut recovery_cancel,
                                    &app,
                                    state.inner(),
                                );
                            }
                            crate::engine::recovery::CrashRecoveryDecision::Exhausted {
                                max_attempts,
                            } => {
                                user_desired_running = false;
                                state.engine_manager.set_crash_exhausted_status(
                                    format!(
                                        "Engine exited unexpectedly and reached the auto-restart limit ({max_attempts} attempts)."
                                    ),
                                    &app,
                                );
                                state.coordinator.publish_snapshot(
                                    &app,
                                    state.inner(),
                                    |_| {},
                                    false,
                                );
                                let mut params = std::collections::BTreeMap::new();
                                params.insert("maxAttempts".into(), max_attempts.to_string());
                                crate::ipc::emit_structured_log(
                                    &app,
                                    crate::ipc::StructuredLogEvent::new(
                                        crate::ipc::StructuredLogCode::EngineCrashRestartExhausted,
                                        crate::ipc::LogCategory::Engine,
                                        crate::ipc::LogLevel::Error,
                                        params,
                                    ),
                                );
                            }
                        }
                    }
                    CoordinatorCommand::ExecuteCrashRestart {
                        token,
                        attempt,
                        max_attempts,
                    } => {
                        if token != recovery_token || !user_desired_running {
                            continue;
                        }
                        recovery_cancel = None;
                        let preset_id = state.coordinator.current_settings().active_preset_id;
                        match crate::commands::start_engine_with_dns_guard_inner(
                            preset_id.clone(),
                            &app,
                            state.inner(),
                        )
                        .await
                        {
                            Ok(_) => {
                                active_engine_generation =
                                    state.engine_manager.current_generation();
                                crash_tracker.mark_ready(std::time::Instant::now());
                                let live_forwarder =
                                    state.forwarder.lock().map(|g| g.is_some()).unwrap_or(false);
                                let live_ks = crate::engine::manager::kill_switch_enabled();
                                let prev = state.coordinator.current_settings();
                                let changed = prev.dns_forwarder_enabled != live_forwarder
                                    || prev.kill_switch != live_ks;
                                state.coordinator.publish_snapshot(
                                    &app,
                                    state.inner(),
                                    |s| {
                                        s.dns_forwarder_enabled = live_forwarder;
                                        s.kill_switch = live_ks;
                                    },
                                    changed,
                                );
                                let mut params = std::collections::BTreeMap::new();
                                params.insert("preset".into(), preset_id);
                                params.insert("attempt".into(), attempt.to_string());
                                params.insert("maxAttempts".into(), max_attempts.to_string());
                                crate::ipc::emit_structured_log(
                                    &app,
                                    crate::ipc::StructuredLogEvent::new(
                                        crate::ipc::StructuredLogCode::EngineCrashRecovered,
                                        crate::ipc::LogCategory::Engine,
                                        crate::ipc::LogLevel::Info,
                                        params,
                                    ),
                                );
                            }
                            Err(err) => {
                                match crash_tracker.record_crash(std::time::Instant::now()) {
                                    crate::engine::recovery::CrashRecoveryDecision::Restart {
                                        attempt: next_attempt,
                                        max_attempts: next_max,
                                        delay,
                                    } => {
                                        schedule_restart(
                                            next_attempt,
                                            next_max,
                                            delay,
                                            None,
                                            &mut recovery_token,
                                            &mut recovery_cancel,
                                            &app,
                                            state.inner(),
                                        );
                                    }
                                    crate::engine::recovery::CrashRecoveryDecision::Exhausted {
                                        max_attempts: exhausted_max,
                                    } => {
                                        user_desired_running = false;
                                        state.engine_manager.set_crash_exhausted_status(
                                            format!(
                                                "Engine auto-restart failed after {exhausted_max} attempts: {err}"
                                            ),
                                            &app,
                                        );
                                        let live_forwarder = state
                                            .forwarder
                                            .lock()
                                            .map(|g| g.is_some())
                                            .unwrap_or(false);
                                        let live_ks = crate::engine::manager::kill_switch_enabled();
                                        let prev = state.coordinator.current_settings();
                                        let changed = prev.dns_forwarder_enabled != live_forwarder
                                            || prev.kill_switch != live_ks;
                                        state.coordinator.publish_snapshot(
                                            &app,
                                            state.inner(),
                                            |s| {
                                                s.dns_forwarder_enabled = live_forwarder;
                                                s.kill_switch = live_ks;
                                            },
                                            changed,
                                        );
                                        let mut params = std::collections::BTreeMap::new();
                                        params.insert(
                                            "maxAttempts".into(),
                                            exhausted_max.to_string(),
                                        );
                                        crate::ipc::emit_structured_log(
                                            &app,
                                            crate::ipc::StructuredLogEvent::new(
                                                crate::ipc::StructuredLogCode::EngineCrashRestartExhausted,
                                                crate::ipc::LogCategory::Engine,
                                                crate::ipc::LogLevel::Error,
                                                params,
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    CoordinatorCommand::Autostart { reply } => {
                        cancel_pending_recovery(&mut recovery_token, &mut recovery_cancel);
                        crash_tracker.reset();
                        crate::autostart_engine_with_last_preset_inner(&app, state.inner()).await;
                        let started_ready = matches!(
                            state.engine_manager.current_status(),
                            EngineStatus::Ready { .. }
                        );
                        if started_ready {
                            user_desired_running = true;
                            active_engine_generation = state.engine_manager.current_generation();
                            crash_tracker.mark_ready(std::time::Instant::now());
                        }
                        let live_forwarder =
                            state.forwarder.lock().map(|g| g.is_some()).unwrap_or(false);
                        let live_ks = crate::engine::manager::kill_switch_enabled();
                        let prev = state.coordinator.current_settings();
                        let changed = started_ready
                            && (prev.dns_forwarder_enabled != live_forwarder
                                || prev.kill_switch != live_ks);
                        state.coordinator.publish_snapshot(
                            &app,
                            state.inner(),
                            |s| {
                                s.dns_forwarder_enabled = live_forwarder;
                                if started_ready {
                                    s.kill_switch = live_ks;
                                }
                            },
                            changed,
                        );
                        let _ = reply.send(());
                    }
                    CoordinatorCommand::Shutdown { reply } => {
                        cancel_pending_recovery(&mut recovery_token, &mut recovery_cancel);
                        user_desired_running = false;
                        crash_tracker.reset();
                        let _ = state.engine_manager.stop(&app).await;
                        let disabled = disabled_dns_candidate();
                        if let Err(err) = state
                            .dns_transaction_manager
                            .apply_candidate(disabled, &app, state.inner())
                            .await
                        {
                            tracing::error!(
                                "RuntimeCoordinator shutdown DNS cleanup failed: {err}"
                            );
                        }
                        state
                            .coordinator
                            .publish_snapshot(&app, state.inner(), |_| {}, false);
                        let _ = reply.send(());
                    }
                }
            }
            tracing::info!("RuntimeCoordinator actor loop stopped.");
        });
    }

    async fn call<T, F>(&self, make_cmd: F) -> Result<T, String>
    where
        F: FnOnce(oneshot::Sender<T>) -> CoordinatorCommand,
    {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(make_cmd(reply_tx))
            .await
            .map_err(|_| "RuntimeCoordinator is unavailable.".to_string())?;
        reply_rx
            .await
            .map_err(|_| "RuntimeCoordinator dropped reply channel.".to_string())
    }

    pub async fn start_engine(&self, preset_id: String) -> Result<EngineStatus, EngineError> {
        self.call(|reply| CoordinatorCommand::StartEngine { preset_id, reply })
            .await
            .map_err(EngineError::IoError)?
    }

    pub async fn stop_engine(&self) -> Result<(), EngineError> {
        self.call(|reply| CoordinatorCommand::StopEngine { reply })
            .await
            .map_err(EngineError::IoError)?
    }

    pub(crate) async fn apply_bypass(
        &self,
        request: BypassSyncRequest,
    ) -> Result<BypassConfigStatus, IpcError> {
        self.call(|reply| CoordinatorCommand::ApplyBypass { request, reply })
            .await
            .map_err(|msg| {
                IpcError::runtime("sync_bypass_config", "COORDINATOR_UNAVAILABLE", msg)
            })?
    }

    pub(crate) async fn apply_dns(
        &self,
        request: DnsSyncRequest,
    ) -> Result<DnsConfigStatus, IpcError> {
        self.call(|reply| CoordinatorCommand::ApplyDns { request, reply })
            .await
            .map_err(|msg| IpcError::runtime("sync_dns_settings", "COORDINATOR_UNAVAILABLE", msg))?
    }

    pub async fn apply_plain_dns(
        &self,
        primary: String,
        secondary: String,
    ) -> Result<ApplyDnsResult, String> {
        self.call(|reply| CoordinatorCommand::ApplyPlainDns {
            primary,
            secondary,
            reply,
        })
        .await?
    }

    pub async fn start_forwarder(
        &self,
        watchdog: bool,
        endpoint: Option<DoHEndpoint>,
    ) -> Result<ForwarderStatus, String> {
        self.call(|reply| CoordinatorCommand::StartForwarder {
            watchdog,
            endpoint,
            reply,
        })
        .await?
    }

    pub async fn stop_forwarder(&self) -> Result<(), String> {
        self.call(|reply| CoordinatorCommand::StopForwarder { reply })
            .await?
    }

    pub async fn set_watchdog(&self, enabled: bool) -> Result<ForwarderStatus, String> {
        self.call(|reply| CoordinatorCommand::SetWatchdog { enabled, reply })
            .await?
    }

    pub async fn set_active_preset(&self, preset_id: String) -> Result<RuntimeSnapshot, IpcError> {
        self.call(|reply| CoordinatorCommand::SetActivePreset { preset_id, reply })
            .await
            .map_err(|msg| IpcError::runtime("set_active_preset", "COORDINATOR_UNAVAILABLE", msg))?
    }

    pub async fn set_dns_provider_selection(
        &self,
        selected_dns_id: String,
        custom_primary: String,
        custom_secondary: String,
    ) -> Result<RuntimeSnapshot, IpcError> {
        self.call(|reply| CoordinatorCommand::SetDnsProviderSelection {
            selected_dns_id,
            custom_primary,
            custom_secondary,
            reply,
        })
        .await
        .map_err(|msg| {
            IpcError::runtime("set_dns_provider_selection", "COORDINATOR_UNAVAILABLE", msg)
        })?
    }

    pub fn notify_engine_crash(&self, crashed_pid: u32, generation: u64) {
        if let Err(err) = self.tx.try_send(CoordinatorCommand::HandleEngineCrash {
            crashed_pid,
            generation,
        }) {
            tracing::warn!(
                crashed_pid,
                generation,
                "Could not enqueue engine crash notification: {err}"
            );
        }
    }

    pub async fn watchdog_rollback(&self) -> bool {
        self.call(|reply| CoordinatorCommand::WatchdogRollback { reply })
            .await
            .unwrap_or(false)
    }

    pub async fn autostart(&self) {
        let _ = self
            .call(|reply| CoordinatorCommand::Autostart { reply })
            .await;
    }

    pub async fn shutdown(&self) {
        let _ = self
            .call(|reply| CoordinatorCommand::Shutdown { reply })
            .await;
    }
}

pub(crate) fn disabled_dns_candidate() -> crate::dns::DnsConfigCandidate {
    crate::dns::DnsConfigCandidate {
        enabled: false,
        protocol: "doh".into(),
        provider: Some("cloudflare".into()),
        adblock: false,
        cache_enabled: false,
        socks5: None,
        kill_switch: false,
        health_check_targets: Vec::new(),
    }
}
