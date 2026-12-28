use std::sync::Mutex;
use tauri::{AppHandle, Manager};
use tokio::sync::{mpsc, oneshot};

use crate::commands::{
    BypassConfigStatus, BypassSyncRequest, DnsConfigStatus, DnsSyncRequest, ForwarderStatus,
};
use crate::dns::{ApplyDnsResult, DoHEndpoint};
use crate::engine::{EngineError, EngineStatus};
use crate::ipc::IpcError;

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
    WatchdogRollback {
        reply: oneshot::Sender<bool>,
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
        }
    }

    pub fn spawn_loop(&self, app: AppHandle) {
        let maybe_rx = self.rx.lock().ok().and_then(|mut guard| guard.take());
        let Some(mut rx) = maybe_rx else {
            return;
        };
        tauri::async_runtime::spawn(async move {
            tracing::info!("RuntimeCoordinator actor loop started.");
            while let Some(cmd) = rx.recv().await {
                let Some(state) = app.try_state::<crate::AppState>() else {
                    tracing::error!("RuntimeCoordinator received command before AppState existed.");
                    continue;
                };
                match cmd {
                    CoordinatorCommand::StartEngine { preset_id, reply } => {
                        let res = crate::commands::start_engine_with_dns_guard_inner(
                            preset_id,
                            &app,
                            state.inner(),
                        )
                        .await;
                        let _ = reply.send(res);
                    }
                    CoordinatorCommand::StopEngine { reply } => {
                        let res = state.engine_manager.stop(&app).await;
                        let _ = reply.send(res);
                    }
                    CoordinatorCommand::ApplyBypass { request, reply } => {
                        let res =
                            crate::commands::sync_bypass_config_inner(request, &app, state.inner())
                                .await;
                        let _ = reply.send(res);
                    }
                    CoordinatorCommand::ApplyDns { request, reply } => {
                        let res =
                            crate::commands::sync_dns_settings_inner(request, &app, state.inner())
                                .await;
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
                        let resolved_endpoint = match endpoint {
                            Some(ep) => Ok(ep),
                            None => crate::settings::read_runtime_settings(&app).map(|settings| {
                                match settings {
                                    Some(s) if s.selected_dns_id == "google" => DoHEndpoint::Google,
                                    _ => DoHEndpoint::Cloudflare,
                                }
                            }),
                        };
                        let res = match resolved_endpoint {
                            Ok(ep) => {
                                crate::commands::start_dns_forwarder_runtime(
                                    &app,
                                    state.inner(),
                                    watchdog,
                                    ep,
                                )
                                .await
                            }
                            Err(err) => Err(err),
                        };
                        let _ = reply.send(res);
                    }
                    CoordinatorCommand::StopForwarder { reply } => {
                        let res =
                            crate::commands::stop_doh_forwarder_inner(&app, state.inner()).await;
                        let _ = reply.send(res);
                    }
                    CoordinatorCommand::SetWatchdog { enabled, reply } => {
                        let res =
                            crate::commands::set_dns_watchdog_inner(enabled, &app, state.inner())
                                .await;
                        let _ = reply.send(res);
                    }
                    CoordinatorCommand::WatchdogRollback { reply } => {
                        let disabled = disabled_dns_candidate();
                        let ok = state
                            .dns_transaction_manager
                            .apply_candidate(disabled, &app, state.inner())
                            .await
                            .is_ok();
                        let _ = reply.send(ok);
                    }
                    CoordinatorCommand::Autostart { reply } => {
                        crate::autostart_engine_with_last_preset_inner(&app, state.inner()).await;
                        let _ = reply.send(());
                    }
                    CoordinatorCommand::Shutdown { reply } => {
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
