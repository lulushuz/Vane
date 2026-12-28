use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tauri::{Emitter, Manager};

pub fn spawn_dns_watchdog(
    client: reqwest::Client,
    endpoint: crate::dns::forwarder::DoHEndpoint,
    protocol: String,
    health_check_target: String,
    watchdog_shutdown: Arc<AtomicBool>,
    forwarder_shutdown: Arc<AtomicBool>,
    app_handle: tauri::AppHandle,
) {
    tokio::spawn(async move {
        let mut fail_count = 0;
        let bootstrap_client = crate::dns::forwarder::build_bootstrap_doh_client(endpoint)
            .unwrap_or_else(|error| {
                tracing::warn!(
                    "DNS watchdog bootstrap client build failed; using fallback client: {error}"
                );
                client.clone()
            });
        tracing::info!("DNS watchdog task started.");

        loop {
            if watchdog_shutdown.load(Ordering::SeqCst) || forwarder_shutdown.load(Ordering::SeqCst)
            {
                break;
            }

            tokio::time::sleep(Duration::from_secs(5)).await;

            if watchdog_shutdown.load(Ordering::SeqCst) || forwarder_shutdown.load(Ordering::SeqCst)
            {
                break;
            }

            let reachable = if protocol == "dot" {
                crate::dns::forwarder::probe_dot_upstream(endpoint, &health_check_target).await
            } else {
                match crate::dns::forwarder::current_doh_client(&bootstrap_client) {
                    Some(probe_client) => {
                        crate::dns::doh::resolve_doh(
                            &probe_client,
                            endpoint.url(),
                            &health_check_target,
                        )
                        .await
                        .success
                    }
                    None => false,
                }
            };

            match reachable {
                true => {
                    fail_count = 0;
                }
                false => {
                    fail_count += 1;
                    tracing::warn!(
                        structured = true,
                        "DNS watchdog: {} upstream could not resolve '{}' (failure {}/3).",
                        protocol.to_uppercase(),
                        health_check_target,
                        fail_count
                    );
                    let mut params = std::collections::BTreeMap::new();
                    params.insert("protocol".into(), protocol.to_uppercase());
                    params.insert("target".into(), health_check_target.clone());
                    params.insert("attempt".into(), fail_count.to_string());
                    crate::ipc::emit_structured_log(
                        &app_handle,
                        crate::ipc::StructuredLogEvent::new(
                            crate::ipc::StructuredLogCode::DnsWatchdogProbeFailed,
                            crate::ipc::LogCategory::Dns,
                            crate::ipc::LogLevel::Warn,
                            params,
                        ),
                    );
                }
            }

            if fail_count >= 3 {
                tracing::error!(
                    structured = true,
                    "CRITICAL: DNS upstream failed three real resolution checks. Reverting system DNS to DHCP!"
                );
                crate::ipc::emit_structured_log(
                    &app_handle,
                    crate::ipc::StructuredLogEvent::new(
                        crate::ipc::StructuredLogCode::DnsWatchdogRollbackTriggered,
                        crate::ipc::LogCategory::Dns,
                        crate::ipc::LogLevel::Error,
                        std::collections::BTreeMap::new(),
                    ),
                );
                watchdog_shutdown.store(true, Ordering::SeqCst);
                forwarder_shutdown.store(true, Ordering::SeqCst);
                tracing::error!(
                    "DNS watchdog recovery requires the authoritative DnsTransactionManager"
                );
                let candidate = crate::dns::DnsConfigCandidate {
                    enabled: false,
                    protocol: "doh".into(),
                    provider: Some("cloudflare".into()),
                    adblock: false,
                    cache_enabled: false,
                    socks5: None,
                    kill_switch: false,
                    health_check_targets: Vec::new(),
                };
                let recovered = match app_handle.try_state::<crate::AppState>() {
                    Some(state) => {
                        let _sync_guard = state.dns_sync.lock().await;
                        state
                            .dns_transaction_manager
                            .apply_candidate(candidate, &app_handle, state.inner())
                            .await
                            .is_ok()
                    }
                    None => false,
                };
                if recovered {
                    crate::ipc::emit_structured_log(
                        &app_handle,
                        crate::ipc::StructuredLogEvent::new(
                            crate::ipc::StructuredLogCode::DnsWatchdogRollbackCompleted,
                            crate::ipc::LogCategory::Dns,
                            crate::ipc::LogLevel::Warn,
                            std::collections::BTreeMap::new(),
                        ),
                    );
                    if let Err(err) = crate::settings::patch_runtime_fields(
                        &app_handle,
                        &[
                            ("killSwitch", serde_json::Value::Bool(false)),
                            ("dnsForwarderEnabled", serde_json::Value::Bool(false)),
                        ],
                    ) {
                        tracing::warn!(
                            "Watchdog rollback could not persist updated DNS/Kill Switch flags: {err}"
                        );
                    }
                    let _ = app_handle.emit(crate::ipc::EVENT_DNS_STATUS_CHANGED, ());
                    let _ = app_handle.emit(
                        crate::ipc::EVENT_DNS_AUTO_APPLIED,
                        crate::ipc::DNS_WATCHDOG_ROLLBACK_CODE,
                    );
                    let _ = app_handle.emit("sync_kill_switch", false);
                    let _ = app_handle.emit("sync_dns_forwarder_enabled", false);
                } else {
                    tracing::error!("DnsTransactionManager could not roll back watchdog failure.");
                }
                break;
            }
        }
        tracing::info!("DNS watchdog task stopped.");
    });
}
