use crate::dns::firewall_plan::{
    apply_plan_with_metadata, disable_plan_verified, execute_firewall_plan,
    rebuild_owned_kill_switch_plan, FirewallExecutor, KillSwitchOwnership, KillSwitchPlan,
    SystemFirewallExecutor,
};
use crate::dns::forwarder_lifecycle::{
    verify_forwarder_udp_and_tcp_readiness, DnsForwarderIdentity, DnsForwarderState,
};
use crate::dns::kill_switch::{
    clear_kill_switch_metadata, get_or_create_installation_id, save_kill_switch_metadata,
};
use crate::dns::runtime_config::{
    verify_dns_config, DnsConfigCandidate, DnsConfigRevision, VerifiedDnsConfig,
};
use crate::dns::NetworkAdapter;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;
use tauri::AppHandle;
use tokio::sync::Mutex;

const FORWARDER_NOT_READY_ERROR: &str =
    "DNS forwarder did not become ready; system DNS and firewall were not changed.";

async fn functional_forwarder_ready(endpoint: SocketAddr) -> bool {
    match verify_forwarder_udp_and_tcp_readiness(
        endpoint,
        crate::dns::DEFAULT_HEALTH_CHECK_TARGET,
        std::time::Duration::from_secs(6),
    )
    .await
    {
        Ok([udp, tcp]) => {
            tracing::info!(
                udp_latency_ms = udp.elapsed.as_millis(),
                tcp_latency_ms = tcp.elapsed.as_millis(),
                "DNS forwarder UDP and TCP functional readiness passed."
            );
            true
        }
        Err(error) => {
            tracing::error!("{error}");
            false
        }
    }
}

async fn require_forwarder_readiness<T, Stop, StopFuture>(
    ready: bool,
    candidate: T,
    stop: Stop,
) -> Result<T, String>
where
    Stop: FnOnce(T) -> StopFuture,
    StopFuture: Future<Output = ()>,
{
    if ready {
        Ok(candidate)
    } else {
        stop(candidate).await;
        Err(FORWARDER_NOT_READY_ERROR.to_string())
    }
}

fn restore_snapshot_verified<Restore, Clear>(restore: Restore, clear: Clear) -> Result<(), String>
where
    Restore: FnOnce() -> Result<(), String>,
    Clear: FnOnce() -> Result<(), String>,
{
    restore()?;
    clear().map_err(|error| format!("DNS snapshot was restored but could not be cleared: {error}"))
}

fn dns_settings_from_verified(verified: &VerifiedDnsConfig) -> crate::dns::forwarder::DnsSettings {
    let targets = if verified.health_check_targets.is_empty() {
        vec![crate::dns::DEFAULT_HEALTH_CHECK_TARGET.to_string()]
    } else {
        verified.health_check_targets.clone()
    };
    crate::dns::forwarder::DnsSettings {
        protocol: verified.protocol.as_str().to_string(),
        adblock: verified.adblock,
        cache: verified.cache_enabled,
        socks5_proxy: verified
            .socks5
            .as_ref()
            .map(|s| format!("{}:{}", s.host, s.port))
            .unwrap_or_default(),
        health_check_targets: targets,
    }
}

fn select_restore_snapshot(
    persisted_snapshot: Option<&Vec<NetworkAdapter>>,
    handle_previous_dns: &[NetworkAdapter],
) -> Vec<NetworkAdapter> {
    persisted_snapshot
        .cloned()
        .unwrap_or_else(|| handle_previous_dns.to_vec())
}

pub(crate) fn disable_kill_switch_then_restore_dns<RemoveKs, RestoreDns>(
    remove_kill_switch: RemoveKs,
    restore_dns: RestoreDns,
) -> Result<(), String>
where
    RemoveKs: FnOnce() -> Result<(), String>,
    RestoreDns: FnOnce() -> Result<(), String>,
{
    // Always lift BLOCK 53 rules before restoring ISP DNS so DNS can never deadlock.
    remove_kill_switch()?;
    restore_dns()
}

fn transition_kill_switch_rules<E, S, C>(
    executor: &E,
    new_plan: &KillSwitchPlan,
    new_enabled: bool,
    previous_ownership: Option<&KillSwitchOwnership>,
    save_metadata: S,
    clear_metadata: C,
) -> Result<(), (String, bool)>
where
    E: FirewallExecutor,
    S: Fn(&KillSwitchOwnership) -> Result<(), String>,
    C: FnOnce() -> Result<(), String>,
{
    use crate::dns::firewall_plan::FirewallExecutionError;

    match (new_enabled, previous_ownership) {
        (true, None) => {
            if let Err(err) = apply_plan_with_metadata(executor, new_plan, &save_metadata) {
                if matches!(
                    err,
                    FirewallExecutionError::PartialApplyFailed { .. }
                        | FirewallExecutionError::CommandFailed(_)
                ) {
                    let _ = clear_metadata();
                }
                return Err((err.to_string(), false));
            }
            Ok(())
        }
        (true, Some(prev_ownership)) => {
            if let Err(err) = apply_plan_with_metadata(executor, new_plan, &save_metadata) {
                let prev_still_active = match err {
                    FirewallExecutionError::MetadataTransactionFailed(_) => true,
                    FirewallExecutionError::PartialApplyFailed { .. }
                    | FirewallExecutionError::CommandFailed(_) => {
                        let _ = save_metadata(prev_ownership);
                        true
                    }
                    _ => false,
                };
                return Err((err.to_string(), prev_still_active));
            }
            if prev_ownership.rule_ids != new_plan.ownership.rule_ids
                || prev_ownership.revision != new_plan.ownership.revision
            {
                let prev_plan = rebuild_owned_kill_switch_plan(prev_ownership);
                if let Err(rm_prev_err) = executor.remove_plan(&prev_plan) {
                    return match executor.remove_plan(new_plan) {
                        Ok(()) => {
                            let _ = save_metadata(prev_ownership);
                            Err((
                                format!(
                                    "New Kill Switch revision was applied, but removing previous revision rules failed ({rm_prev_err}); new revision was rolled back."
                                ),
                                true,
                            ))
                        }
                        Err(rm_new_err) => Err((
                            format!(
                                "New Kill Switch revision was applied, removing previous revision rules failed ({rm_prev_err}), AND rolling back the new revision failed ({rm_new_err})."
                            ),
                            false,
                        )),
                    };
                }
            }
            Ok(())
        }
        (false, Some(prev_ownership)) => {
            let prev_plan = rebuild_owned_kill_switch_plan(prev_ownership);
            executor
                .remove_plan(&prev_plan)
                .map_err(|error| (error.to_string(), true))?;
            clear_metadata().map_err(|error| (error, false))
        }
        (false, None) => {
            let _ = execute_firewall_plan(executor, new_plan);
            Ok(())
        }
    }
}

async fn run_blocking<T, F>(label: &'static str, work: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| format!("{label} task failed: {error}"))?
}

fn same_operational_dns_config(current: &VerifiedDnsConfig, requested: &VerifiedDnsConfig) -> bool {
    current.enabled == requested.enabled
        && current.protocol == requested.protocol
        && current.provider == requested.provider
        && current.adblock == requested.adblock
        && current.cache_enabled == requested.cache_enabled
        && current.socks5 == requested.socks5
        && current.kill_switch == requested.kill_switch
}

fn reusable_applied_config<'a>(
    requested: &VerifiedDnsConfig,
    previous: Option<&'a AppliedDnsConfig>,
    forwarder_owned: bool,
) -> Option<(&'a AppliedDnsConfig, SocketAddr, &'a DnsForwarderIdentity)> {
    let applied = previous?;
    if !requested.enabled
        || !forwarder_owned
        || applied.verification != DnsAppliedVerification::LocalReadinessPassed
        || !same_operational_dns_config(&applied.verified, requested)
    {
        return None;
    }
    let endpoint = applied.local_endpoint?;
    let identity = applied.forwarder_identity.as_ref()?;
    Some((applied, endpoint, identity))
}

fn should_reuse_forwarder(candidate_is_reusable: bool, readiness_verified: bool) -> bool {
    candidate_is_reusable && readiness_verified
}

fn build_restored_applied_config(
    previous: &AppliedDnsConfig,
    generation: u64,
    local_endpoint: SocketAddr,
) -> Result<AppliedDnsConfig, String> {
    let previous_identity = previous
        .forwarder_identity
        .as_ref()
        .ok_or_else(|| "Previous applied DNS config has no forwarder identity.".to_string())?;

    // instance_id identifies the DNS/firewall transaction whose verified config and owned
    // Kill Switch rules are being restored. The new runtime instance is distinguished by its
    // freshly allocated generation and endpoint, so the transaction instance_id is preserved.
    let forwarder_identity = DnsForwarderIdentity {
        installation_id: previous_identity.installation_id.clone(),
        instance_id: previous_identity.instance_id.clone(),
        generation,
        revision: previous.verified.revision,
        fingerprint: previous.verified.fingerprint.clone(),
        process_id: None,
        local_endpoint,
    };

    Ok(AppliedDnsConfig {
        verified: previous.verified.clone(),
        forwarder_identity: Some(forwarder_identity),
        local_endpoint: Some(local_endpoint),
        kill_switch_ownership: previous.kill_switch_ownership.clone(),
        applied_at: SystemTime::now(),
        verification: DnsAppliedVerification::LocalReadinessPassed,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsAppliedVerification {
    ConfigurationApplied,
    ForwarderStarted,
    LocalReadinessPassed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedDnsConfig {
    pub verified: VerifiedDnsConfig,
    pub forwarder_identity: Option<DnsForwarderIdentity>,
    pub local_endpoint: Option<SocketAddr>,
    pub kill_switch_ownership: Option<crate::dns::firewall_plan::KillSwitchOwnership>,
    pub applied_at: SystemTime,
    pub verification: DnsAppliedVerification,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsApplyStage {
    Prepared,
    ForwarderStarted,
    Applied,
    Disabled,
    RolledBack,
    Superseded,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsTransactionOutcome {
    pub stage: DnsApplyStage,
    pub config_revision: u64,
    pub config_fingerprint: String,
    pub applied_revision: Option<u64>,
    pub applied_fingerprint: Option<String>,
    pub forwarder_state: DnsForwarderState,
    pub forwarder_generation: Option<u64>,
    pub kill_switch_applied: bool,
    pub kill_switch_instance: Option<String>,
    pub rollback_performed: bool,
    pub rollback_succeeded: bool,
    pub superseded: bool,
}

pub struct DnsRuntimeState {
    desired: Option<VerifiedDnsConfig>,
    applied: Option<AppliedDnsConfig>,
    latest_requested_revision: DnsConfigRevision,
    latest_completed_revision: DnsConfigRevision,
    forwarder_generation: u64,
}

impl Default for DnsRuntimeState {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsRuntimeState {
    pub fn new() -> Self {
        Self {
            desired: None,
            applied: None,
            latest_requested_revision: DnsConfigRevision::new(0),
            latest_completed_revision: DnsConfigRevision::new(0),
            forwarder_generation: 0,
        }
    }

    pub fn desired(&self) -> Option<&VerifiedDnsConfig> {
        self.desired.as_ref()
    }

    pub fn applied(&self) -> Option<&AppliedDnsConfig> {
        self.applied.as_ref()
    }

    pub fn set_desired(&mut self, verified: VerifiedDnsConfig) {
        if verified.revision > self.latest_requested_revision {
            self.latest_requested_revision = verified.revision;
        }
        self.desired = Some(verified);
    }

    pub fn commit_applied(&mut self, applied: AppliedDnsConfig) {
        if applied.verified.revision > self.latest_completed_revision {
            self.latest_completed_revision = applied.verified.revision;
        }
        self.applied = Some(applied);
    }

    pub fn clear_applied(&mut self) {
        self.applied = None;
    }

    pub fn restore_applied(&mut self, applied: AppliedDnsConfig) {
        self.applied = Some(applied);
    }

    pub fn next_generation(&mut self) -> u64 {
        self.forwarder_generation += 1;
        self.forwarder_generation
    }

    pub fn current_generation(&self) -> u64 {
        self.forwarder_generation
    }
}

pub struct DnsTransactionManager {
    lock: Mutex<()>,
    state: std::sync::Mutex<DnsRuntimeState>,
    revision_counter: AtomicU64,
}

impl Default for DnsTransactionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsTransactionManager {
    pub fn new() -> Self {
        Self {
            lock: Mutex::new(()),
            state: std::sync::Mutex::new(DnsRuntimeState::new()),
            revision_counter: AtomicU64::new(0),
        }
    }

    pub fn next_revision(&self) -> DnsConfigRevision {
        DnsConfigRevision::new(self.revision_counter.fetch_add(1, Ordering::SeqCst) + 1)
    }

    pub fn runtime_state(&self) -> &std::sync::Mutex<DnsRuntimeState> {
        &self.state
    }

    pub async fn recover_stale_snapshot(&self, app: &AppHandle) -> Result<bool, String> {
        let _guard = self.lock.lock().await;
        let app_clone = app.clone();
        run_blocking("DNS snapshot recovery", move || {
            crate::dns::recover_stale_dns_snapshot(&app_clone)
        })
        .await
    }

    pub async fn apply_plain_system_dns(
        &self,
        primary: &str,
        secondary: &str,
        _app: &AppHandle,
        app_state: &crate::AppState,
    ) -> Result<crate::dns::ApplyDnsResult, String> {
        let _guard = self.lock.lock().await;
        if app_state
            .forwarder
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(true)
        {
            return Ok(crate::dns::ApplyDnsResult {
                success: false,
                applied_adapters: Vec::new(),
                error: Some(
                    "Stop the local DNS forwarder before changing the system DNS provider.".into(),
                ),
            });
        }
        let primary = primary.to_string();
        let secondary = secondary.to_string();
        tokio::task::spawn_blocking(move || crate::dns::apply_dns(&primary, &secondary))
            .await
            .map_err(|error| format!("Plain DNS apply task failed: {error}"))
    }

    pub async fn apply_candidate(
        &self,
        candidate: DnsConfigCandidate,
        app: &AppHandle,
        app_state: &crate::AppState,
    ) -> Result<DnsTransactionOutcome, String> {
        let rev = self.next_revision();

        let verified = verify_dns_config(candidate, rev)
            .map_err(|e| format!("DNS configuration validation error: {e}"))?;

        let _guard = self.lock.lock().await;

        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if verified.revision < st.latest_requested_revision {
                return Ok(DnsTransactionOutcome {
                    stage: DnsApplyStage::Superseded,
                    config_revision: verified.revision.get(),
                    config_fingerprint: verified.fingerprint.as_str().to_string(),
                    applied_revision: st.applied().map(|a| a.verified.revision.get()),
                    applied_fingerprint: st
                        .applied()
                        .map(|a| a.verified.fingerprint.as_str().to_string()),
                    forwarder_state: DnsForwarderState::Stopped,
                    forwarder_generation: None,
                    kill_switch_applied: st.applied().is_some_and(|a| a.verified.kill_switch),
                    kill_switch_instance: None,
                    rollback_performed: false,
                    rollback_succeeded: false,
                    superseded: true,
                });
            }
            st.set_desired(verified.clone());
        }

        let previous_applied = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .applied()
            .cloned();
        let forwarder_owned = app_state
            .forwarder
            .lock()
            .map_err(|_| "Forwarder lock poisoned.".to_string())?
            .is_some();
        if let Some((applied, local_endpoint, identity)) =
            reusable_applied_config(&verified, previous_applied.as_ref(), forwarder_owned)
        {
            if should_reuse_forwarder(true, functional_forwarder_ready(local_endpoint).await) {
                if applied.verified.health_check_targets != verified.health_check_targets {
                    let updated_settings = dns_settings_from_verified(&verified);
                    if let Err(e) =
                        crate::dns::forwarder::update_dns_settings_cache(updated_settings)
                    {
                        return Err(format!("DNS settings cache update failed: {e}"));
                    }
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(current) = st.applied.as_mut() {
                        current.verified.health_check_targets =
                            verified.health_check_targets.clone();
                    }
                }
                tracing::info!(
                    structured = true,
                    "DNS settings were already active; no forwarder restart was needed."
                );
                crate::ipc::emit_structured_log(
                    app,
                    crate::ipc::StructuredLogEvent::new(
                        crate::ipc::StructuredLogCode::DnsForwarderAlreadyActive,
                        crate::ipc::LogCategory::Dns,
                        crate::ipc::LogLevel::Info,
                        std::collections::BTreeMap::new(),
                    ),
                );
                return Ok(DnsTransactionOutcome {
                    stage: DnsApplyStage::Applied,
                    config_revision: verified.revision.get(),
                    config_fingerprint: verified.fingerprint.as_str().to_string(),
                    applied_revision: Some(applied.verified.revision.get()),
                    applied_fingerprint: Some(applied.verified.fingerprint.as_str().to_string()),
                    forwarder_state: DnsForwarderState::Ready,
                    forwarder_generation: Some(identity.generation),
                    kill_switch_applied: applied.verified.kill_switch,
                    kill_switch_instance: applied
                        .kill_switch_ownership
                        .as_ref()
                        .map(|ownership| ownership.instance_id.clone()),
                    rollback_performed: false,
                    rollback_succeeded: false,
                    superseded: false,
                });
            }
        }

        let inst_id = get_or_create_installation_id(app);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let instance_id = format!("dns-inst-{:x}", nanos);

        let platform = if cfg!(target_os = "windows") {
            crate::dns::firewall_plan::FirewallPlatform::Windows
        } else {
            crate::dns::firewall_plan::FirewallPlatform::Linux
        };

        #[allow(unused_mut)]
        let mut firewall_plan = crate::dns::firewall_plan::build_kill_switch_plan(
            &inst_id,
            &instance_id,
            verified.revision,
            &verified.fingerprint,
            platform,
            verified.kill_switch,
        );
        #[cfg(target_os = "linux")]
        if verified.kill_switch {
            let app_for_helper = app.clone();
            tokio::task::spawn_blocking(move || {
                if !crate::platform::linux::helper::is_any_verified_net_helper_installed() {
                    crate::platform::linux::capabilities::ensure_linux_capabilities(&app_for_helper)
                        .map_err(|error| error.to_string())
                } else {
                    Ok(())
                }
            })
            .await
            .map_err(|error| format!("Linux helper bootstrap task failed: {error}"))??;

            firewall_plan.ownership.linux_backend = tokio::task::spawn_blocking(|| {
                let caps = crate::platform::linux::probe_linux_capabilities().ok()?;
                if caps.nftables_available {
                    Some("nftables".to_string())
                } else if caps.iptables_available {
                    Some("iptables".to_string())
                } else {
                    None
                }
            })
            .await
            .ok()
            .flatten();
        }

        if verified.enabled {
            let dns_settings = dns_settings_from_verified(&verified);

            if let Err(e) = crate::dns::forwarder::update_dns_settings_cache(dns_settings) {
                return Err(format!("DNS settings cache update failed: {e}"));
            }
        }

        if !verified.enabled {
            let previous_dns_snapshot = crate::dns::load_dns_restore_snapshot(app)?.or_else(|| {
                app_state
                    .forwarder
                    .lock()
                    .ok()
                    .and_then(|guard| guard.as_ref().map(|handle| handle.previous_dns.clone()))
            });
            let previous_ks_ownership = match previous_applied
                .as_ref()
                .and_then(|prev| prev.kill_switch_ownership.clone())
            {
                Some(ownership) => Some(ownership),
                None => {
                    crate::dns::kill_switch::load_persisted_kill_switch_ownership(app, &inst_id)?
                }
            };
            let app_for_disable = app.clone();
            let snapshot_for_disable = previous_dns_snapshot.clone();
            let ks_for_disable = previous_ks_ownership.clone();
            // Disable Kill Switch and restore system DNS BEFORE stopping the forwarder so a
            // helper/polkit failure never leaves the user with dead DNS at 127.0.0.1.
            let disable_res = run_blocking("DNS disable transaction", move || {
                disable_kill_switch_then_restore_dns(
                    || {
                        if let Some(ownership) = ks_for_disable.as_ref() {
                            let prev_plan = rebuild_owned_kill_switch_plan(ownership);
                            let executor = SystemFirewallExecutor::new(ownership.platform);
                            disable_plan_verified(
                                &executor,
                                &prev_plan,
                                || clear_kill_switch_metadata(&app_for_disable),
                                || {},
                            )
                            .map_err(|error| {
                                format!(
                                    "Kill Switch disable failed before DNS restore; rules and metadata were preserved: {error}"
                                )
                            })
                        } else {
                            Ok(())
                        }
                    },
                    || {
                        if let Some(snapshot) = snapshot_for_disable.as_ref() {
                            restore_snapshot_verified(
                                || {
                                    let restored = crate::dns::restore_dns_snapshot(snapshot);
                                    restored.success.then_some(()).ok_or_else(|| {
                                        format!("System DNS restore failed: {:?}", restored.error)
                                    })
                                },
                                || crate::dns::clear_dns_restore_snapshot(&app_for_disable),
                            )
                        } else {
                            Ok(())
                        }
                    },
                )
            })
            .await;
            disable_res?;

            let old_forwarder_handle = {
                let mut f_guard = app_state
                    .forwarder
                    .lock()
                    .map_err(|_| "Forwarder lock poisoned.".to_string())?;
                f_guard.take()
            };
            if let Some(old_h) = old_forwarder_handle {
                old_h.stop().await;
            }

            crate::engine::manager::set_kill_switch_enabled(false);
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear_applied();

            crate::ipc::emit_structured_log(
                app,
                crate::ipc::StructuredLogEvent::new(
                    crate::ipc::StructuredLogCode::DnsForwarderStopped,
                    crate::ipc::LogCategory::Dns,
                    crate::ipc::LogLevel::Info,
                    std::collections::BTreeMap::new(),
                ),
            );
            if previous_ks_ownership.is_some() {
                crate::ipc::emit_structured_log(
                    app,
                    crate::ipc::StructuredLogEvent::new(
                        crate::ipc::StructuredLogCode::DnsKillSwitchCleanupCompleted,
                        crate::ipc::LogCategory::Security,
                        crate::ipc::LogLevel::Info,
                        std::collections::BTreeMap::new(),
                    ),
                );
            }

            return Ok(DnsTransactionOutcome {
                stage: DnsApplyStage::Disabled,
                config_revision: verified.revision.get(),
                config_fingerprint: verified.fingerprint.as_str().to_string(),
                applied_revision: None,
                applied_fingerprint: None,
                forwarder_state: DnsForwarderState::Stopped,
                forwarder_generation: None,
                kill_switch_applied: false,
                kill_switch_instance: None,
                rollback_performed: false,
                rollback_succeeded: false,
                superseded: false,
            });
        }

        let old_forwarder_handle = {
            let mut f_guard = app_state
                .forwarder
                .lock()
                .map_err(|_| "Forwarder lock poisoned.".to_string())?;
            f_guard.take()
        };
        let previous_dns_snapshot = crate::dns::load_dns_restore_snapshot(app)?.or_else(|| {
            old_forwarder_handle
                .as_ref()
                .map(|handle| handle.previous_dns.clone())
        });
        let previous_ks_ownership = previous_applied
            .as_ref()
            .and_then(|prev| prev.kill_switch_ownership.clone());
        let previous_owned_forwarder_stopped = old_forwarder_handle.is_some();
        if let Some(old_h) = old_forwarder_handle {
            old_h.stop().await;
        }

        let doh_endpoint = match verified.provider {
            crate::dns::runtime_config::DnsProvider::Cloudflare => {
                crate::dns::DoHEndpoint::Cloudflare
            }
            crate::dns::runtime_config::DnsProvider::Google => crate::dns::DoHEndpoint::Google,
        };

        let gen = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .next_generation();

        let spawn_res = crate::dns::spawn_doh_forwarder(
            app.clone(),
            app_state.http_client.clone(),
            crate::dns::DOH_FORWARDER_DEFAULT_PORT,
            doh_endpoint,
        )
        .await;

        match spawn_res {
            Ok(handle) => {
                let local_ep = SocketAddr::from(([127, 0, 0, 1], handle.port));

                let ready = functional_forwarder_ready(local_ep).await;
                let handle = match require_forwarder_readiness(ready, handle, |candidate| {
                    candidate.stop()
                })
                .await
                {
                    Ok(handle) => handle,
                    Err(readiness_error) => {
                        tracing::error!("{readiness_error}");
                        if previous_applied.is_some() {
                            let rollback = self
                                .rollback_previous(
                                    app,
                                    app_state,
                                    previous_applied,
                                    &verified,
                                    &readiness_error,
                                    true,
                                )
                                .await;
                            return match rollback {
                                Ok(outcome) if outcome.rollback_succeeded => Ok(outcome),
                                Ok(_) => Err(format!(
                                    "{readiness_error} Previous DNS rollback was not verified."
                                )),
                                Err(rollback_error) => Err(format!(
                                    "{readiness_error} Previous DNS rollback failed: {rollback_error}"
                                )),
                            };
                        }
                        return Err(readiness_error);
                    }
                };

                if previous_dns_snapshot.is_none() {
                    if let Err(error) =
                        crate::dns::save_dns_restore_snapshot(app, &handle.previous_dns)
                    {
                        handle.stop().await;
                        return Err(format!(
                            "DNS restore snapshot could not be persisted: {error}"
                        ));
                    }
                }
                let already_pointed_at_loopback =
                    previous_owned_forwarder_stopped && previous_dns_snapshot.is_some();
                let applied_dns = if already_pointed_at_loopback {
                    crate::dns::ApplyDnsResult {
                        success: true,
                        applied_adapters: Vec::new(),
                        error: None,
                    }
                } else {
                    tokio::task::spawn_blocking(|| crate::dns::apply_dns("127.0.0.1", "127.0.0.1"))
                        .await
                        .map_err(|error| format!("System DNS apply task failed: {error}"))?
                };
                if !applied_dns.success {
                    let snapshot = select_restore_snapshot(
                        previous_dns_snapshot.as_ref(),
                        &handle.previous_dns,
                    );
                    handle.stop().await;
                    let app_for_restore = app.clone();
                    let ks_for_restore = previous_ks_ownership.clone();
                    let apply_err = applied_dns.error.clone();
                    run_blocking("DNS apply failure rollback", move || {
                        disable_kill_switch_then_restore_dns(
                            || {
                                if let Some(ownership) = ks_for_restore.as_ref() {
                                    let prev_plan = rebuild_owned_kill_switch_plan(ownership);
                                    let executor = SystemFirewallExecutor::new(ownership.platform);
                                    disable_plan_verified(
                                        &executor,
                                        &prev_plan,
                                        || clear_kill_switch_metadata(&app_for_restore),
                                        || {},
                                    )
                                    .map_err(|error| format!(
                                        "System DNS apply failed ({apply_err:?}); Kill Switch cleanup failed: {error}"
                                    ))
                                } else {
                                    Ok(())
                                }
                            },
                            || {
                                restore_snapshot_verified(
                                    || {
                                        let restored = crate::dns::restore_dns_snapshot(&snapshot);
                                        restored.success.then_some(()).ok_or_else(|| {
                                            format!("snapshot restore failed: {:?}", restored.error)
                                        })
                                    },
                                    || crate::dns::clear_dns_restore_snapshot(&app_for_restore),
                                )
                                .map_err(|error| format!(
                                    "System DNS apply failed ({apply_err:?}); {error}; snapshot was preserved when restore failed."
                                ))
                            },
                        )
                    })
                    .await?;
                    crate::engine::manager::set_kill_switch_enabled(false);
                    self.state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear_applied();
                    return Err(format!("System DNS apply failed: {:?}", applied_dns.error));
                }

                let app_for_fw = app.clone();
                let fw_plan_for_apply = firewall_plan.clone();
                let new_ks_enabled = verified.kill_switch;
                let prev_ks_for_fw = previous_ks_ownership.clone();
                let firewall_result = tokio::task::spawn_blocking(move || {
                    let executor = SystemFirewallExecutor::new(fw_plan_for_apply.platform);
                    transition_kill_switch_rules(
                        &executor,
                        &fw_plan_for_apply,
                        new_ks_enabled,
                        prev_ks_for_fw.as_ref(),
                        |ownership| save_kill_switch_metadata(&app_for_fw, ownership),
                        || clear_kill_switch_metadata(&app_for_fw),
                    )
                })
                .await
                .map_err(|error| format!("DNS Kill Switch transition task failed: {error}"))?;
                if let Err((fw_err, prev_still_active)) = firewall_result {
                    tracing::error!(
                        "Firewall plan execution failed: {fw_err}. Initiating DNS rollback..."
                    );
                    handle.stop().await;

                    return self
                        .rollback_previous(
                            app,
                            app_state,
                            previous_applied,
                            &verified,
                            &fw_err,
                            prev_still_active,
                        )
                        .await;
                }

                let forwarder_identity = DnsForwarderIdentity {
                    installation_id: inst_id.clone(),
                    instance_id: instance_id.clone(),
                    generation: gen,
                    revision: verified.revision,
                    fingerprint: verified.fingerprint.clone(),
                    process_id: None,
                    local_endpoint: local_ep,
                };

                let applied_config = AppliedDnsConfig {
                    verified: verified.clone(),
                    forwarder_identity: Some(forwarder_identity.clone()),
                    local_endpoint: Some(local_ep),
                    kill_switch_ownership: verified
                        .kill_switch
                        .then(|| firewall_plan.ownership.clone()),
                    applied_at: SystemTime::now(),
                    verification: DnsAppliedVerification::LocalReadinessPassed,
                };

                {
                    let mut f_guard = app_state
                        .forwarder
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    *f_guard = Some(handle);
                }

                crate::engine::manager::set_kill_switch_enabled(verified.kill_switch);
                self.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .commit_applied(applied_config.clone());

                let mut log_params = std::collections::BTreeMap::new();
                log_params.insert("protocol".into(), verified.protocol.as_str().to_uppercase());
                log_params.insert("cache".into(), verified.cache_enabled.to_string());
                log_params.insert("adblock".into(), verified.adblock.to_string());
                log_params.insert(
                    "proxy".into(),
                    if verified.socks5.is_some() {
                        "socks5h".to_string()
                    } else {
                        "direct".to_string()
                    },
                );
                log_params.insert(
                    "target".into(),
                    verified
                        .health_check_targets
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "example.com".to_string()),
                );
                crate::ipc::emit_structured_log(
                    app,
                    crate::ipc::StructuredLogEvent::new(
                        crate::ipc::StructuredLogCode::DnsForwarderVerified,
                        crate::ipc::LogCategory::Dns,
                        crate::ipc::LogLevel::Info,
                        log_params,
                    ),
                );
                if verified.kill_switch {
                    crate::ipc::emit_structured_log(
                        app,
                        crate::ipc::StructuredLogEvent::new(
                            crate::ipc::StructuredLogCode::DnsKillSwitchApplied,
                            crate::ipc::LogCategory::Security,
                            crate::ipc::LogLevel::Info,
                            std::collections::BTreeMap::new(),
                        ),
                    );
                }

                Ok(DnsTransactionOutcome {
                    stage: DnsApplyStage::Applied,
                    config_revision: verified.revision.get(),
                    config_fingerprint: verified.fingerprint.as_str().to_string(),
                    applied_revision: Some(verified.revision.get()),
                    applied_fingerprint: Some(verified.fingerprint.as_str().to_string()),
                    forwarder_state: DnsForwarderState::Ready,
                    forwarder_generation: Some(gen),
                    kill_switch_applied: verified.kill_switch,
                    kill_switch_instance: verified.kill_switch.then(|| instance_id.clone()),
                    rollback_performed: false,
                    rollback_succeeded: false,
                    superseded: false,
                })
            }
            Err(spawn_err) => {
                let stopped = if previous_owned_forwarder_stopped {
                    "yes"
                } else {
                    "no"
                };
                let spawn_context = format!(
                    "{spawn_err}; previous_owned_forwarder_stopped={stopped}; requested_revision={}",
                    verified.revision.get()
                );
                tracing::error!(
                    "Forwarder spawn failed: {spawn_context}. Initiating DNS rollback..."
                );
                self.rollback_previous(
                    app,
                    app_state,
                    previous_applied,
                    &verified,
                    &spawn_context,
                    true,
                )
                .await
            }
        }
    }

    async fn rollback_previous(
        &self,
        app: &AppHandle,
        app_state: &crate::AppState,
        previous_applied: Option<AppliedDnsConfig>,
        failed_candidate: &VerifiedDnsConfig,
        reason: &str,
        kill_switch_still_active: bool,
    ) -> Result<DnsTransactionOutcome, String> {
        let mut rollback_failure_detail = "previous forwarder could not be restored".to_string();
        let prev_ks_ownership = previous_applied
            .as_ref()
            .and_then(|prev| prev.kill_switch_ownership.clone());

        if let Some(prev) = previous_applied {
            // Restore runtime DNS/proxy caches to the previous verified config BEFORE spawning
            // the previous forwarder so readiness probes never fail on the candidate's settings.
            let prev_settings = dns_settings_from_verified(&prev.verified);
            if let Err(cache_err) = crate::dns::forwarder::update_dns_settings_cache(prev_settings)
            {
                tracing::error!(
                    "Failed to restore previous DNS/proxy runtime cache during rollback: {cache_err}"
                );
            }

            let doh_endpoint = match prev.verified.provider {
                crate::dns::runtime_config::DnsProvider::Cloudflare => {
                    crate::dns::DoHEndpoint::Cloudflare
                }
                crate::dns::runtime_config::DnsProvider::Google => crate::dns::DoHEndpoint::Google,
            };

            let gen = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .next_generation();

            if let Ok(handle) = crate::dns::spawn_doh_forwarder(
                app.clone(),
                app_state.http_client.clone(),
                crate::dns::DOH_FORWARDER_DEFAULT_PORT,
                doh_endpoint,
            )
            .await
            {
                let local_ep = SocketAddr::from(([127, 0, 0, 1], handle.port));
                if !functional_forwarder_ready(local_ep).await {
                    handle.stop().await;
                    tracing::error!(
                        "Previous DNS forwarder rollback did not become locally ready."
                    );
                } else {
                    if prev.verified.kill_switch && prev.kill_switch_ownership.is_none() {
                        handle.stop().await;
                        return Err(format!(
                            "DNS candidate apply failed ({reason}) AND rollback failed: previous Kill Switch ownership/platform metadata is missing."
                        ));
                    }
                    if let Some(ownership) = &prev.kill_switch_ownership {
                        if !kill_switch_still_active {
                            let ownership_clone = ownership.clone();
                            let app_for_ks = app.clone();
                            let ks_restore_res =
                                run_blocking("DNS rollback Kill Switch", move || {
                                    let prev_plan =
                                        rebuild_owned_kill_switch_plan(&ownership_clone);
                                    let executor =
                                        SystemFirewallExecutor::new(ownership_clone.platform);
                                    apply_plan_with_metadata(
                                        &executor,
                                        &prev_plan,
                                        |restored_ownership| {
                                            save_kill_switch_metadata(
                                                &app_for_ks,
                                                restored_ownership,
                                            )
                                        },
                                    )
                                    .map(|_| ())
                                    .map_err(|error| error.to_string())
                                })
                                .await;
                            if let Err(error) = ks_restore_res {
                                rollback_failure_detail = format!(
                                    "previous Kill Switch firewall/metadata restore failed: {error}"
                                );
                                let app_for_total_fail = app.clone();
                                let ownership_for_cleanup = ownership.clone();
                                let snapshot_opt =
                                    crate::dns::load_dns_restore_snapshot(app).ok().flatten();
                                let cleanup_res =
                                    run_blocking("DNS rollback total failure cleanup", move || {
                                        disable_kill_switch_then_restore_dns(
                                            || {
                                                let prev_plan = rebuild_owned_kill_switch_plan(
                                                    &ownership_for_cleanup,
                                                );
                                                let executor = SystemFirewallExecutor::new(
                                                    ownership_for_cleanup.platform,
                                                );
                                                disable_plan_verified(
                                                    &executor,
                                                    &prev_plan,
                                                    || {
                                                        clear_kill_switch_metadata(
                                                            &app_for_total_fail,
                                                        )
                                                    },
                                                    || {},
                                                )
                                                .map_err(|err| {
                                                    format!("Kill Switch cleanup failed: {err}")
                                                })
                                            },
                                            || {
                                                if let Some(snapshot) = snapshot_opt.as_ref() {
                                                    restore_snapshot_verified(
                                                        || {
                                                            let restored =
                                                                crate::dns::restore_dns_snapshot(
                                                                    snapshot,
                                                                );
                                                            restored.success.then_some(()).ok_or_else(
                                                                || {
                                                                    format!(
                                                                        "snapshot restore failed: {:?}",
                                                                        restored.error
                                                                    )
                                                                },
                                                            )
                                                        },
                                                        || {
                                                            crate::dns::clear_dns_restore_snapshot(
                                                                &app_for_total_fail,
                                                            )
                                                        },
                                                    )
                                                } else {
                                                    Ok(())
                                                }
                                            },
                                        )
                                    })
                                    .await;
                                if let Err(err) = cleanup_res {
                                    // Keep the healthy forwarder alive so 127.0.0.1 DNS does not deadlock.
                                    let mut keep_handle = Some(handle);
                                    if let Ok(mut guard) = app_state.forwarder.lock() {
                                        *guard = keep_handle.take();
                                    }
                                    if let Some(uncommitted) = keep_handle {
                                        uncommitted.stop().await;
                                    }
                                    return Err(format!(
                                        "DNS candidate apply failed ({reason}); {rollback_failure_detail}; {err}"
                                    ));
                                }
                                handle.stop().await;
                                self.state
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .clear_applied();
                                crate::engine::manager::set_kill_switch_enabled(false);
                                return Err(format!(
                                    "DNS candidate apply failed ({reason}) AND rollback failed: {rollback_failure_detail}"
                                ));
                            }
                        }
                    }

                    let restored = build_restored_applied_config(&prev, gen, local_ep)?;

                    let mut restored_handle = Some(handle);
                    let forwarder_commit = {
                        match app_state.forwarder.lock() {
                            Ok(mut forwarder_guard) => {
                                *forwarder_guard = restored_handle.take();
                                Ok(())
                            }
                            Err(_) => Err(()),
                        }
                    };
                    if forwarder_commit.is_err() {
                        if let Some(uncommitted_handle) = restored_handle.take() {
                            uncommitted_handle.stop().await;
                        }
                        return Err(format!(
                            "DNS candidate apply failed ({reason}) AND rollback failed: forwarder ownership lock is poisoned."
                        ));
                    }

                    let runtime_commit = {
                        match self.state.lock() {
                            Ok(mut runtime_state) => {
                                runtime_state.restore_applied(restored.clone());
                                Ok(())
                            }
                            Err(_) => Err(()),
                        }
                    };
                    if runtime_commit.is_err() {
                        let rollback_handle = {
                            app_state
                                .forwarder
                                .lock()
                                .ok()
                                .and_then(|mut guard| guard.take())
                        };
                        if let Some(rollback_handle) = rollback_handle {
                            rollback_handle.stop().await;
                        }
                        return Err(format!(
                            "DNS candidate apply failed ({reason}) AND rollback failed: DNS runtime state lock is poisoned; the restored forwarder was stopped."
                        ));
                    }

                    crate::engine::manager::set_kill_switch_enabled(restored.verified.kill_switch);
                    let restored_identity =
                        restored.forwarder_identity.as_ref().ok_or_else(|| {
                            "Restored applied DNS config has no forwarder identity.".to_string()
                        })?;

                    return Ok(DnsTransactionOutcome {
                        stage: DnsApplyStage::RolledBack,
                        config_revision: failed_candidate.revision.get(),
                        config_fingerprint: failed_candidate.fingerprint.as_str().to_string(),
                        applied_revision: Some(restored.verified.revision.get()),
                        applied_fingerprint: Some(
                            restored.verified.fingerprint.as_str().to_string(),
                        ),
                        forwarder_state: DnsForwarderState::Ready,
                        forwarder_generation: Some(restored_identity.generation),
                        kill_switch_applied: restored.verified.kill_switch,
                        kill_switch_instance: restored
                            .kill_switch_ownership
                            .as_ref()
                            .map(|o| o.instance_id.clone()),
                        rollback_performed: true,
                        rollback_succeeded: true,
                        superseded: false,
                    });
                }
            }
        }

        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear_applied();
        let inst_id = get_or_create_installation_id(app);
        let ks_for_cleanup = match prev_ks_ownership {
            Some(ownership) => Some(ownership),
            None => crate::dns::kill_switch::load_persisted_kill_switch_ownership(app, &inst_id)?,
        };
        let snapshot_opt = crate::dns::load_dns_restore_snapshot(app).ok().flatten();
        let app_for_cleanup = app.clone();
        run_blocking("DNS total rollback failure cleanup", move || {
            disable_kill_switch_then_restore_dns(
                || {
                    if let Some(ownership) = ks_for_cleanup.as_ref() {
                        let prev_plan = rebuild_owned_kill_switch_plan(ownership);
                        let executor = SystemFirewallExecutor::new(ownership.platform);
                        disable_plan_verified(
                            &executor,
                            &prev_plan,
                            || clear_kill_switch_metadata(&app_for_cleanup),
                            || {},
                        )
                        .map_err(|err| format!("Kill Switch cleanup failed: {err}"))
                    } else {
                        Ok(())
                    }
                },
                || {
                    if let Some(snapshot) = snapshot_opt.as_ref() {
                        restore_snapshot_verified(
                            || {
                                let restored = crate::dns::restore_dns_snapshot(snapshot);
                                restored.success.then_some(()).ok_or_else(|| {
                                    format!("snapshot restore failed: {:?}", restored.error)
                                })
                            },
                            || crate::dns::clear_dns_restore_snapshot(&app_for_cleanup),
                        )
                    } else {
                        Ok(())
                    }
                },
            )
        })
        .await
        .map_err(|error| {
            format!("DNS candidate apply failed ({reason}); {rollback_failure_detail}; {error}")
        })?;
        crate::engine::manager::set_kill_switch_enabled(false);

        Err(format!(
            "DNS candidate apply failed ({reason}) AND rollback failed: {rollback_failure_detail}."
        ))
    }
}

#[cfg(test)]
mod readiness_gate_tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex as StdMutex};

    #[derive(Default)]
    struct Effects {
        candidate_stopped: bool,
    }

    struct Candidate(Arc<StdMutex<Effects>>);

    fn previous_applied_config() -> AppliedDnsConfig {
        let verified = verify_dns_config(
            DnsConfigCandidate {
                enabled: true,
                protocol: "doh".into(),
                provider: Some("cloudflare".into()),
                adblock: true,
                cache_enabled: true,
                socks5: None,
                kill_switch: true,
                health_check_targets: vec!["github.com".into()],
            },
            DnsConfigRevision(41),
        )
        .unwrap();
        let old_endpoint = SocketAddr::from(([127, 0, 0, 1], 5300));
        let ownership = crate::dns::firewall_plan::build_kill_switch_plan(
            "installation",
            "transaction-instance",
            verified.revision,
            &verified.fingerprint,
            crate::dns::firewall_plan::FirewallPlatform::Windows,
            true,
        )
        .ownership;
        AppliedDnsConfig {
            verified: verified.clone(),
            forwarder_identity: Some(DnsForwarderIdentity {
                installation_id: "installation".into(),
                instance_id: "transaction-instance".into(),
                generation: 3,
                revision: verified.revision,
                fingerprint: verified.fingerprint.clone(),
                process_id: Some(1234),
                local_endpoint: old_endpoint,
            }),
            local_endpoint: Some(old_endpoint),
            kill_switch_ownership: Some(ownership),
            applied_at: SystemTime::UNIX_EPOCH,
            verification: DnsAppliedVerification::LocalReadinessPassed,
        }
    }

    #[tokio::test]
    async fn require_forwarder_readiness_accepts_ready_without_stopping() {
        let effects = Arc::new(StdMutex::new(Effects::default()));
        let candidate = Candidate(effects.clone());
        let result = require_forwarder_readiness(true, candidate, |candidate| async move {
            candidate.0.lock().unwrap().candidate_stopped = true;
        })
        .await;
        assert!(result.is_ok());
        assert!(!effects.lock().unwrap().candidate_stopped);
    }

    #[tokio::test]
    async fn require_forwarder_readiness_rejects_unready_and_stops_candidate_once() {
        let stop_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stop_calls_cb = stop_calls.clone();
        let effects = Arc::new(StdMutex::new(Effects::default()));
        let candidate = Candidate(effects.clone());
        let result = require_forwarder_readiness(false, candidate, move |candidate| async move {
            stop_calls_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            candidate.0.lock().unwrap().candidate_stopped = true;
        })
        .await;
        assert!(result.is_err());
        assert!(effects.lock().unwrap().candidate_stopped);
        assert_eq!(stop_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn snapshot_restore_failure_preserves_snapshot() {
        let clear_called = StdMutex::new(false);
        let result = restore_snapshot_verified(
            || Err("restore failed".into()),
            || {
                *clear_called.lock().unwrap() = true;
                Ok(())
            },
        );
        assert!(result.is_err());
        assert!(!*clear_called.lock().unwrap());
    }

    #[test]
    fn snapshot_clear_failure_is_reported() {
        let result = restore_snapshot_verified(|| Ok(()), || Err("clear denied".into()));
        assert!(matches!(result, Err(error) if error.contains("clear denied")));
    }

    #[test]
    fn rollback_stores_new_forwarder_generation() {
        let restored = build_restored_applied_config(
            &previous_applied_config(),
            9,
            SocketAddr::from(([127, 0, 0, 1], 5400)),
        )
        .unwrap();
        assert_eq!(restored.forwarder_identity.unwrap().generation, 9);
    }

    #[test]
    fn rollback_stores_new_local_endpoint() {
        let endpoint = SocketAddr::from(([127, 0, 0, 1], 5400));
        let restored =
            build_restored_applied_config(&previous_applied_config(), 9, endpoint).unwrap();
        assert_eq!(restored.local_endpoint, Some(endpoint));
        assert_eq!(
            restored.local_endpoint,
            restored
                .forwarder_identity
                .as_ref()
                .map(|identity| identity.local_endpoint)
        );
    }

    #[test]
    fn rollback_preserves_previous_verified_config() {
        let previous = previous_applied_config();
        let restored =
            build_restored_applied_config(&previous, 9, SocketAddr::from(([127, 0, 0, 1], 5400)))
                .unwrap();
        assert_eq!(restored.verified, previous.verified);
    }

    #[test]
    fn rollback_preserves_kill_switch_ownership() {
        let previous = previous_applied_config();
        let restored =
            build_restored_applied_config(&previous, 9, SocketAddr::from(([127, 0, 0, 1], 5400)))
                .unwrap();
        assert_eq!(
            restored.kill_switch_ownership,
            previous.kill_switch_ownership
        );
    }

    #[test]
    fn rollback_refreshes_applied_at() {
        let previous = previous_applied_config();
        let restored =
            build_restored_applied_config(&previous, 9, SocketAddr::from(([127, 0, 0, 1], 5400)))
                .unwrap();
        assert!(restored.applied_at > previous.applied_at);
        assert_eq!(
            restored.verification,
            DnsAppliedVerification::LocalReadinessPassed
        );
    }

    #[test]
    fn rollback_success_never_restores_stale_identity() {
        let previous = previous_applied_config();
        let restored =
            build_restored_applied_config(&previous, 9, SocketAddr::from(([127, 0, 0, 1], 5400)))
                .unwrap();
        assert_ne!(restored.forwarder_identity, previous.forwarder_identity);
        assert_eq!(
            restored.forwarder_identity.as_ref().unwrap().process_id,
            None
        );
        assert_eq!(
            restored.forwarder_identity.as_ref().unwrap().instance_id,
            "transaction-instance"
        );
    }

    fn identical_requested_config(previous: &AppliedDnsConfig) -> VerifiedDnsConfig {
        let mut requested = previous.verified.clone();
        requested.revision = DnsConfigRevision(99);
        requested
    }

    #[test]
    fn reusable_applied_config_matches_only_identical_ready_active_candidate() {
        let previous = previous_applied_config();
        let requested = identical_requested_config(&previous);

        // Identical active candidate reuses existing generation.
        let (_, _, identity) = reusable_applied_config(&requested, Some(&previous), true).unwrap();
        assert_eq!(identity.generation, 3);

        // Inactive forwarder cannot be reused.
        assert!(reusable_applied_config(&requested, Some(&previous), false).is_none());

        // Unready forwarder cannot be reused even when config matches.
        assert!(!should_reuse_forwarder(true, false));

        // Any behavioral change invalidates reuse.
        let mut changed_adblock = identical_requested_config(&previous);
        changed_adblock.adblock = !changed_adblock.adblock;
        assert!(reusable_applied_config(&changed_adblock, Some(&previous), true).is_none());

        let mut changed_ks = identical_requested_config(&previous);
        changed_ks.kill_switch = !changed_ks.kill_switch;
        assert!(reusable_applied_config(&changed_ks, Some(&previous), true).is_none());

        let mut changed_proto = identical_requested_config(&previous);
        changed_proto.protocol = crate::dns::DnsProtocol::Dot;
        assert!(reusable_applied_config(&changed_proto, Some(&previous), true).is_none());
    }

    struct RecordingFirewallExecutor {
        events: StdMutex<Vec<String>>,
    }

    impl FirewallExecutor for RecordingFirewallExecutor {
        fn execute(
            &self,
            step: &crate::dns::firewall_plan::FirewallStep,
        ) -> Result<(), crate::dns::firewall_plan::FirewallExecutionError> {
            let entry = match step {
                crate::dns::firewall_plan::FirewallStep::AddRule(spec) => {
                    format!("add:{}", spec.name)
                }
                crate::dns::firewall_plan::FirewallStep::RemoveRule(spec) => {
                    format!("remove:{}", spec.name)
                }
            };
            self.events.lock().unwrap().push(entry);
            Ok(())
        }
    }

    #[test]
    fn kill_switch_on_to_on_removes_previous_revision_rules_after_metadata_save() {
        let prev = previous_applied_config();
        let prev_ownership = prev.kill_switch_ownership.unwrap();
        let r2 = verify_dns_config(
            DnsConfigCandidate {
                enabled: true,
                protocol: "doh".into(),
                provider: Some("google".into()),
                adblock: false,
                cache_enabled: true,
                socks5: None,
                kill_switch: true,
                health_check_targets: Vec::new(),
            },
            DnsConfigRevision(42),
        )
        .unwrap();
        let new_plan = crate::dns::firewall_plan::build_kill_switch_plan(
            "installation",
            "transaction-instance-2",
            r2.revision,
            &r2.fingerprint,
            crate::dns::firewall_plan::FirewallPlatform::Windows,
            true,
        );
        let executor = RecordingFirewallExecutor {
            events: StdMutex::new(Vec::new()),
        };
        let saved_rev = StdMutex::new(None);
        transition_kill_switch_rules(
            &executor,
            &new_plan,
            true,
            Some(&prev_ownership),
            |ownership| {
                executor
                    .events
                    .lock()
                    .unwrap()
                    .push(format!("save_meta:r{}", ownership.revision.get()));
                *saved_rev.lock().unwrap() = Some(ownership.revision.get());
                Ok(())
            },
            || Ok(()),
        )
        .unwrap();
        let events = executor.events.lock().unwrap();
        let save_idx = events.iter().position(|e| e == "save_meta:r42").unwrap();
        let remove_idx = events
            .iter()
            .position(|e| e.starts_with("remove:") && e.contains("r41"))
            .unwrap();
        assert!(save_idx < remove_idx);
        assert_eq!(
            events
                .iter()
                .filter(|e| e.starts_with("remove:") && e.contains("r41"))
                .count(),
            4
        );
        assert_eq!(*saved_rev.lock().unwrap(), Some(42));
    }

    #[test]
    fn kill_switch_on_to_off_removes_rules_and_clears_metadata() {
        let prev = previous_applied_config();
        let prev_ownership = prev.kill_switch_ownership.unwrap();
        let disabled_plan = crate::dns::firewall_plan::build_kill_switch_plan(
            "installation",
            "transaction-instance-2",
            DnsConfigRevision(42),
            &prev.verified.fingerprint,
            crate::dns::firewall_plan::FirewallPlatform::Windows,
            false,
        );
        let executor = RecordingFirewallExecutor {
            events: StdMutex::new(Vec::new()),
        };
        let cleared = AtomicBool::new(false);
        transition_kill_switch_rules(
            &executor,
            &disabled_plan,
            false,
            Some(&prev_ownership),
            |_| Ok(()),
            || {
                cleared.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .unwrap();
        assert!(cleared.load(Ordering::SeqCst));
        assert_eq!(executor.events.lock().unwrap().len(), 4);
    }

    #[test]
    fn disable_removes_kill_switch_before_restoring_isp_dns_and_aborts_on_failure() {
        let order = StdMutex::new(Vec::new());
        disable_kill_switch_then_restore_dns(
            || {
                order.lock().unwrap().push("remove_ks");
                Ok(())
            },
            || {
                order.lock().unwrap().push("restore_dns");
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(*order.lock().unwrap(), vec!["remove_ks", "restore_dns"]);

        let restored = AtomicBool::new(false);
        let err = disable_kill_switch_then_restore_dns(
            || Err("ks failed".into()),
            || {
                restored.store(true, Ordering::SeqCst);
                Ok(())
            },
        );
        assert!(err.is_err());
        assert!(!restored.load(Ordering::SeqCst));
    }

    #[test]
    fn select_restore_snapshot_prefers_persisted_isp_snapshot_over_loopback_handle() {
        let isp = vec![NetworkAdapter {
            name: "eth0".into(),
            current_primary_dns: Some("192.168.1.1".into()),
            current_secondary_dns: None,
            is_dhcp: true,
            current_primary_dns_v6: None,
            current_secondary_dns_v6: None,
            is_dhcp_v6: true,
            device: Some("eth0".into()),
        }];
        let loopback = vec![NetworkAdapter {
            name: "eth0".into(),
            current_primary_dns: Some("127.0.0.1".into()),
            current_secondary_dns: None,
            is_dhcp: false,
            current_primary_dns_v6: Some("::1".into()),
            current_secondary_dns_v6: None,
            is_dhcp_v6: false,
            device: Some("eth0".into()),
        }];
        let chosen = select_restore_snapshot(Some(&isp), &loopback);
        assert_eq!(
            chosen[0].current_primary_dns.as_deref(),
            Some("192.168.1.1")
        );
    }

    #[test]
    fn rollback_cache_builder_restores_previous_verified_settings() {
        let prev = previous_applied_config();
        let settings = dns_settings_from_verified(&prev.verified);
        assert_eq!(settings.protocol, "doh");
        assert!(settings.adblock);
        assert!(settings.cache);
        assert!(settings.socks5_proxy.is_empty());
        assert_eq!(settings.health_check_targets, vec!["github.com"]);
    }

    struct ScriptedFirewallExecutor {
        events: StdMutex<Vec<String>>,
        apply_result: Option<crate::dns::firewall_plan::FirewallExecutionError>,
        remove_results: StdMutex<std::collections::VecDeque<Result<(), String>>>,
    }

    impl FirewallExecutor for ScriptedFirewallExecutor {
        fn execute(
            &self,
            _step: &crate::dns::firewall_plan::FirewallStep,
        ) -> Result<(), crate::dns::firewall_plan::FirewallExecutionError> {
            Ok(())
        }

        fn apply_plan(
            &self,
            plan: &KillSwitchPlan,
        ) -> Result<
            Vec<crate::dns::firewall_plan::FirewallStep>,
            crate::dns::firewall_plan::FirewallExecutionError,
        > {
            self.events
                .lock()
                .unwrap()
                .push(format!("apply:r{}", plan.ownership.revision.get()));
            if let Some(ref err) = self.apply_result {
                return Err(match err {
                    crate::dns::firewall_plan::FirewallExecutionError::CommandFailed(s) => {
                        crate::dns::firewall_plan::FirewallExecutionError::CommandFailed(s.clone())
                    }
                    crate::dns::firewall_plan::FirewallExecutionError::PartialApplyFailed {
                        step_index,
                        reason,
                    } => crate::dns::firewall_plan::FirewallExecutionError::PartialApplyFailed {
                        step_index: *step_index,
                        reason: reason.clone(),
                    },
                    crate::dns::firewall_plan::FirewallExecutionError::PartialApplyRollbackFailed {
                        step_index,
                        apply_reason,
                        rollback_failures,
                    } => crate::dns::firewall_plan::FirewallExecutionError::PartialApplyRollbackFailed {
                        step_index: *step_index,
                        apply_reason: apply_reason.clone(),
                        rollback_failures: rollback_failures.clone(),
                    },
                    other => {
                        crate::dns::firewall_plan::FirewallExecutionError::CommandFailed(
                            other.to_string(),
                        )
                    }
                });
            }
            Ok(plan.apply_steps.clone())
        }

        fn remove_plan(
            &self,
            plan: &KillSwitchPlan,
        ) -> Result<(), crate::dns::firewall_plan::FirewallExecutionError> {
            self.events
                .lock()
                .unwrap()
                .push(format!("remove:r{}", plan.ownership.revision.get()));
            match self.remove_results.lock().unwrap().pop_front() {
                Some(Err(msg)) => Err(
                    crate::dns::firewall_plan::FirewallExecutionError::RemovalFailed {
                        failures: vec![msg],
                    },
                ),
                _ => Ok(()),
            }
        }
    }

    fn make_plan_for_rev(rev: u64) -> KillSwitchPlan {
        crate::dns::firewall_plan::build_kill_switch_plan(
            "installation",
            &format!("transaction-instance-{rev}"),
            DnsConfigRevision(rev),
            &crate::dns::runtime_config::DnsConfigFingerprint(format!("fp-{rev}")),
            crate::dns::firewall_plan::FirewallPlatform::Windows,
            true,
        )
    }

    #[test]
    fn off_to_on_clean_apply_failure_clears_phantom_metadata() {
        use crate::dns::firewall_plan::FirewallExecutionError;

        let new_plan = make_plan_for_rev(50);
        let cleared = AtomicBool::new(false);
        let exec = ScriptedFirewallExecutor {
            events: StdMutex::new(Vec::new()),
            apply_result: Some(FirewallExecutionError::CommandFailed("denied".into())),
            remove_results: StdMutex::new(std::collections::VecDeque::new()),
        };
        let err = transition_kill_switch_rules(
            &exec,
            &new_plan,
            true,
            None,
            |_| Ok(()),
            || {
                cleared.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(cleared.load(Ordering::SeqCst));
        assert!(!err.1);

        let cleared_partial = AtomicBool::new(false);
        let exec_partial = ScriptedFirewallExecutor {
            events: StdMutex::new(Vec::new()),
            apply_result: Some(FirewallExecutionError::PartialApplyFailed {
                step_index: 1,
                reason: "boom".into(),
            }),
            remove_results: StdMutex::new(std::collections::VecDeque::new()),
        };
        let _ = transition_kill_switch_rules(
            &exec_partial,
            &new_plan,
            true,
            None,
            |_| Ok(()),
            || {
                cleared_partial.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(cleared_partial.load(Ordering::SeqCst));

        // PartialApplyRollbackFailed MUST preserve metadata so startup recovery can clean up.
        let cleared_unclean = AtomicBool::new(false);
        let exec_unclean = ScriptedFirewallExecutor {
            events: StdMutex::new(Vec::new()),
            apply_result: Some(FirewallExecutionError::PartialApplyRollbackFailed {
                step_index: 1,
                apply_reason: "boom".into(),
                rollback_failures: vec!["stuck".into()],
            }),
            remove_results: StdMutex::new(std::collections::VecDeque::new()),
        };
        let _ = transition_kill_switch_rules(
            &exec_unclean,
            &new_plan,
            true,
            None,
            |_| Ok(()),
            || {
                cleared_unclean.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(!cleared_unclean.load(Ordering::SeqCst));
    }

    #[test]
    fn on_to_on_prev_remove_failure_rolls_back_new_plan_and_restores_prev_metadata() {
        let prev = make_plan_for_rev(41);
        let next = make_plan_for_rev(42);
        let saved_revs = StdMutex::new(Vec::new());
        let exec = ScriptedFirewallExecutor {
            events: StdMutex::new(Vec::new()),
            apply_result: None,
            remove_results: StdMutex::new(std::collections::VecDeque::from([
                Err("old remove failed".into()),
                Ok(()),
            ])),
        };
        let (msg, prev_still_active) = transition_kill_switch_rules(
            &exec,
            &next,
            true,
            Some(&prev.ownership),
            |ownership| {
                saved_revs.lock().unwrap().push(ownership.revision.get());
                Ok(())
            },
            || Ok(()),
        )
        .unwrap_err();
        assert!(msg.contains("rolled back"));
        assert!(prev_still_active);
        assert_eq!(
            *exec.events.lock().unwrap(),
            vec!["apply:r42", "remove:r41", "remove:r42"]
        );
        assert_eq!(*saved_revs.lock().unwrap(), vec![42, 41]);
    }
}
