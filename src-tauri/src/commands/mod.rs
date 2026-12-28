// ─── Macro: Map Mutex lock error to EngineError ────────────────────────────
macro_rules! lock_or_err {
    ($mutex:expr) => {
        $mutex
            .lock()
            .map_err(|_| crate::engine::EngineError::IoError("Config lock poisoned".into()))
    };
}

mod bypass;
mod dns;
mod engine;
mod presets;
mod system;

pub use bypass::*;
pub(crate) use bypass::{sync_bypass_config_inner, BypassSyncRequest};

pub use dns::*;
pub(crate) use dns::{
    apply_dns_settings_inner, set_dns_watchdog_inner, start_dns_forwarder_runtime,
    stop_doh_forwarder_inner, sync_dns_settings_inner, DnsSyncRequest,
};

pub(crate) use engine::start_engine_with_dns_guard_inner;
pub use engine::*;

pub use presets::*;

pub use system::*;
