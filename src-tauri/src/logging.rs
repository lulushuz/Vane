use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter};
use tracing::Subscriber;
use tracing_subscriber::layer::Context;
use tracing_subscriber::prelude::*;
use tracing_subscriber::{EnvFilter, Layer};

const MAX_RECENT_LOGS: usize = 500;
pub(crate) const DEFAULT_LOG_FILTER: &str = "warn,vane_lib=info,vane_dpi=info";

#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ReplayLogEntry {
    Raw {
        #[serde(rename = "timestampMs")]
        timestamp_ms: u64,
        line: String,
    },
    Structured(crate::ipc::StructuredLogEvent),
}

struct LogRingBuffer(VecDeque<ReplayLogEntry>);

impl LogRingBuffer {
    const fn new() -> Self {
        Self(VecDeque::new())
    }

    fn push(&mut self, entry: ReplayLogEntry) {
        if self.0.len() >= MAX_RECENT_LOGS {
            self.0.pop_front();
        }
        self.0.push_back(entry);
    }

    fn entries(&self) -> Vec<ReplayLogEntry> {
        self.0.iter().cloned().collect()
    }

    fn clear(&mut self) {
        self.0.clear();
    }
}

static APP_HANDLE: Mutex<Option<AppHandle>> = Mutex::new(None);
static RECENT_LOGS: Mutex<LogRingBuffer> = Mutex::new(LogRingBuffer::new());

// Guarantees the subscriber is only ever installed once, even if run() is
// somehow invoked more than once.  A second call to try_init() in release
// builds running as Administrator causes a silent crash; OnceLock prevents it.
static LOG_INIT: OnceLock<()> = OnceLock::new();

pub fn set_app_handle(handle: AppHandle) {
    if let Ok(mut guard) = APP_HANDLE.lock() {
        *guard = Some(handle);
    }
}

fn push_recent_log(entry: ReplayLogEntry) {
    if let Ok(mut guard) = RECENT_LOGS.lock() {
        guard.push(entry);
    }
}

pub(crate) fn record_raw_log(line: String) {
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    push_recent_log(ReplayLogEntry::Raw { timestamp_ms, line });
}

pub(crate) fn try_record_raw_log(line: String) {
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    if let Ok(mut guard) = RECENT_LOGS.try_lock() {
        guard.push(ReplayLogEntry::Raw { timestamp_ms, line });
    }
}

pub(crate) fn clear_recent_logs() {
    if let Ok(mut guard) = RECENT_LOGS.lock() {
        guard.clear();
    }
}

pub(crate) fn record_structured_log(event: crate::ipc::StructuredLogEvent) {
    push_recent_log(ReplayLogEntry::Structured(event));
}

pub(crate) fn recent_logs() -> Vec<ReplayLogEntry> {
    RECENT_LOGS
        .lock()
        .map(|guard| guard.entries())
        .unwrap_or_default()
}

pub fn emit_structured_log_global(event: crate::ipc::StructuredLogEvent) {
    let handle = APP_HANDLE.lock().ok().and_then(|guard| guard.clone());
    if let Some(handle) = handle {
        crate::ipc::emit_structured_log(&handle, event);
        return;
    }
    record_structured_log(event);
}

struct FrontendTracingLayer;

impl<S> Layer<S> for FrontendTracingLayer
where
    S: Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        struct EventVisitor {
            message: String,
            structured: bool,
        }
        impl tracing::field::Visit for EventVisitor {
            fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
                if field.name() == "structured" && value {
                    self.structured = true;
                }
            }
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                if field.name() == "message" {
                    self.message = value.to_string();
                }
            }
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.message = format!("{:?}", value);
                }
            }
        }

        let mut visitor = EventVisitor {
            message: String::new(),
            structured: false,
        };
        event.record(&mut visitor);

        // Structured runtime events are emitted on `log_structured`; avoid duplicating raw strings on `log_batch`.
        if visitor.structured {
            return;
        }

        let metadata = event.metadata();
        let target = metadata.target();

        // Module path'e göre kategori etiketi belirle
        let tag = if target.contains("engine")
            || target.contains("manager")
            || target.contains("process")
        {
            "MOTOR"
        } else if target.contains("adblock") {
            "ADBLOCK"
        } else if target.contains("dns")
            || target.contains("forwarder")
            || target.contains("resolver")
        {
            "DNS"
        } else if target.contains("sanitizer") || target.contains("privilege") {
            "GÜVENLİK"
        } else if target.contains("updater") || target.contains("update") {
            "GÜNCELLEME"
        } else if target.contains("autostart")
            || target.contains("watcher")
            || target.contains("network")
        {
            "SİSTEM"
        } else {
            match *metadata.level() {
                tracing::Level::ERROR => "HATA",
                tracing::Level::WARN => "UYARI",
                _ => "SİSTEM",
            }
        };

        if !visitor.message.is_empty() {
            let log_line = format!("[{}] {}", tag, visitor.message);
            record_raw_log(log_line.clone());
            let handle = APP_HANDLE.lock().ok().and_then(|guard| guard.clone());
            if let Some(handle) = handle {
                let _ = handle.emit("log_batch", vec![log_line]);
            }
        }
    }
}

fn build_env_filter() -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER))
}

/// Installs the global tracing subscriber exactly once.
///
/// The `OnceLock` guard prevents a second call from panicking / crashing in
/// release builds where `set_global_default` returns an error instead of a
/// no-op.
pub fn init_logging() {
    LOG_INIT.get_or_init(|| {
        let _ = tracing_subscriber::registry()
            .with(build_env_filter())
            .with(FrontendTracingLayer)
            .with(tracing_subscriber::fmt::layer())
            .try_init();
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct CaptureTargets(Arc<Mutex<Vec<String>>>);

    impl<S> Layer<S> for CaptureTargets
    where
        S: Subscriber,
    {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
            let meta = event.metadata();
            if let Ok(mut guard) = self.0.lock() {
                guard.push(format!("{}:{}", meta.level(), meta.target()));
            }
        }
    }

    #[test]
    fn default_env_filter_blocks_third_party_debug_and_info_but_keeps_warn_and_app_info() {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry()
            .with(EnvFilter::new(DEFAULT_LOG_FILTER))
            .with(CaptureTargets(captured.clone()));

        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!(target: "hickory_net::xfer", "noisy debug");
            tracing::info!(target: "hickory_net::xfer", "noisy info");
            tracing::warn!(target: "hickory_net::xfer", "real warning");
            tracing::error!(target: "hickory_resolver::lookup_ip", "real error");
            tracing::info!(target: "vane_lib::dns::forwarder", "app info");
            tracing::debug!(target: "vane_lib::dns::forwarder", "app debug");
        });

        let events = captured.lock().unwrap().clone();
        assert_eq!(
            events,
            vec![
                "WARN:hickory_net::xfer",
                "ERROR:hickory_resolver::lookup_ip",
                "INFO:vane_lib::dns::forwarder",
            ]
        );
    }

    #[test]
    fn ring_buffer_caps_at_500_entries_and_preserves_order() {
        let mut buf = LogRingBuffer::new();
        for i in 0..550 {
            buf.push(ReplayLogEntry::Raw {
                timestamp_ms: i,
                line: format!("line-{i}"),
            });
        }
        let entries = buf.entries();
        assert_eq!(entries.len(), 500);
        match entries.first().unwrap() {
            ReplayLogEntry::Raw { timestamp_ms, line } => {
                assert_eq!(*timestamp_ms, 50);
                assert_eq!(line, "line-50");
            }
            _ => panic!("expected Raw entry"),
        }
        match entries.last().unwrap() {
            ReplayLogEntry::Raw { timestamp_ms, line } => {
                assert_eq!(*timestamp_ms, 549);
                assert_eq!(line, "line-549");
            }
            _ => panic!("expected Raw entry"),
        }
    }

    #[test]
    fn ring_buffer_clear_empties_all_entries() {
        let mut buf = LogRingBuffer::new();
        buf.push(ReplayLogEntry::Raw {
            timestamp_ms: 1,
            line: "first".into(),
        });
        buf.push(ReplayLogEntry::Raw {
            timestamp_ms: 2,
            line: "second".into(),
        });
        assert_eq!(buf.entries().len(), 2);
        buf.clear();
        assert!(buf.entries().is_empty());
    }
}
