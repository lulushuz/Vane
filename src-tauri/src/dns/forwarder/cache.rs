use hickory_resolver::proto::op::{Message, ResponseCode};
use hickory_resolver::proto::serialize::binary::{BinDecodable, BinEncodable};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};

use super::doh::DoHEndpoint;

pub(super) fn should_cache_dns_response(message: &Message) -> bool {
    matches!(
        message.metadata.response_code,
        ResponseCode::NoError | ResponseCode::NXDomain
    )
}

// ─── DNS CACHE ───
static CACHE_EPOCH: OnceLock<std::time::Instant> = OnceLock::new();

fn monotonic_secs_since_epoch(now: std::time::Instant) -> u64 {
    let epoch = CACHE_EPOCH.get_or_init(std::time::Instant::now);
    now.saturating_duration_since(*epoch).as_secs()
}

struct CacheEntry {
    response_bytes: bytes::Bytes,
    stored_at: std::time::Instant,
    expires_at: std::time::Instant,
    last_used_secs: AtomicU64,
}

static DNS_CACHE: RwLock<Option<HashMap<String, CacheEntry>>> = RwLock::new(None);
pub(super) static LAST_DNS_ENDPOINT: RwLock<Option<DoHEndpoint>> = RwLock::new(None);

pub fn init_dns_cache() {
    if let Ok(mut guard) = DNS_CACHE.write() {
        if guard.is_none() {
            *guard = Some(HashMap::new());
        }
    }
}

pub fn clear_dns_cache() {
    if let Ok(mut guard) = DNS_CACHE.write() {
        if let Some(cache) = guard.as_mut() {
            cache.clear();
        }
    }
}

pub(super) fn get_cached_dns(key: &str) -> Option<bytes::Bytes> {
    let guard = DNS_CACHE.read().ok()?;
    let cache = guard.as_ref()?;
    let now = std::time::Instant::now();
    let entry = cache.get(key)?;
    if now >= entry.expires_at {
        return None;
    }
    entry
        .last_used_secs
        .store(monotonic_secs_since_epoch(now), Ordering::Relaxed);
    let elapsed = now
        .saturating_duration_since(entry.stored_at)
        .as_secs()
        .min(u32::MAX as u64) as u32;
    let mut message = Message::from_bytes(&entry.response_bytes).ok()?;
    for record in &mut message.answers {
        record.ttl = record.ttl.saturating_sub(elapsed);
    }
    for record in &mut message.authorities {
        record.ttl = record.ttl.saturating_sub(elapsed);
    }
    for record in &mut message.additionals {
        record.ttl = record.ttl.saturating_sub(elapsed);
    }
    message.to_bytes().ok().map(bytes::Bytes::from)
}

pub(super) fn set_cached_dns(key: String, response_bytes: bytes::Bytes, ttl: u32) {
    if let Ok(mut guard) = DNS_CACHE.write() {
        if let Some(ref mut cache) = *guard {
            let now = std::time::Instant::now();
            cache.retain(|_, entry| entry.expires_at > now);
            if cache.len() >= 5000 {
                if let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used_secs.load(Ordering::Relaxed))
                    .map(|(key, _)| key.clone())
                {
                    cache.remove(&oldest);
                }
            }
            let expires_at = now + std::time::Duration::from_secs(ttl.max(1) as u64);
            cache.insert(
                key,
                CacheEntry {
                    response_bytes,
                    stored_at: now,
                    expires_at,
                    last_used_secs: AtomicU64::new(monotonic_secs_since_epoch(now)),
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::op::OpCode;

    #[test]
    fn dns_cache_only_stores_noerror_and_nxdomain() {
        let mut msg = Message::response(1, OpCode::Query);
        msg.metadata.response_code = ResponseCode::NoError;
        assert!(should_cache_dns_response(&msg));
        msg.metadata.response_code = ResponseCode::NXDomain;
        assert!(should_cache_dns_response(&msg));
        msg.metadata.response_code = ResponseCode::ServFail;
        assert!(!should_cache_dns_response(&msg));
        msg.metadata.response_code = ResponseCode::Refused;
        assert!(!should_cache_dns_response(&msg));
    }
}
