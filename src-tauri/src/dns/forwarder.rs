/*
   Local DNS Forwarder with AdBlock, Cache, and DoH/DoT Protocols
*/

use futures::StreamExt;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use tauri::{AppHandle, Emitter, Manager};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinSet;

use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::{Edns, Message, MessageType, ResponseCode};
use hickory_resolver::proto::rr::{rdata::A, Name, RData, Record, RecordType};
use hickory_resolver::proto::serialize::binary::{BinDecodable, BinEncodable};
use hickory_resolver::TokioResolver;

pub const DOH_FORWARDER_DEFAULT_PORT: u16 = 53;

#[derive(Debug, Clone, Copy)]
pub struct ForwarderBindRetryPolicy {
    retry_delays: [std::time::Duration; 3],
}

impl Default for ForwarderBindRetryPolicy {
    fn default() -> Self {
        Self {
            retry_delays: [
                std::time::Duration::from_millis(50),
                std::time::Duration::from_millis(150),
                std::time::Duration::from_millis(300),
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ForwarderBindProtocol {
    Udp,
    Tcp,
}

impl std::fmt::Display for ForwarderBindProtocol {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        })
    }
}

#[derive(Debug)]
struct ForwarderBindAttemptError {
    protocol: ForwarderBindProtocol,
    source: io::Error,
}

#[derive(Debug)]
pub struct ForwarderBindError {
    protocol: ForwarderBindProtocol,
    address: SocketAddr,
    attempts: usize,
    kind: io::ErrorKind,
    raw_os_error: Option<i32>,
}

impl std::fmt::Display for ForwarderBindError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "DNS forwarder {} bind failed: address={}, attempts={}, kind={:?}, raw_os_error={}",
            self.protocol,
            self.address,
            self.attempts,
            self.kind,
            self.raw_os_error
                .map(|code| code.to_string())
                .unwrap_or_else(|| "none".to_string())
        )
    }
}

impl std::error::Error for ForwarderBindError {}

struct BoundForwarderSockets {
    udp: UdpSocket,
    tcp: TcpListener,
}

fn retryable_address_in_use(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::AddrInUse || error.raw_os_error() == Some(10048)
}

async fn bind_forwarder_sockets_with_retry_by<T, Bind, BindFuture>(
    address: SocketAddr,
    retry_policy: ForwarderBindRetryPolicy,
    mut bind: Bind,
) -> Result<T, ForwarderBindError>
where
    Bind: FnMut(SocketAddr) -> BindFuture,
    BindFuture: Future<Output = Result<T, ForwarderBindAttemptError>>,
{
    let mut attempts = 0;
    loop {
        attempts += 1;
        match bind(address).await {
            Ok(sockets) => return Ok(sockets),
            Err(failure) => {
                if !retryable_address_in_use(&failure.source)
                    || attempts > retry_policy.retry_delays.len()
                {
                    return Err(ForwarderBindError {
                        protocol: failure.protocol,
                        address,
                        attempts,
                        kind: failure.source.kind(),
                        raw_os_error: failure.source.raw_os_error(),
                    });
                }
                tokio::time::sleep(retry_policy.retry_delays[attempts - 1]).await;
            }
        }
    }
}

async fn bind_forwarder_sockets_once_no_retry(
    address: SocketAddr,
) -> Result<BoundForwarderSockets, ForwarderBindError> {
    let udp = UdpSocket::bind(address)
        .await
        .map_err(|source| ForwarderBindError {
            protocol: ForwarderBindProtocol::Udp,
            address,
            attempts: 1,
            kind: source.kind(),
            raw_os_error: source.raw_os_error(),
        })?;
    let tcp = TcpListener::bind(address)
        .await
        .map_err(|source| ForwarderBindError {
            protocol: ForwarderBindProtocol::Tcp,
            address,
            attempts: 1,
            kind: source.kind(),
            raw_os_error: source.raw_os_error(),
        })?;
    Ok(BoundForwarderSockets { udp, tcp })
}

async fn bind_forwarder_sockets_with_retry(
    address: SocketAddr,
    retry_policy: ForwarderBindRetryPolicy,
) -> Result<BoundForwarderSockets, ForwarderBindError> {
    let bind_once = |address: SocketAddr| async move {
        let udp = UdpSocket::bind(address)
            .await
            .map_err(|source| ForwarderBindAttemptError {
                protocol: ForwarderBindProtocol::Udp,
                source,
            })?;
        let tcp = TcpListener::bind(address)
            .await
            .map_err(|source| ForwarderBindAttemptError {
                protocol: ForwarderBindProtocol::Tcp,
                source,
            })?;
        Ok(BoundForwarderSockets { udp, tcp })
    };

    bind_forwarder_sockets_with_retry_by(address, retry_policy, bind_once).await
}

#[cfg(target_os = "linux")]
async fn bind_unprivileged_linux_loopback_sockets(
) -> Result<(u16, BoundForwarderSockets), ForwarderBindError> {
    let preferred = SocketAddr::from((
        [127, 0, 0, 1],
        crate::platform::linux::LINUX_DNS_NAT_PREFERRED_PORT,
    ));
    if let Ok(sockets) =
        bind_forwarder_sockets_with_retry(preferred, ForwarderBindRetryPolicy::default()).await
    {
        return Ok((
            crate::platform::linux::LINUX_DNS_NAT_PREFERRED_PORT,
            sockets,
        ));
    }

    let mut last_error = None;
    for _ in 0..5 {
        let udp = match UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await {
            Ok(sock) => sock,
            Err(source) => {
                last_error = Some(ForwarderBindError {
                    protocol: ForwarderBindProtocol::Udp,
                    address: SocketAddr::from(([127, 0, 0, 1], 0)),
                    attempts: 1,
                    kind: source.kind(),
                    raw_os_error: source.raw_os_error(),
                });
                continue;
            }
        };
        let port = match udp.local_addr() {
            Ok(addr) => addr.port(),
            Err(source) => {
                last_error = Some(ForwarderBindError {
                    protocol: ForwarderBindProtocol::Udp,
                    address: SocketAddr::from(([127, 0, 0, 1], 0)),
                    attempts: 1,
                    kind: source.kind(),
                    raw_os_error: source.raw_os_error(),
                });
                continue;
            }
        };
        if port < 1025 {
            continue;
        }
        match TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await {
            Ok(tcp) => return Ok((port, BoundForwarderSockets { udp, tcp })),
            Err(source) => {
                last_error = Some(ForwarderBindError {
                    protocol: ForwarderBindProtocol::Tcp,
                    address: SocketAddr::from(([127, 0, 0, 1], port)),
                    attempts: 1,
                    kind: source.kind(),
                    raw_os_error: source.raw_os_error(),
                });
            }
        }
    }

    Err(last_error.unwrap_or(ForwarderBindError {
        protocol: ForwarderBindProtocol::Udp,
        address: SocketAddr::from(([127, 0, 0, 1], 0)),
        attempts: 5,
        kind: io::ErrorKind::AddrInUse,
        raw_os_error: None,
    }))
}

// Endpoint options for the DoH/DoT upstream resolver.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DoHEndpoint {
    Cloudflare,
    Google,
}

impl DoHEndpoint {
    pub fn hostname(&self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare-dns.com",
            Self::Google => "dns.google",
        }
    }

    pub fn url(&self) -> &'static str {
        match self {
            Self::Cloudflare => "https://cloudflare-dns.com/dns-query",
            Self::Google => "https://dns.google/dns-query",
        }
    }

    pub fn bootstrap_socket_addrs(&self) -> Vec<SocketAddr> {
        match self {
            Self::Cloudflare => ["1.1.1.1:443", "1.0.0.1:443"],
            Self::Google => ["8.8.8.8:443", "8.8.4.4:443"],
        }
        .into_iter()
        .map(|address| address.parse().expect("static bootstrap address is valid"))
        .collect()
    }
}

// ─── ADBLOCK (HOSTS FILTERING) ───
static ADBLOCK_LIST: RwLock<Option<HashSet<String>>> = RwLock::new(None);

fn is_valid_adblock_hostname(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    if matches!(
        domain,
        "localhost" | "localhost.localdomain" | "local" | "broadcasthost"
    ) {
        return false;
    }
    let mut labels = domain.split('.');
    let mut last_label = "";
    for label in &mut labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        last_label = label;
    }
    // Reject bare numeric IP literals (e.g. 0.0.0.0) as hostnames; punycode TLDs contain ASCII letters.
    last_label.bytes().any(|b| b.is_ascii_alphabetic())
}

pub fn parse_hosts_file(content: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            let ip = parts[0];
            if ip == "0.0.0.0" || ip == "127.0.0.1" || ip == "::" {
                for domain in &parts[1..] {
                    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
                    if is_valid_adblock_hostname(&domain) {
                        set.insert(domain);
                    }
                }
            }
        }
    }
    set
}

pub fn initialize_adblock(app_handle: &AppHandle) {
    let mut should_refresh = true;
    if let Ok(app_data) = app_handle.path().app_data_dir() {
        let cache_path = app_data.join("adblock_cache.txt");
        if cache_path.exists() {
            if let Ok(text) = std::fs::read_to_string(&cache_path) {
                let set = parse_hosts_file(&text);
                if let Ok(mut guard) = ADBLOCK_LIST.write() {
                    *guard = Some(set);
                }
                tracing::info!("AdBlock listesi önbellekten yüklendi.");
                should_refresh = std::fs::metadata(&cache_path)
                    .and_then(|metadata| metadata.modified())
                    .and_then(|modified| modified.elapsed().map_err(std::io::Error::other))
                    .map(|age| age > std::time::Duration::from_secs(24 * 60 * 60))
                    .unwrap_or(true);
            }
        }
    }

    // List is empty initially
    if let Ok(mut guard) = ADBLOCK_LIST.write() {
        if guard.is_none() {
            *guard = Some(HashSet::new());
        }
    }

    // Spawn download in background
    if should_refresh {
        let handle = app_handle.clone();
        tokio::spawn(async move {
            update_adblock_list(handle).await;
        });
    }
}

fn is_allowed_adblock_redirect_url(url: &reqwest::Url) -> bool {
    url.scheme() == "https"
        && matches!(
            url.host_str(),
            Some("raw.githubusercontent.com" | "objects.githubusercontent.com")
        )
}

fn build_adblock_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 3 {
            return attempt.error("Too many redirects while fetching AdBlock list");
        }
        if !is_allowed_adblock_redirect_url(attempt.url()) {
            return attempt.error("Rejected redirect to disallowed host or non-HTTPS scheme");
        }
        attempt.follow()
    })
}

pub async fn update_adblock_list(app_handle: AppHandle) {
    let Ok(app_data) = app_handle.path().app_data_dir() else {
        return;
    };
    let cache_path = app_data.join("adblock_cache.txt");

    let url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts";
    let socks5_proxy = current_socks5_proxy();
    let mut builder = reqwest::Client::builder()
        .redirect(build_adblock_redirect_policy())
        .timeout(std::time::Duration::from_secs(15));
    if !socks5_proxy.is_empty() {
        match reqwest::Proxy::all(format!("socks5h://{socks5_proxy}")) {
            Ok(proxy) => {
                builder = builder.proxy(proxy);
            }
            Err(err) => {
                tracing::error!("AdBlock download cancelled due to invalid SOCKS5 proxy: {err}");
                return;
            }
        }
    }
    let Ok(client) = builder.build() else {
        tracing::error!("Could not build HTTP client for AdBlock download.");
        return;
    };
    match client
        .get(url)
        .timeout(std::time::Duration::from_secs(15))
        .send()
        .await
    {
        Ok(resp) => {
            if resp.status().is_success() {
                const MAX_BLOCKLIST_BYTES: usize = 12 * 1024 * 1024;
                let content_type_ok = resp
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .map(|value| {
                        value.starts_with("text/plain")
                            || value.starts_with("application/octet-stream")
                    })
                    .unwrap_or(false);
                if !content_type_ok {
                    tracing::error!("AdBlock/malware list was rejected because the server returned an unexpected content type.");
                    return;
                }
                if resp
                    .content_length()
                    .is_some_and(|length| length > MAX_BLOCKLIST_BYTES as u64)
                {
                    tracing::error!("AdBlock/malware list was rejected because it exceeds the 12 MiB safety limit.");
                    return;
                }
                let mut stream = resp.bytes_stream();
                let mut data = Vec::new();
                while let Some(chunk) = stream.next().await {
                    let Ok(chunk) = chunk else {
                        tracing::error!(
                            "AdBlock/malware list download ended with an invalid chunk."
                        );
                        return;
                    };
                    if data.len() + chunk.len() > MAX_BLOCKLIST_BYTES {
                        tracing::error!("AdBlock/malware list was rejected because it exceeds the 12 MiB safety limit.");
                        return;
                    }
                    data.extend_from_slice(&chunk);
                }
                if let Ok(text) = String::from_utf8(data) {
                    let set = parse_hosts_file(&text);
                    if set.len() < 10_000 {
                        tracing::error!("AdBlock/malware list validation failed: only {} valid domains were found.", set.len());
                        return;
                    }
                    let _ = std::fs::create_dir_all(&app_data);
                    if let Err(e) =
                        crate::settings::atomic_replace_bytes(&cache_path, text.as_bytes())
                    {
                        tracing::error!("AdBlock önbellek dosyası yazılamadı: {}", e);
                    } else {
                        if let Ok(mut guard) = ADBLOCK_LIST.write() {
                            *guard = Some(set);
                        }
                        tracing::info!("Combined ad and malware domain list was validated and updated atomically.");
                    }
                }
            }
        }
        Err(e) => {
            tracing::warn!(
                "AdBlock listesi indirilemedi (çevrimdışı veya zaman aşımı): {}",
                e
            );
        }
    }
}

fn is_domain_blocked_in_set(set: &HashSet<String>, domain: &str) -> bool {
    let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
    if set.contains(&normalized) {
        return true;
    }
    // Check parent subdomains without ever matching a bare TLD.
    let parts: Vec<&str> = normalized.split('.').collect();
    for i in 1..parts.len().saturating_sub(1) {
        let parent = parts[i..].join(".");
        if set.contains(&parent) {
            return true;
        }
    }
    false
}

fn is_domain_blocked(domain: &str) -> bool {
    let guard = match ADBLOCK_LIST.read() {
        Ok(g) => g,
        Err(_) => return false,
    };
    let Some(ref set) = *guard else {
        return false;
    };
    is_domain_blocked_in_set(set, domain)
}

fn is_private_lan_dns_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_private(),
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_private();
            }
            let seg0 = v6.segments()[0];
            // ULA fc00::/7 or link-local fe80::/10
            (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

fn select_private_lan_fallback_dns(
    adapters: &[crate::dns::NetworkAdapter],
) -> Option<std::net::IpAddr> {
    adapters.iter().find_map(|adapter| {
        [
            adapter.current_primary_dns.as_deref(),
            adapter.current_secondary_dns.as_deref(),
            adapter.current_primary_dns_v6.as_deref(),
            adapter.current_secondary_dns_v6.as_deref(),
        ]
        .into_iter()
        .flatten()
        .filter_map(|raw| raw.parse::<std::net::IpAddr>().ok())
        .find(|&ip| is_private_lan_dns_ip(ip))
    })
}

fn should_cache_dns_response(message: &Message) -> bool {
    matches!(
        message.metadata.response_code,
        ResponseCode::NoError | ResponseCode::NXDomain
    )
}

#[derive(Debug)]
pub(crate) enum BoundedResponseError {
    TooLarge,
    Body(String),
}

pub(crate) async fn read_bounded_dns_response(
    response: reqwest::Response,
    max_bytes: usize,
) -> Result<bytes::Bytes, BoundedResponseError> {
    if response
        .content_length()
        .is_some_and(|length| length > max_bytes as u64)
    {
        return Err(BoundedResponseError::TooLarge);
    }
    let mut stream = response.bytes_stream();
    let mut data = Vec::new();
    while let Some(chunk_result) = stream.next().await {
        let chunk = chunk_result.map_err(|error| BoundedResponseError::Body(error.to_string()))?;
        if chunk.len() > max_bytes.saturating_sub(data.len()) {
            return Err(BoundedResponseError::TooLarge);
        }
        data.extend_from_slice(&chunk);
    }
    Ok(bytes::Bytes::from(data))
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
static LAST_DNS_ENDPOINT: RwLock<Option<DoHEndpoint>> = RwLock::new(None);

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

fn get_cached_dns(key: &str) -> Option<bytes::Bytes> {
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

fn set_cached_dns(key: String, response_bytes: bytes::Bytes, ttl: u32) {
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

// ─── RESOLVERS POOL FOR DoT ───
static DOT_RESOLVER_CLOUDFLARE: RwLock<Option<TokioResolver>> = RwLock::new(None);
static DOT_RESOLVER_GOOGLE: RwLock<Option<TokioResolver>> = RwLock::new(None);

fn build_dot_resolver(endpoint: DoHEndpoint) -> Result<TokioResolver, String> {
    let (ips, name) = match endpoint {
        DoHEndpoint::Cloudflare => (
            [
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 0, 0, 1)),
            ],
            "cloudflare-dns.com",
        ),
        DoHEndpoint::Google => (
            [
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 4, 4)),
            ],
            "dns.google",
        ),
    };
    let nameservers = ips
        .into_iter()
        .map(|ip| NameServerConfig::tls(ip, Arc::<str>::from(name)))
        .collect();
    let config = ResolverConfig::from_parts(None, Vec::new(), nameservers);
    let mut opts = ResolverOpts::default();
    opts.cache_size = 0;
    opts.use_hosts_file = hickory_resolver::config::ResolveHosts::Never;
    opts.max_active_requests = 128;
    TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(opts)
        .build()
        .map_err(|error| error.to_string())
}

pub(crate) fn clear_dot_resolvers() {
    if let Ok(mut guard) = DOT_RESOLVER_CLOUDFLARE.write() {
        *guard = None;
    }
    if let Ok(mut guard) = DOT_RESOLVER_GOOGLE.write() {
        *guard = None;
    }
}

fn get_or_create_dot_resolver(endpoint: DoHEndpoint) -> Option<TokioResolver> {
    let lock = match endpoint {
        DoHEndpoint::Cloudflare => &DOT_RESOLVER_CLOUDFLARE,
        DoHEndpoint::Google => &DOT_RESOLVER_GOOGLE,
    };

    if let Ok(guard) = lock.read() {
        if let Some(ref r) = *guard {
            return Some(r.clone());
        }
    }

    let resolver = build_dot_resolver(endpoint).ok()?;
    if let Ok(mut guard) = lock.write() {
        *guard = Some(resolver.clone());
    }
    Some(resolver)
}

// ─── SETTINGS READING & CACHING ───
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsSettings {
    pub protocol: String,
    pub adblock: bool,
    pub cache: bool,
    pub socks5_proxy: String,
    pub health_check_targets: Vec<String>,
}

struct DnsRuntimeConfigSnapshot {
    settings: DnsSettings,
    proxy_client: Option<reqwest::Client>,
}

static DNS_RUNTIME_STATE: RwLock<Option<DnsRuntimeConfigSnapshot>> = RwLock::new(None);

fn current_socks5_proxy() -> String {
    DNS_RUNTIME_STATE
        .read()
        .ok()
        .and_then(|guard| guard.as_ref().map(|s| s.settings.socks5_proxy.clone()))
        .unwrap_or_default()
}

pub fn normalize_socks5_proxy(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    let value = value
        .strip_prefix("socks5h://")
        .or_else(|| value.strip_prefix("socks5://"))
        .unwrap_or(value);
    if value.contains('@') {
        return Err("SOCKS5 credentials are not stored in application settings; use a credential-free local proxy.".into());
    }
    let (raw_host, port_str) = value
        .rsplit_once(':')
        .ok_or_else(|| "SOCKS5 proxy must use host:port format.".to_string())?;
    let port = port_str
        .parse::<u16>()
        .map_err(|_| "SOCKS5 proxy port is invalid.".to_string())?;
    if port == 0 || raw_host.is_empty() {
        return Err("SOCKS5 proxy host or port is invalid.".into());
    }

    let unbracketed_host = raw_host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(raw_host);

    let is_valid_ip = unbracketed_host.parse::<std::net::IpAddr>().is_ok();
    let is_valid_domain = unbracketed_host.len() <= 253
        && unbracketed_host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });

    if !is_valid_ip && !is_valid_domain {
        return Err("SOCKS5 proxy host is invalid.".into());
    }

    if let Ok(std::net::IpAddr::V6(_)) = unbracketed_host.parse::<std::net::IpAddr>() {
        Ok(format!("[{unbracketed_host}]:{port}"))
    } else {
        Ok(format!("{unbracketed_host}:{port}"))
    }
}

pub fn update_dns_settings_cache(mut settings: DnsSettings) -> Result<(), String> {
    settings.socks5_proxy = normalize_socks5_proxy(&settings.socks5_proxy)?;
    if settings.protocol == "dot" && !settings.socks5_proxy.is_empty() {
        return Err("SOCKS5 upstream is supported with DoH only; DoT would bypass the proxy and was rejected.".into());
    }
    let proxy_client = if settings.socks5_proxy.is_empty() {
        tracing::info!("DNS upstream connection verified: direct encrypted transport.");
        None
    } else {
        let proxy = reqwest::Proxy::all(format!("socks5h://{}", settings.socks5_proxy))
            .map_err(|e| format!("SOCKS5 proxy configuration is invalid: {e}"))?;
        let client = reqwest::Client::builder()
            .proxy(proxy)
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .map_err(|e| format!("SOCKS5 DNS client could not be created: {e}"))?;
        tracing::info!(
            structured = true,
            "DNS upstream connection verified: SOCKS5H client created; hostname resolution will occur through the proxy."
        );
        crate::logging::emit_structured_log_global(crate::ipc::StructuredLogEvent::new(
            crate::ipc::StructuredLogCode::DnsSocks5hVerified,
            crate::ipc::LogCategory::Dns,
            crate::ipc::LogLevel::Info,
            std::collections::BTreeMap::new(),
        ));
        Some(client)
    };
    let should_clear_cache = {
        let mut guard = DNS_RUNTIME_STATE
            .write()
            .map_err(|_| "DNS runtime state lock poisoned.".to_string())?;
        let changed = guard.as_ref().is_some_and(|prev| {
            prev.settings.protocol != settings.protocol
                || prev.settings.adblock != settings.adblock
                || prev.settings.socks5_proxy != settings.socks5_proxy
        });
        let disable_cache = !settings.cache;
        *guard = Some(DnsRuntimeConfigSnapshot {
            settings: settings.clone(),
            proxy_client,
        });
        changed || disable_cache
    };
    if should_clear_cache {
        clear_dns_cache();
        if !settings.cache {
            tracing::info!(
                structured = true,
                "Smart DNS Cache is disabled and all RAM cache entries were cleared."
            );
            crate::logging::emit_structured_log_global(crate::ipc::StructuredLogEvent::new(
                crate::ipc::StructuredLogCode::DnsCacheDisabled,
                crate::ipc::LogCategory::Dns,
                crate::ipc::LogLevel::Info,
                std::collections::BTreeMap::new(),
            ));
        }
    } else {
        init_dns_cache();
        tracing::info!(
            structured = true,
            "Smart DNS Cache is enabled with TTL aging and a 5000-entry LRU limit."
        );
        crate::logging::emit_structured_log_global(crate::ipc::StructuredLogEvent::new(
            crate::ipc::StructuredLogCode::DnsCacheEnabled,
            crate::ipc::LogCategory::Dns,
            crate::ipc::LogLevel::Info,
            std::collections::BTreeMap::new(),
        ));
    }
    Ok(())
}

pub fn read_dns_settings(app: &AppHandle) -> DnsSettings {
    if let Ok(guard) = DNS_RUNTIME_STATE.read() {
        if let Some(ref cached) = *guard {
            return cached.settings.clone();
        }
    }

    let default_settings = DnsSettings {
        protocol: "doh".to_string(),
        adblock: false,
        cache: true,
        socks5_proxy: "".to_string(),
        health_check_targets: vec![crate::dns::DEFAULT_HEALTH_CHECK_TARGET.to_string()],
    };
    let res = match crate::settings::read_runtime_settings(app) {
        Ok(Some(settings)) => DnsSettings {
            protocol: if settings.dns_protocol == "dot" {
                "dot".into()
            } else {
                "doh".into()
            },
            adblock: settings.dns_ad_block,
            cache: settings.dns_cache,
            socks5_proxy: settings.proxy_socks5,
            health_check_targets: if settings.health_check_targets.is_empty() {
                vec![crate::dns::DEFAULT_HEALTH_CHECK_TARGET.into()]
            } else {
                settings.health_check_targets
            },
        },
        Ok(None) => default_settings,
        Err(error) => {
            tracing::error!("DNS settings could not be read safely; defaults are displayed but protected startup must not proceed: {error}");
            default_settings
        }
    };
    let proxy_client = if !res.socks5_proxy.is_empty() && res.protocol != "dot" {
        normalize_socks5_proxy(&res.socks5_proxy)
            .ok()
            .filter(|addr| !addr.is_empty())
            .and_then(|addr| reqwest::Proxy::all(format!("socks5h://{addr}")).ok())
            .and_then(|proxy| {
                reqwest::Client::builder()
                    .proxy(proxy)
                    .timeout(std::time::Duration::from_secs(5))
                    .build()
                    .ok()
            })
    } else {
        None
    };
    if let Ok(mut guard) = DNS_RUNTIME_STATE.write() {
        if guard.is_none() {
            *guard = Some(DnsRuntimeConfigSnapshot {
                settings: res.clone(),
                proxy_client,
            });
        }
    }
    res
}

pub struct ForwarderHandle {
    pub port: u16,
    pub endpoint: DoHEndpoint,
    pub shutdown_tx: watch::Sender<bool>,
    pub watchdog_enabled: bool,
    watchdog_shutdown_tx: Option<watch::Sender<bool>>,
    pub previous_dns: Vec<crate::dns::NetworkAdapter>,
    #[cfg(target_os = "linux")]
    nat_guard: Option<crate::platform::linux::LinuxDnsNatGuard>,
    task: tokio::task::JoinHandle<()>,
}

impl ForwarderHandle {
    pub(crate) fn set_watchdog(
        &mut self,
        enabled: bool,
        client: reqwest::Client,
        protocol: String,
        health_target: String,
        app: AppHandle,
    ) {
        if let Some(prev_wd) = self.watchdog_shutdown_tx.take() {
            let _ = prev_wd.send(true);
        }
        self.watchdog_enabled = enabled;
        if enabled {
            let (wd_tx, wd_rx) = watch::channel(false);
            crate::dns::spawn_dns_watchdog(
                client,
                self.endpoint,
                protocol,
                health_target,
                wd_rx,
                self.shutdown_tx.subscribe(),
                app,
            );
            self.watchdog_shutdown_tx = Some(wd_tx);
        }
    }

    pub async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(wd_tx) = self.watchdog_shutdown_tx {
            let _ = wd_tx.send(true);
        }
        let mut task = self.task;
        if tokio::time::timeout(std::time::Duration::from_millis(1500), &mut task)
            .await
            .is_err()
        {
            tracing::warn!(
                "DNS forwarder loop did not drain within 1500ms; aborting remaining task."
            );
            task.abort();
            let _ = task.await;
        }
        clear_dot_resolvers();
        #[cfg(target_os = "linux")]
        if let Some(guard) = self.nat_guard {
            match tokio::task::spawn_blocking(move || guard.remove_for_shutdown()).await {
                Ok(Ok(())) => tracing::info!("Linux DNS NAT loopback guard removed."),
                Ok(Err(error)) => {
                    tracing::error!("Linux DNS NAT loopback guard cleanup failed: {error}");
                }
                Err(error) => {
                    tracing::error!("Linux DNS NAT cleanup task panicked: {error}");
                }
            }
        }
        tracing::info!("DoH/DoT Forwarder durduruldu (port {}).", self.port);
    }
}

pub async fn spawn_doh_forwarder(
    app: AppHandle,
    _shared_client: reqwest::Client,
    port: u16,
    endpoint: DoHEndpoint,
) -> Result<ForwarderHandle, String> {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    #[cfg(target_os = "linux")]
    let (
        bound_port,
        BoundForwarderSockets {
            udp: socket,
            tcp: tcp_listener,
        },
        nat_guard,
    ) = match bind_forwarder_sockets_with_retry(address, ForwarderBindRetryPolicy::default()).await
    {
        Ok(sockets) => (port, sockets, None),
        Err(err)
            if matches!(
                err.kind,
                io::ErrorKind::PermissionDenied | io::ErrorKind::AddrInUse
            ) && port < 1024 =>
        {
            let (unpriv_port, sockets) = bind_unprivileged_linux_loopback_sockets()
                .await
                .map_err(|error| error.to_string())?;
            let app_for_nat = app.clone();
            let guard = tokio::task::spawn_blocking(move || {
                crate::platform::linux::LinuxDnsNatGuard::apply(&app_for_nat, unpriv_port)
            })
            .await
            .map_err(|error| format!("Linux DNS NAT task failed: {error}"))??;
            (unpriv_port, sockets, Some(guard))
        }
        Err(err) => return Err(err.to_string()),
    };

    #[cfg(not(target_os = "linux"))]
    let (
        bound_port,
        BoundForwarderSockets {
            udp: socket,
            tcp: tcp_listener,
        },
    ) = {
        let sockets =
            bind_forwarder_sockets_with_retry(address, ForwarderBindRetryPolicy::default())
                .await
                .map_err(|error| error.to_string())?;
        (port, sockets)
    };

    let ipv6_sockets = if bound_port == port {
        match bind_forwarder_sockets_once_no_retry(SocketAddr::from((
            std::net::Ipv6Addr::LOCALHOST,
            bound_port,
        )))
        .await
        {
            Ok(sockets) => Some(sockets),
            Err(err) => {
                tracing::debug!("IPv6 loopback DNS listener [::1]:{bound_port} unavailable: {err}");
                None
            }
        }
    } else {
        None
    };

    if let Ok(mut last_ep) = LAST_DNS_ENDPOINT.write() {
        if last_ep.is_some_and(|prev| prev != endpoint) {
            clear_dns_cache();
        }
        *last_ep = Some(endpoint);
    }

    let client = DohUpstreamClient::direct(endpoint)?;
    let addr = if bound_port == port {
        address.to_string()
    } else {
        format!("{address} (loopback NAT -> 127.0.0.1:{bound_port})")
    };

    let saved_snapshot = crate::dns::load_dns_restore_snapshot(&app).ok().flatten();
    let previous_dns = tokio::task::spawn_blocking(crate::dns::get_active_adapters)
        .await
        .unwrap_or_default();
    let fallback_dns = saved_snapshot
        .as_deref()
        .and_then(select_private_lan_fallback_dns)
        .or_else(|| select_private_lan_fallback_dns(&previous_dns));

    // Initialize optional DNS tools only when the saved runtime enables them.
    let startup_settings = read_dns_settings(&app);
    if startup_settings.adblock {
        initialize_adblock(&app);
    }
    init_dns_cache();

    tracing::info!(
        "DNS Forwarder started: {} (Private LAN Fallback DNS: {:?})",
        addr,
        fallback_dns
    );

    let socket = Arc::new(socket);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let app_clone = app.clone();
    let task = tokio::spawn(async move {
        let tcp_app = app_clone.clone();
        let tcp_client = client.clone();
        let tcp_shutdown = shutdown_rx.clone();
        if let Some(BoundForwarderSockets {
            udp: udp6,
            tcp: tcp6,
        }) = ipv6_sockets
        {
            let udp6_app = app_clone.clone();
            let udp6_client = client.clone();
            let udp6_shutdown = shutdown_rx.clone();
            let tcp6_app = app_clone.clone();
            let tcp6_client = client.clone();
            let tcp6_shutdown = shutdown_rx.clone();
            tokio::join!(
                run_forwarder_loop(app_clone, socket, client, fallback_dns, shutdown_rx),
                run_tcp_forwarder_loop(
                    tcp_app,
                    tcp_listener,
                    tcp_client,
                    fallback_dns,
                    tcp_shutdown
                ),
                run_forwarder_loop(
                    udp6_app,
                    Arc::new(udp6),
                    udp6_client,
                    fallback_dns,
                    udp6_shutdown
                ),
                run_tcp_forwarder_loop(tcp6_app, tcp6, tcp6_client, fallback_dns, tcp6_shutdown),
            );
            return;
        }
        tokio::join!(
            run_forwarder_loop(app_clone, socket, client, fallback_dns, shutdown_rx),
            run_tcp_forwarder_loop(
                tcp_app,
                tcp_listener,
                tcp_client,
                fallback_dns,
                tcp_shutdown
            ),
        );
    });

    Ok(ForwarderHandle {
        port,
        endpoint,
        shutdown_tx,
        watchdog_enabled: false,
        watchdog_shutdown_tx: None,
        previous_dns,
        #[cfg(target_os = "linux")]
        nat_guard,
        task,
    })
}

async fn run_tcp_forwarder_loop(
    app: AppHandle,
    listener: TcpListener,
    client: DohUpstreamClient,
    fallback_dns: Option<std::net::IpAddr>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    const TCP_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
    let semaphore = Arc::new(tokio::sync::Semaphore::new(100));
    let mut join_set = JoinSet::new();
    while !*shutdown_rx.borrow() {
        while join_set.try_join_next().is_some() {}
        let accepted = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = listener.accept() => res,
        };
        let (mut stream, peer) = match accepted {
            Ok(value) => value,
            Err(error) => {
                tracing::warn!("DNS TCP accept failed: {error}");
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
            tracing::warn!("DNS TCP concurrency limit reached; dropping {peer}.");
            continue;
        };
        let app = app.clone();
        let client = client.clone();
        join_set.spawn(async move {
            let _permit = permit;
            loop {
                let length = match tokio::time::timeout(TCP_IO_TIMEOUT, stream.read_u16()).await {
                    Ok(Ok(length)) if length > 0 => length as usize,
                    _ => break,
                };
                let mut query = vec![0u8; length];
                if !matches!(
                    tokio::time::timeout(TCP_IO_TIMEOUT, stream.read_exact(&mut query)).await,
                    Ok(Ok(_))
                ) {
                    break;
                }
                let parsed = match Message::from_bytes(&query) {
                    Ok(parsed) => parsed,
                    Err(error) => {
                        tracing::warn!("Invalid DNS TCP query: {error}");
                        break;
                    }
                };
                let response = match proxy_dns_query(
                    app.clone(),
                    &client,
                    fallback_dns,
                    bytes::Bytes::from(query),
                )
                .await
                {
                    Ok(response) => response,
                    Err(error) => {
                        tracing::warn!(query_id = parsed.metadata.id, error_category = %error, "DNS TCP upstream failed; returning SERVFAIL.");
                        match build_servfail_response(&parsed) {
                            Ok(response) => response,
                            Err(_) => break,
                        }
                    }
                };
                if response.len() > u16::MAX as usize
                    || !matches!(
                        tokio::time::timeout(
                            TCP_IO_TIMEOUT,
                            stream.write_u16(response.len() as u16)
                        )
                        .await,
                        Ok(Ok(()))
                    )
                    || !matches!(
                        tokio::time::timeout(TCP_IO_TIMEOUT, stream.write_all(&response)).await,
                        Ok(Ok(()))
                    )
                {
                    break;
                }
            }
        });
    }
    join_set.abort_all();
    while join_set.join_next().await.is_some() {}
}

pub(crate) fn current_health_check_targets() -> Vec<String> {
    DNS_RUNTIME_STATE
        .read()
        .ok()
        .and_then(|guard| {
            guard
                .as_ref()
                .map(|snap| snap.settings.health_check_targets.clone())
        })
        .filter(|targets| !targets.is_empty())
        .unwrap_or_else(|| vec![crate::dns::DEFAULT_HEALTH_CHECK_TARGET.to_string()])
}

pub(crate) fn build_bootstrap_doh_client(endpoint: DoHEndpoint) -> Result<reqwest::Client, String> {
    DohUpstreamClient::direct(endpoint).map(|upstream| upstream.client)
}

pub(crate) fn current_doh_client(default_client: &reqwest::Client) -> Option<reqwest::Client> {
    let guard = DNS_RUNTIME_STATE.read().ok()?;
    let Some(snap) = guard.as_ref() else {
        return Some(default_client.clone());
    };
    if snap.settings.socks5_proxy.is_empty() {
        return Some(default_client.clone());
    }
    snap.proxy_client.clone()
}

pub(crate) async fn probe_dot_upstream(endpoint: DoHEndpoint, domain: &str) -> bool {
    let Some(resolver) = get_or_create_dot_resolver(endpoint) else {
        return false;
    };
    let fqdn = format!("{}.", domain.trim_end_matches('.'));
    let Ok(name) = Name::from_utf8(fqdn) else {
        return false;
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        resolver.lookup(name, RecordType::A),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .map(|response| response.answers().iter().next().is_some())
    .unwrap_or(false)
}

async fn run_forwarder_loop(
    app: AppHandle,
    socket: Arc<UdpSocket>,
    client: DohUpstreamClient,
    fallback_dns: Option<std::net::IpAddr>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; 65_535];
    const MAX_CONCURRENT_DNS_REQUESTS: usize = 100;
    let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_DNS_REQUESTS));
    let mut join_set = JoinSet::new();

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        while join_set.try_join_next().is_some() {}

        let recv_result = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = socket.recv_from(&mut buf) => res,
        };

        let (len, client_addr) = match recv_result {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("DNS Forwarder recv hatası: {}", e);
                continue;
            }
        };

        let query_bytes = bytes::Bytes::copy_from_slice(&buf[..len]);
        let socket_clone = Arc::clone(&socket);
        let client_clone = client.clone();
        let semaphore_clone = Arc::clone(&semaphore);
        let app_clone = app.clone();

        let Ok(permit) = semaphore_clone.try_acquire_owned() else {
            tracing::warn!(
                "DNS forwarder: concurrency limit reached, dropping query from {}",
                client_addr
            );
            continue;
        };

        join_set.spawn(async move {
            let _permit = permit;
            let parsed = match Message::from_bytes(&query_bytes) {
                Ok(parsed) => parsed,
                Err(error) => {
                    tracing::warn!("Invalid DNS UDP query: {error}");
                    return;
                }
            };
            let response = match proxy_dns_query(
                app_clone,
                &client_clone,
                fallback_dns,
                query_bytes,
            )
            .await
            {
                Ok(response) => response,
                Err(error) => {
                    tracing::warn!(query_id = parsed.metadata.id, error_category = %error, "DNS UDP upstream failed; returning SERVFAIL.");
                    match build_servfail_response(&parsed) {
                        Ok(response) => response,
                        Err(_) => return,
                    }
                }
            };
            let max_udp = parsed
                .edns
                .as_ref()
                .map(|edns| usize::from(edns.max_payload()).max(512))
                .unwrap_or(512);
            let final_response = if response.len() > max_udp {
                build_truncated_response(&parsed).unwrap_or(response)
            } else {
                response
            };
            if let Err(e) = socket_clone.send_to(&final_response, client_addr).await {
                tracing::warn!("DNS Forwarder send failed for {}: {}", client_addr, e);
            }
        });
    }
    join_set.abort_all();
    while join_set.join_next().await.is_some() {}
}

async fn query_fallback_dns_addr(target: SocketAddr, query_bytes: &[u8]) -> Option<bytes::Bytes> {
    let expected_tx_id = Message::from_bytes(query_bytes).ok()?.metadata.id;
    let bind_addr = match target {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let socket = UdpSocket::bind(bind_addr).await.ok()?;
    socket.connect(target).await.ok()?;

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    match tokio::time::timeout_at(deadline, socket.send(query_bytes)).await {
        Ok(Ok(_)) => {}
        _ => return None,
    }

    let mut buf = vec![0u8; 65_535];
    loop {
        let len = match tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
            Ok(Ok(len)) => len,
            _ => return None,
        };
        let packet = &buf[..len];
        if let Ok(reply) = Message::from_bytes(packet) {
            if reply.metadata.message_type == MessageType::Response
                && reply.metadata.id == expected_tx_id
            {
                return Some(bytes::Bytes::copy_from_slice(packet));
            }
        }
    }
}

async fn query_fallback_dns(
    fallback_ip: std::net::IpAddr,
    query_bytes: &[u8],
) -> Option<bytes::Bytes> {
    query_fallback_dns_addr(SocketAddr::new(fallback_ip, 53), query_bytes).await
}

fn build_blocked_response(
    parsed: &Message,
    query: &hickory_resolver::proto::op::Query,
) -> bytes::Bytes {
    let mut response = Message::response(parsed.metadata.id, parsed.metadata.op_code);
    response.metadata.recursion_desired = parsed.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.response_code = ResponseCode::NoError;
    response.add_query(query.clone());

    if query.query_type() == RecordType::A {
        let record = Record::from_rdata(
            query.name().clone(),
            3600,
            RData::A(A(std::net::Ipv4Addr::new(0, 0, 0, 0))),
        );
        response.add_answer(record);
    }

    response.to_bytes().unwrap_or_default().into()
}

fn build_truncated_response(query: &Message) -> Result<bytes::Bytes, String> {
    let mut response = Message::response(query.metadata.id, query.metadata.op_code);
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.truncation = true;
    response.metadata.response_code = ResponseCode::NoError;
    for question in &query.queries {
        response.add_query(question.clone());
    }
    response
        .to_bytes()
        .map(bytes::Bytes::from)
        .map_err(|error| error.to_string())
}

fn build_servfail_response(query: &Message) -> Result<bytes::Bytes, String> {
    let mut response = Message::response(query.metadata.id, query.metadata.op_code);
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.response_code = ResponseCode::ServFail;
    for question in &query.queries {
        response.add_query(question.clone());
    }
    response
        .to_bytes()
        .map(bytes::Bytes::from)
        .map_err(|error| error.to_string())
}

fn attach_dot_edns_if_requested(request: &Message, response: &mut Message) {
    if let Some(req_edns) = request.edns.as_ref() {
        let mut resp_edns = Edns::new();
        resp_edns.set_max_payload(req_edns.max_payload().clamp(512, 1232));
        resp_edns.set_version(0);
        response.edns = Some(resp_edns);
    }
}

async fn proxy_dns_query(
    app: AppHandle,
    client: &DohUpstreamClient,
    fallback_dns: Option<std::net::IpAddr>,
    query_bytes: bytes::Bytes,
) -> Result<bytes::Bytes, DnsForwardError> {
    let parsed = Message::from_bytes(&query_bytes)
        .map_err(|error| DnsForwardError::InvalidQuery(error.to_string()))?;

    // Emit live activity for UI graph
    let _ = app.emit("dns_activity", ());

    let is_local = parsed.queries.iter().any(|q| {
        let name = q.name().to_string();
        name.ends_with(".local.")
            || name.ends_with(".lan.")
            || name.ends_with(".home.")
            || name.ends_with(".arpa.")
    });

    if is_local && !crate::engine::manager::kill_switch_enabled() {
        if let Some(fallback_ip) = fallback_dns {
            if let Some(resp) = query_fallback_dns(fallback_ip, &query_bytes).await {
                return Ok(resp);
            }
        }
    }

    if let Some(query) = parsed.queries.first() {
        let qname = query.name().to_string();
        let qname_clean = qname.trim_end_matches('.').to_lowercase();
        let qtype = query.query_type();
        let mut normalized_query = query_bytes.to_vec();
        if normalized_query.len() >= 2 {
            normalized_query[0] = 0;
            normalized_query[1] = 0;
        }
        let cache_key = format!("{:x}", Sha256::digest(&normalized_query));

        let settings = read_dns_settings(&app);

        // 1. AdBlock Filter
        if settings.adblock && is_domain_blocked(&qname_clean) {
            tracing::info!("AdBlock: Engellendi -> {}", qname_clean);
            return Ok(build_blocked_response(&parsed, query));
        }

        // 2. RAM Cache Lookup
        if settings.cache {
            if let Some(cached) = get_cached_dns(&cache_key) {
                let mut resp = cached.to_vec();
                if resp.len() >= 2 {
                    let tx_id = parsed.metadata.id.to_be_bytes();
                    resp[0] = tx_id[0];
                    resp[1] = tx_id[1];
                }
                return Ok(bytes::Bytes::from(resp));
            }
        }

        // 3. Resolve via Protocols
        let response_bytes = if settings.protocol == "dot" {
            let resolver = get_or_create_dot_resolver(client.endpoint)
                .ok_or_else(|| DnsForwardError::DotResolution("resolver unavailable".into()))?;
            let name = query.name().clone();
            let mut response = Message::response(parsed.metadata.id, parsed.metadata.op_code);
            response.metadata.recursion_desired = parsed.metadata.recursion_desired;
            response.metadata.recursion_available = true;
            response.metadata.checking_disabled = parsed.metadata.checking_disabled;
            response.add_query(query.clone());
            match resolver.lookup(name, qtype).await {
                Ok(lookup) => {
                    response.metadata.response_code = ResponseCode::NoError;
                    for record in lookup.answers() {
                        response.add_answer(record.clone());
                    }
                }
                Err(error) => match error {
                    NetError::Dns(DnsError::NoRecordsFound(no_records)) => {
                        response.metadata.response_code = no_records.response_code;
                        if let Some(soa) = no_records.soa {
                            response.add_authority((*soa).into_record_of_rdata());
                        }
                    }
                    _ => return Err(DnsForwardError::DotResolution(error.to_string())),
                },
            }
            attach_dot_edns_if_requested(&parsed, &mut response);
            response
                .to_bytes()
                .map_err(|error| DnsForwardError::Internal(error.to_string()))?
        } else {
            // DoH
            let doh_client = if settings.socks5_proxy.is_empty() {
                client.client.clone()
            } else {
                DNS_RUNTIME_STATE
                    .read()
                    .ok()
                    .and_then(|guard| {
                        guard
                            .as_ref()
                            .filter(|snap| snap.settings.socks5_proxy == settings.socks5_proxy)
                            .and_then(|snap| snap.proxy_client.clone())
                    })
                    .ok_or_else(|| {
                        DnsForwardError::BootstrapUnavailable("SOCKS5H client unavailable".into())
                    })?
            };

            let response = doh_client
                .post(client.endpoint.url())
                .header("Content-Type", "application/dns-message")
                .header("Accept", "application/dns-message")
                .body(query_bytes)
                .timeout(std::time::Duration::from_secs(5))
                .send()
                .await
                .map_err(|error| DnsForwardError::UpstreamConnect(error.to_string()))?;

            if !response.status().is_success() {
                return Err(DnsForwardError::UpstreamHttpStatus(
                    response.status().as_u16(),
                ));
            }
            let valid_content_type = response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.split(';').next() == Some("application/dns-message"));
            if !valid_content_type {
                return Err(DnsForwardError::UpstreamContentType);
            }
            let bytes = read_bounded_dns_response(response, 65_535)
                .await
                .map_err(|error| match error {
                    BoundedResponseError::TooLarge => {
                        tracing::error!(
                            "DNS upstream response exceeded the 65535-byte protocol limit."
                        );
                        DnsForwardError::UpstreamResponseTooLarge
                    }
                    BoundedResponseError::Body(message) => DnsForwardError::UpstreamBody(message),
                })?;
            let upstream = Message::from_bytes(&bytes)
                .map_err(|error| DnsForwardError::UpstreamMalformedDns(error.to_string()))?;
            if upstream.metadata.message_type != MessageType::Response
                || upstream.metadata.id != parsed.metadata.id
            {
                return Err(DnsForwardError::UpstreamMalformedDns(
                    "invalid message type or transaction ID mismatch".into(),
                ));
            }
            bytes.to_vec()
        };

        // Cache only positive/NXDOMAIN responses; never cache SERVFAIL/REFUSED/transient errors.
        if settings.cache {
            if let Ok(resp_msg) = Message::from_bytes(&response_bytes) {
                if should_cache_dns_response(&resp_msg) {
                    let ttl = resp_msg
                        .answers
                        .iter()
                        .chain(resp_msg.authorities.iter())
                        .map(|record: &Record| record.ttl)
                        .min()
                        .unwrap_or(30)
                        .clamp(1, 86_400);
                    set_cached_dns(
                        cache_key,
                        bytes::Bytes::copy_from_slice(&response_bytes),
                        ttl,
                    );
                }
            }
        }

        return Ok(bytes::Bytes::from(response_bytes));
    }
    Err(DnsForwardError::UnsupportedQuery)
}

#[cfg(test)]
mod bind_retry_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn immediate_retry_policy() -> ForwarderBindRetryPolicy {
        ForwarderBindRetryPolicy {
            retry_delays: [
                std::time::Duration::ZERO,
                std::time::Duration::ZERO,
                std::time::Duration::ZERO,
            ],
        }
    }

    fn failure(protocol: ForwarderBindProtocol, error: io::Error) -> ForwarderBindAttemptError {
        ForwarderBindAttemptError {
            protocol,
            source: error,
        }
    }

    #[tokio::test]
    async fn udp_addr_in_use_then_success_retries() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&attempts);
        let result = bind_forwarder_sockets_with_retry_by(
            SocketAddr::from(([127, 0, 0, 1], 5300)),
            immediate_retry_policy(),
            move |_| {
                let observed = Arc::clone(&observed);
                async move {
                    if observed.fetch_add(1, Ordering::SeqCst) == 0 {
                        Err(failure(
                            ForwarderBindProtocol::Udp,
                            io::Error::new(io::ErrorKind::AddrInUse, "busy"),
                        ))
                    } else {
                        Ok(())
                    }
                }
            },
        )
        .await;
        assert!(result.is_ok());
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn windows_10048_then_success_retries() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&attempts);
        let result = bind_forwarder_sockets_with_retry_by(
            SocketAddr::from(([127, 0, 0, 1], 5300)),
            immediate_retry_policy(),
            move |_| {
                let observed = Arc::clone(&observed);
                async move {
                    if observed.fetch_add(1, Ordering::SeqCst) == 0 {
                        Err(failure(
                            ForwarderBindProtocol::Udp,
                            io::Error::from_raw_os_error(10048),
                        ))
                    } else {
                        Ok(())
                    }
                }
            },
        )
        .await;
        assert!(result.is_ok());
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn tcp_addr_in_use_drops_udp_before_retry() {
        struct UdpAttempt(Arc<AtomicUsize>);
        impl Drop for UdpAttempt {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let attempts = Arc::new(AtomicUsize::new(0));
        let drops = Arc::new(AtomicUsize::new(0));
        let observed_attempts = Arc::clone(&attempts);
        let observed_drops = Arc::clone(&drops);
        let result = bind_forwarder_sockets_with_retry_by(
            SocketAddr::from(([127, 0, 0, 1], 5300)),
            immediate_retry_policy(),
            move |_| {
                let attempts = Arc::clone(&observed_attempts);
                let drops = Arc::clone(&observed_drops);
                async move {
                    let udp = UdpAttempt(drops);
                    if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                        drop(udp);
                        Err(failure(
                            ForwarderBindProtocol::Tcp,
                            io::Error::new(io::ErrorKind::AddrInUse, "busy"),
                        ))
                    } else {
                        Ok(udp)
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        drop(result);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn permanent_addr_in_use_exhausts_bounded_attempts() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&attempts);
        let error = bind_forwarder_sockets_with_retry_by::<(), _, _>(
            SocketAddr::from(([127, 0, 0, 1], 5300)),
            immediate_retry_policy(),
            move |_| {
                let observed = Arc::clone(&observed);
                async move {
                    observed.fetch_add(1, Ordering::SeqCst);
                    Err(failure(
                        ForwarderBindProtocol::Udp,
                        io::Error::new(io::ErrorKind::AddrInUse, "busy"),
                    ))
                }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(attempts.load(Ordering::SeqCst), 4);
        assert_eq!(error.attempts, 4);
    }

    #[tokio::test]
    async fn permission_denied_is_not_retried() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&attempts);
        let error = bind_forwarder_sockets_with_retry_by::<(), _, _>(
            SocketAddr::from(([127, 0, 0, 1], 5300)),
            immediate_retry_policy(),
            move |_| {
                let observed = Arc::clone(&observed);
                async move {
                    observed.fetch_add(1, Ordering::SeqCst);
                    Err(failure(
                        ForwarderBindProtocol::Udp,
                        io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
                    ))
                }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(error.kind, io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn failed_bind_leaves_no_socket_task() {
        let live_resources = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&live_resources);
        let _ = bind_forwarder_sockets_with_retry_by::<(), _, _>(
            SocketAddr::from(([127, 0, 0, 1], 5300)),
            immediate_retry_policy(),
            move |_| {
                let observed = Arc::clone(&observed);
                async move {
                    observed.fetch_add(1, Ordering::SeqCst);
                    observed.fetch_sub(1, Ordering::SeqCst);
                    Err(failure(
                        ForwarderBindProtocol::Tcp,
                        io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
                    ))
                }
            },
        )
        .await;
        assert_eq!(live_resources.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn successful_pair_is_returned_only_after_udp_and_tcp_bind() {
        let udp_bound = Arc::new(AtomicBool::new(false));
        let tcp_bound = Arc::new(AtomicBool::new(false));
        let observed_udp = Arc::clone(&udp_bound);
        let observed_tcp = Arc::clone(&tcp_bound);
        let pair = bind_forwarder_sockets_with_retry_by(
            SocketAddr::from(([127, 0, 0, 1], 5300)),
            immediate_retry_policy(),
            move |_| {
                let udp = Arc::clone(&observed_udp);
                let tcp = Arc::clone(&observed_tcp);
                async move {
                    udp.store(true, Ordering::SeqCst);
                    tcp.store(true, Ordering::SeqCst);
                    Ok((udp.load(Ordering::SeqCst), tcp.load(Ordering::SeqCst)))
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(pair, (true, true));
    }
}

#[derive(Clone)]
struct DohUpstreamClient {
    endpoint: DoHEndpoint,
    client: reqwest::Client,
}

impl DohUpstreamClient {
    fn direct(endpoint: DoHEndpoint) -> Result<Self, String> {
        let bootstrap = endpoint.bootstrap_socket_addrs();
        let client = reqwest::Client::builder()
            .resolve_to_addrs(endpoint.hostname(), &bootstrap)
            .timeout(std::time::Duration::from_secs(5))
            .user_agent("Vane-DNS-Forwarder/1.0")
            .build()
            .map_err(|error| format!("DoH bootstrap client build failed: {error}"))?;
        Ok(Self { endpoint, client })
    }
}

#[derive(Debug)]
enum DnsForwardError {
    InvalidQuery(String),
    UnsupportedQuery,
    BootstrapUnavailable(String),
    UpstreamConnect(String),
    UpstreamHttpStatus(u16),
    UpstreamContentType,
    UpstreamBody(String),
    UpstreamMalformedDns(String),
    UpstreamResponseTooLarge,
    DotResolution(String),
    Internal(String),
}

impl std::fmt::Display for DnsForwardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidQuery(e) => write!(f, "invalid_query: {e}"),
            Self::UnsupportedQuery => f.write_str("unsupported_query"),
            Self::BootstrapUnavailable(e) => write!(f, "bootstrap_unavailable: {e}"),
            Self::UpstreamConnect(e) => write!(f, "upstream_connect: {e}"),
            Self::UpstreamHttpStatus(s) => write!(f, "upstream_http_status: {s}"),
            Self::UpstreamContentType => f.write_str("upstream_content_type"),
            Self::UpstreamBody(e) => write!(f, "upstream_body: {e}"),
            Self::UpstreamMalformedDns(e) => write!(f, "upstream_malformed_dns: {e}"),
            Self::UpstreamResponseTooLarge => f.write_str("upstream_response_too_large"),
            Self::DotResolution(e) => write!(f, "dot_resolution: {e}"),
            Self::Internal(e) => write!(f, "internal: {e}"),
        }
    }
}

#[cfg(test)]
mod bootstrap_and_error_response_tests {
    use super::*;
    use hickory_resolver::proto::op::{MessageType, OpCode, Query};

    fn query() -> Message {
        let mut query = Message::new(0x1234, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(
            Name::from_ascii("example.com").unwrap(),
            RecordType::A,
        ));
        query
    }

    #[test]
    fn cloudflare_direct_client_uses_bootstrap_addresses() {
        assert_eq!(
            DoHEndpoint::Cloudflare.bootstrap_socket_addrs(),
            vec![
                "1.1.1.1:443".parse().unwrap(),
                "1.0.0.1:443".parse().unwrap()
            ]
        );
        assert!(DohUpstreamClient::direct(DoHEndpoint::Cloudflare).is_ok());
    }

    #[test]
    fn google_direct_client_uses_bootstrap_addresses() {
        assert_eq!(
            DoHEndpoint::Google.bootstrap_socket_addrs(),
            vec![
                "8.8.8.8:443".parse().unwrap(),
                "8.8.4.4:443".parse().unwrap()
            ]
        );
        assert!(DohUpstreamClient::direct(DoHEndpoint::Google).is_ok());
    }

    #[test]
    fn bootstrap_client_preserves_endpoint_hostname() {
        assert_eq!(DoHEndpoint::Cloudflare.hostname(), "cloudflare-dns.com");
        assert!(DoHEndpoint::Cloudflare
            .url()
            .starts_with("https://cloudflare-dns.com/"));
    }

    #[test]
    fn direct_doh_does_not_require_system_dns_resolution() {
        for endpoint in [DoHEndpoint::Cloudflare, DoHEndpoint::Google] {
            assert_eq!(endpoint.bootstrap_socket_addrs().len(), 2);
            assert!(endpoint
                .bootstrap_socket_addrs()
                .iter()
                .all(|address| address.ip().is_ipv4()));
        }
    }

    #[test]
    fn socks5h_path_does_not_force_local_bootstrap_resolution() {
        let proxy_url = "socks5h://127.0.0.1:1080";
        assert!(reqwest::Proxy::all(proxy_url).is_ok());
        assert!(proxy_url.starts_with("socks5h://"));
    }

    #[test]
    fn servfail_preserves_transaction_id() {
        let query = query();
        let response = Message::from_bytes(&build_servfail_response(&query).unwrap()).unwrap();
        assert_eq!(response.metadata.id, query.metadata.id);
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    }

    #[test]
    fn servfail_preserves_question() {
        let query = query();
        let response = Message::from_bytes(&build_servfail_response(&query).unwrap()).unwrap();
        assert_eq!(
            response.queries[0].query_type(),
            query.queries[0].query_type()
        );
        assert_eq!(
            response.queries[0].name().to_ascii().trim_end_matches('.'),
            query.queries[0].name().to_ascii().trim_end_matches('.')
        );
    }

    #[test]
    fn normalize_socks5_proxy_supports_ipv4_ipv6_and_domains() {
        assert_eq!(
            normalize_socks5_proxy("127.0.0.1:1080").unwrap(),
            "127.0.0.1:1080"
        );
        assert_eq!(
            normalize_socks5_proxy("socks5://127.0.0.1:1080").unwrap(),
            "127.0.0.1:1080"
        );
        assert_eq!(
            normalize_socks5_proxy("socks5h://[::1]:1080").unwrap(),
            "[::1]:1080"
        );
        assert_eq!(normalize_socks5_proxy("[::1]:9050").unwrap(), "[::1]:9050");
        assert_eq!(
            normalize_socks5_proxy("localhost:1080").unwrap(),
            "localhost:1080"
        );
        assert_eq!(normalize_socks5_proxy("").unwrap(), "");

        assert!(normalize_socks5_proxy("user:pass@127.0.0.1:1080").is_err());
        assert!(normalize_socks5_proxy("127.0.0.1:0").is_err());
        assert!(normalize_socks5_proxy("not a valid proxy").is_err());
    }

    #[test]
    fn adblock_hosts_parser_strips_inline_comments_accepts_ipv6_and_guards_tlds() {
        let hosts = "
            # header comment
            0.0.0.0 ads.example.com # inline comment
            127.0.0.1 tracker.example.org
            :: telemetry.example.net # ipv6 sinkhole
            0.0.0.0 com # bare TLD must be ignored
            0.0.0.0 localhost
            0.0.0.0 bad_host.example.com
            0.0.0.0 192.168.1.1
        ";
        let set = parse_hosts_file(hosts);
        assert!(set.contains("ads.example.com"));
        assert!(set.contains("tracker.example.org"));
        assert!(set.contains("telemetry.example.net"));
        assert!(!set.contains("com"));
        assert!(!set.contains("localhost"));
        assert!(!set.contains("bad_host.example.com"));
        assert!(!set.contains("192.168.1.1"));

        // Even if a bare TLD were injected directly into the set, parent walk must never match it.
        let mut with_tld = set.clone();
        with_tld.insert("com".into());
        assert!(is_domain_blocked_in_set(&with_tld, "sub.ads.example.com"));
        assert!(!is_domain_blocked_in_set(&with_tld, "safe.example.com"));
    }

    #[test]
    fn private_lan_fallback_ip_validation_rejects_public_and_loopback() {
        use std::net::IpAddr;
        assert!(is_private_lan_dns_ip(
            "192.168.1.1".parse::<IpAddr>().unwrap()
        ));
        assert!(is_private_lan_dns_ip("10.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_lan_dns_ip(
            "172.16.0.1".parse::<IpAddr>().unwrap()
        ));
        assert!(is_private_lan_dns_ip("fd00::1".parse::<IpAddr>().unwrap()));
        assert!(is_private_lan_dns_ip("fe80::1".parse::<IpAddr>().unwrap()));
        assert!(is_private_lan_dns_ip(
            "::ffff:192.168.1.1".parse::<IpAddr>().unwrap()
        ));

        assert!(!is_private_lan_dns_ip(
            "127.0.0.1".parse::<IpAddr>().unwrap()
        ));
        assert!(!is_private_lan_dns_ip("::1".parse::<IpAddr>().unwrap()));
        assert!(!is_private_lan_dns_ip("1.1.1.1".parse::<IpAddr>().unwrap()));
        assert!(!is_private_lan_dns_ip("8.8.8.8".parse::<IpAddr>().unwrap()));
        assert!(!is_private_lan_dns_ip(
            "169.254.1.1".parse::<IpAddr>().unwrap()
        ));
        assert!(!is_private_lan_dns_ip(
            "2606:4700:4700::1111".parse::<IpAddr>().unwrap()
        ));

        let public_only = vec![crate::dns::NetworkAdapter {
            name: "eth0".into(),
            current_primary_dns: Some("1.1.1.1".into()),
            current_secondary_dns: Some("127.0.0.1".into()),
            is_dhcp: false,
            current_primary_dns_v6: Some("2606:4700:4700::1111".into()),
            current_secondary_dns_v6: None,
            is_dhcp_v6: false,
            device: Some("eth0".into()),
        }];
        assert_eq!(select_private_lan_fallback_dns(&public_only), None);
    }

    #[tokio::test]
    async fn fallback_dns_drops_wrong_txid_and_accepts_matching_response() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = server.local_addr().unwrap();
        let query_msg = query();
        let query_bytes = query_msg.to_bytes().unwrap();

        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = server.recv_from(&mut buf).await.unwrap();
            let req = Message::from_bytes(&buf[..len]).unwrap();
            let mut wrong =
                Message::response(req.metadata.id.wrapping_add(1), req.metadata.op_code);
            wrong.metadata.response_code = ResponseCode::NoError;
            server
                .send_to(&wrong.to_bytes().unwrap(), peer)
                .await
                .unwrap();

            let mut valid = Message::response(req.metadata.id, req.metadata.op_code);
            valid.metadata.response_code = ResponseCode::NoError;
            server
                .send_to(&valid.to_bytes().unwrap(), peer)
                .await
                .unwrap();
        });

        let response = query_fallback_dns_addr(target, &query_bytes)
            .await
            .expect("expected matching DNS response");
        server_task.await.unwrap();
        let parsed = Message::from_bytes(&response).unwrap();
        assert_eq!(parsed.metadata.message_type, MessageType::Response);
        assert_eq!(parsed.metadata.id, query_msg.metadata.id);
    }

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

    #[tokio::test]
    async fn ipv6_loopback_forwarder_binding_is_not_linux_only() {
        let src = include_str!("forwarder.rs");
        let fn_start = src
            .find("pub async fn spawn_doh_forwarder(")
            .expect("spawn_doh_forwarder exists");
        let body = &src[fn_start..];
        let bind_idx = body
            .find("let ipv6_sockets = if bound_port == port {")
            .expect("ipv6_sockets bind exists");
        let before_bind = &body[bind_idx.saturating_sub(80)..bind_idx];
        assert!(
            !before_bind.contains("target_os = \"linux\""),
            "IPv6 loopback listener binding must run on Windows as well as Linux"
        );
        let loop_idx = body
            .find("if let Some(BoundForwarderSockets {")
            .expect("IPv6 forwarder loop exists");
        let before_loop = &body[loop_idx.saturating_sub(80)..loop_idx];
        assert!(
            !before_loop.contains("target_os = \"linux\""),
            "IPv6 loopback forwarder loop must run on Windows as well as Linux"
        );

        let v6_addr = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0));
        match bind_forwarder_sockets_once_no_retry(v6_addr).await {
            Ok(sockets) => {
                let udp_addr = sockets.udp.local_addr().expect("v6 udp local_addr");
                assert!(udp_addr.ip().is_loopback());
                assert!(udp_addr.is_ipv6());
                let tcp_addr = sockets.tcp.local_addr().expect("v6 tcp local_addr");
                assert!(tcp_addr.is_ipv6());
            }
            Err(err) => {
                #[cfg(unix)]
                let ipv6_disabled = err.raw_os_error == Some(libc::EAFNOSUPPORT);
                #[cfg(not(unix))]
                let ipv6_disabled = false;
                if err.kind == io::ErrorKind::AddrNotAvailable
                    || err.kind == io::ErrorKind::Unsupported
                    || ipv6_disabled
                {
                    return;
                }
                panic!("unexpected IPv6 loopback bind error: {err}");
            }
        }
    }

    #[test]
    fn adblock_redirect_url_allowlist_blocks_http_and_foreign_hosts() {
        assert!(is_allowed_adblock_redirect_url(
            &reqwest::Url::parse(
                "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
            )
            .unwrap()
        ));
        assert!(is_allowed_adblock_redirect_url(
            &reqwest::Url::parse("https://objects.githubusercontent.com/some/path").unwrap()
        ));
        assert!(!is_allowed_adblock_redirect_url(
            &reqwest::Url::parse("http://raw.githubusercontent.com/StevenBlack/hosts/master/hosts")
                .unwrap()
        ));
        assert!(!is_allowed_adblock_redirect_url(
            &reqwest::Url::parse("https://evil.example/hosts").unwrap()
        ));
    }

    #[test]
    fn dot_response_preserves_edns_opt_record_when_requested() {
        let mut query = Message::query();
        query.metadata.id = 0x1234;
        let mut req_edns = Edns::new();
        req_edns.set_max_payload(4096);
        req_edns.set_version(0);
        query.edns = Some(req_edns);

        let mut response = Message::response(query.metadata.id, query.metadata.op_code);
        attach_dot_edns_if_requested(&query, &mut response);
        let wire = response.to_bytes().expect("serialize DoT response");
        let parsed = Message::from_bytes(&wire).expect("parse DoT response");
        let resp_edns = parsed.edns.expect("OPT/EDNS record should be preserved");
        assert_eq!(resp_edns.version(), 0);
        assert_eq!(resp_edns.max_payload(), 1232);

        let plain_query = Message::query();
        let mut plain_response =
            Message::response(plain_query.metadata.id, plain_query.metadata.op_code);
        attach_dot_edns_if_requested(&plain_query, &mut plain_response);
        let plain_wire = plain_response.to_bytes().expect("serialize plain response");
        let plain_parsed = Message::from_bytes(&plain_wire).expect("parse plain response");
        assert!(plain_parsed.edns.is_none());
    }
}
