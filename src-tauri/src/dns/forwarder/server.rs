use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::{Message, MessageType, ResponseCode};
use hickory_resolver::proto::rr::{rdata::A, RData, Record, RecordType};
use hickory_resolver::proto::serialize::binary::{BinDecodable, BinEncodable};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinSet;

use super::adblock::{initialize_adblock, is_domain_blocked};
use super::cache::{
    clear_dns_cache, get_cached_dns, init_dns_cache, set_cached_dns, should_cache_dns_response,
    LAST_DNS_ENDPOINT,
};
use super::doh::{
    read_bounded_dns_response, read_dns_settings, BoundedResponseError, DoHEndpoint,
    DohUpstreamClient, DNS_RUNTIME_STATE,
};
use super::dot::{attach_dot_edns_if_requested, clear_dot_resolvers, get_or_create_dot_resolver};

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

pub struct ForwarderHandle {
    pub port: u16,
    pub endpoint: DoHEndpoint,
    pub shutdown_tx: watch::Sender<bool>,
    pub watchdog_enabled: bool,
    watchdog_shutdown_tx: Option<watch::Sender<bool>>,
    watchdog_task: Option<tokio::task::JoinHandle<()>>,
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
        if let Some(prev_task) = self.watchdog_task.take() {
            prev_task.abort();
        }
        self.watchdog_enabled = enabled;
        if enabled {
            let (wd_tx, wd_rx) = watch::channel(false);
            let task = crate::dns::spawn_dns_watchdog(
                client,
                self.endpoint,
                protocol,
                health_target,
                wd_rx,
                self.shutdown_tx.subscribe(),
                app,
            );
            self.watchdog_shutdown_tx = Some(wd_tx);
            self.watchdog_task = Some(task);
        }
    }

    pub async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(wd_tx) = self.watchdog_shutdown_tx {
            let _ = wd_tx.send(true);
        }
        if let Some(wd_task) = self.watchdog_task {
            wd_task.abort();
            let _ = wd_task.await;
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
        needs_nat,
    ) = match bind_forwarder_sockets_with_retry(address, ForwarderBindRetryPolicy::default()).await
    {
        Ok(sockets) => (port, sockets, false),
        Err(err)
            if matches!(
                err.kind,
                io::ErrorKind::PermissionDenied | io::ErrorKind::AddrInUse
            ) && port < 1024 =>
        {
            let (unpriv_port, sockets) = bind_unprivileged_linux_loopback_sockets()
                .await
                .map_err(|error| error.to_string())?;
            (unpriv_port, sockets, true)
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

    let ipv6_sockets = match bind_forwarder_sockets_once_no_retry(SocketAddr::from((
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
    };

    #[cfg(target_os = "linux")]
    let nat_guard = if needs_nat {
        let app_for_nat = app.clone();
        let guard = tokio::task::spawn_blocking(move || {
            crate::platform::linux::LinuxDnsNatGuard::apply(&app_for_nat, bound_port)
        })
        .await
        .map_err(|error| format!("Linux DNS NAT task failed: {error}"))??;
        Some(guard)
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
        watchdog_task: None,
        previous_dns,
        #[cfg(target_os = "linux")]
        nat_guard,
        task,
    })
}

async fn run_tcp_forwarder_loop<R: tauri::Runtime>(
    app: AppHandle<R>,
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

async fn run_forwarder_loop<R: tauri::Runtime>(
    app: AppHandle<R>,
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

pub(crate) fn build_blocked_response(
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

pub(crate) fn build_truncated_response(query: &Message) -> Result<bytes::Bytes, String> {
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

async fn proxy_dns_query<R: tauri::Runtime>(
    app: AppHandle<R>,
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
                .post(client.url())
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
mod bind_retry_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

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
        let occupied_tcp = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("bind occupied tcp port");
        let port = occupied_tcp.local_addr().expect("tcp local_addr").port();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));

        let err = bind_forwarder_sockets_with_retry(addr, immediate_retry_policy())
            .await
            .err()
            .expect("bind must fail when tcp port is already occupied");
        assert_eq!(err.protocol, ForwarderBindProtocol::Tcp);
        assert_eq!(err.kind, io::ErrorKind::AddrInUse);
        assert_eq!(err.attempts, 4);

        // Verify UDP socket acquired on earlier attempts was dropped cleanly and port is free.
        let udp_after = UdpSocket::bind(addr).await;
        assert!(
            udp_after.is_ok(),
            "UDP port {port} leaked after TCP bind failure: {:?}",
            udp_after.err()
        );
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
    async fn bind_forwarder_sockets_with_retry_binds_both_udp_and_tcp_on_loopback() {
        let probe = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("probe free port");
        let port = probe.local_addr().expect("probe addr").port();
        drop(probe);
        let addr = SocketAddr::from(([127, 0, 0, 1], port));

        let sockets = bind_forwarder_sockets_with_retry(addr, immediate_retry_policy())
            .await
            .expect("bind udp+tcp pair on loopback");
        assert_eq!(sockets.udp.local_addr().unwrap(), addr);
        assert_eq!(sockets.tcp.local_addr().unwrap(), addr);
    }
}

#[cfg(test)]
mod server_tests {
    use super::*;
    use hickory_resolver::proto::op::{MessageType, OpCode, Query};
    use hickory_resolver::proto::rr::Name;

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

    #[tokio::test]
    async fn ipv6_loopback_forwarder_binding_is_not_linux_only() {
        let src = include_str!("server.rs");
        let fn_start = src
            .find("pub async fn spawn_doh_forwarder(")
            .expect("spawn_doh_forwarder exists");
        let fn_end = src[fn_start..]
            .find("async fn run_tcp_forwarder_loop")
            .expect("run_tcp_forwarder_loop exists");
        let body = &src[fn_start..fn_start + fn_end];
        let bind_idx = body
            .find("let ipv6_sockets = match bind_forwarder_sockets_once_no_retry(")
            .expect("unconditional ipv6_sockets bind exists");
        let bind_to_nat = &body[bind_idx
            ..body[bind_idx..]
                .find("LAST_DNS_ENDPOINT")
                .map(|rel| bind_idx + rel)
                .expect("LAST_DNS_ENDPOINT exists")];
        assert!(
            !bind_to_nat.contains("if bound_port == port"),
            "IPv6 loopback listener must bind in Linux NAT mode as well as direct port 53 mode"
        );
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

        let v4_sockets = bind_forwarder_sockets_once_no_retry(SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            0,
        )))
        .await
        .expect("bind ephemeral IPv4 loopback sockets");
        let unpriv_port = v4_sockets.udp.local_addr().unwrap().port();
        let v6_addr = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, unpriv_port));
        match bind_forwarder_sockets_once_no_retry(v6_addr).await {
            Ok(sockets) => {
                let udp_addr = sockets.udp.local_addr().expect("v6 udp local_addr");
                assert!(udp_addr.ip().is_loopback());
                assert!(udp_addr.is_ipv6());
                assert_eq!(udp_addr.port(), unpriv_port);
                let tcp_addr = sockets.tcp.local_addr().expect("v6 tcp local_addr");
                assert!(tcp_addr.is_ipv6());
                assert_eq!(tcp_addr.port(), unpriv_port);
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
}

#[cfg(test)]
mod integration_tests {
    use super::super::adblock::replace_adblock_list_for_test;
    use super::super::doh::{update_dns_settings_cache, DnsSettings};
    use super::*;
    use hickory_resolver::proto::op::{OpCode, Query};
    use hickory_resolver::proto::rr::{rdata::TXT, Name};
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::OnceLock;

    fn global_state_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    struct GlobalStateGuard {
        prev_adblock: Option<HashSet<String>>,
    }

    impl GlobalStateGuard {
        fn new(adblock: bool, cache: bool, blocked: Option<HashSet<String>>) -> Self {
            clear_dns_cache();
            if cache {
                init_dns_cache();
            }
            update_dns_settings_cache(DnsSettings {
                protocol: "doh".into(),
                adblock,
                cache,
                socks5_proxy: String::new(),
                health_check_targets: vec!["example.com".into()],
            })
            .expect("configure test dns settings");
            let prev_adblock = replace_adblock_list_for_test(blocked);
            Self { prev_adblock }
        }
    }

    impl Drop for GlobalStateGuard {
        fn drop(&mut self) {
            clear_dns_cache();
            let _ = replace_adblock_list_for_test(self.prev_adblock.take());
            if let Ok(mut guard) = DNS_RUNTIME_STATE.write() {
                *guard = None;
            }
        }
    }

    #[derive(Clone, Copy)]
    enum MockDohMode {
        ValidA,
        LargeTxt,
        Http500,
        WrongContentType,
        WrongTxId,
        Oversized,
    }

    async fn spawn_mock_doh_server(
        mode: MockDohMode,
    ) -> (String, Arc<AtomicUsize>, watch::Sender<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let (stop_tx, mut stop_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = listener.accept() => res,
                };
                let Ok((mut stream, _)) = accepted else {
                    break;
                };
                let hits_req = Arc::clone(&hits_bg);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(1024);
                    let mut tmp = [0u8; 1024];
                    let header_end = loop {
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break pos + 4;
                                }
                            }
                        }
                    };
                    let headers = String::from_utf8_lossy(&buf[..header_end]);
                    let content_length = headers
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + content_length {
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let req_body = &buf[header_end..header_end + content_length];
                    hits_req.fetch_add(1, Ordering::SeqCst);

                    let (status, content_type, resp_body) = match mode {
                        MockDohMode::ValidA => {
                            let req = Message::from_bytes(req_body).unwrap();
                            let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
                            resp.metadata.recursion_desired = req.metadata.recursion_desired;
                            resp.metadata.recursion_available = true;
                            resp.metadata.response_code = ResponseCode::NoError;
                            if let Some(q) = req.queries.first() {
                                resp.add_query(q.clone());
                                resp.add_answer(Record::from_rdata(
                                    q.name().clone(),
                                    120,
                                    RData::A(A(std::net::Ipv4Addr::new(93, 184, 216, 34))),
                                ));
                            }
                            (
                                "200 OK",
                                "application/dns-message",
                                resp.to_bytes().unwrap(),
                            )
                        }
                        MockDohMode::LargeTxt => {
                            let req = Message::from_bytes(req_body).unwrap();
                            let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
                            resp.metadata.recursion_desired = req.metadata.recursion_desired;
                            resp.metadata.recursion_available = true;
                            resp.metadata.response_code = ResponseCode::NoError;
                            if let Some(q) = req.queries.first() {
                                resp.add_query(q.clone());
                                for _ in 0..4 {
                                    resp.add_answer(Record::from_rdata(
                                        q.name().clone(),
                                        120,
                                        RData::TXT(TXT::new(vec!["x".repeat(200)])),
                                    ));
                                }
                            }
                            (
                                "200 OK",
                                "application/dns-message",
                                resp.to_bytes().unwrap(),
                            )
                        }
                        MockDohMode::Http500 => {
                            ("500 Internal Server Error", "text/plain", b"boom".to_vec())
                        }
                        MockDohMode::WrongContentType => {
                            ("200 OK", "text/html", b"<html>nope</html>".to_vec())
                        }
                        MockDohMode::WrongTxId => {
                            let req = Message::from_bytes(req_body).unwrap();
                            let mut resp = Message::response(
                                req.metadata.id.wrapping_add(1),
                                req.metadata.op_code,
                            );
                            resp.metadata.response_code = ResponseCode::NoError;
                            (
                                "200 OK",
                                "application/dns-message",
                                resp.to_bytes().unwrap(),
                            )
                        }
                        MockDohMode::Oversized => {
                            ("200 OK", "application/dns-message", vec![0u8; 65_536])
                        }
                    };

                    let header = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(&resp_body).await;
                });
            }
        });

        (format!("http://{addr}/dns-query"), hits, stop_tx)
    }

    fn make_query_bytes(id: u16, domain: &str, qtype: RecordType) -> Vec<u8> {
        let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(Name::from_ascii(domain).unwrap(), qtype));
        msg.to_bytes().unwrap()
    }

    async fn send_udp_query(target: SocketAddr, query: &[u8]) -> Message {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(query, target).await.unwrap();
        let mut buf = [0u8; 4096];
        let (len, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .expect("udp response timeout")
        .unwrap();
        Message::from_bytes(&buf[..len]).unwrap()
    }

    async fn send_tcp_query(target: SocketAddr, query: &[u8]) -> Message {
        let mut stream = tokio::net::TcpStream::connect(target).await.unwrap();
        stream.write_u16(query.len() as u16).await.unwrap();
        stream.write_all(query).await.unwrap();
        let len = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read_u16())
            .await
            .expect("tcp len timeout")
            .unwrap() as usize;
        let mut buf = vec![0u8; len];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_exact(&mut buf),
        )
        .await
        .expect("tcp body timeout")
        .unwrap();
        Message::from_bytes(&buf).unwrap()
    }

    async fn spawn_live_loops(
        url: String,
    ) -> (
        SocketAddr,
        SocketAddr,
        watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let app = tauri::test::mock_app();
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_addr = udp.local_addr().unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp.local_addr().unwrap();
        let client = DohUpstreamClient::for_test_url(DoHEndpoint::Cloudflare, url);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let udp_task = tokio::spawn(run_forwarder_loop(
            app.handle().clone(),
            udp,
            client.clone(),
            None,
            shutdown_rx.clone(),
        ));
        let tcp_task = tokio::spawn(run_tcp_forwarder_loop(
            app.handle().clone(),
            tcp,
            client,
            None,
            shutdown_rx,
        ));
        (udp_addr, tcp_addr, shutdown_tx, udp_task, tcp_task)
    }

    #[tokio::test]
    async fn live_udp_tcp_roundtrip_and_clean_shutdown() {
        let _lock = global_state_lock().lock().await;
        let _guard = GlobalStateGuard::new(false, false, Some(HashSet::new()));
        let (doh_url, hits, stop_doh) = spawn_mock_doh_server(MockDohMode::ValidA).await;
        let (udp_addr, tcp_addr, shutdown_tx, udp_task, tcp_task) = spawn_live_loops(doh_url).await;

        let udp_resp = send_udp_query(
            udp_addr,
            &make_query_bytes(0x1111, "example.com.", RecordType::A),
        )
        .await;
        assert_eq!(udp_resp.metadata.id, 0x1111);
        assert_eq!(udp_resp.metadata.response_code, ResponseCode::NoError);
        assert!(matches!(
            udp_resp.answers.first().map(|r| &r.data),
            Some(RData::A(ip)) if ip.0 == std::net::Ipv4Addr::new(93, 184, 216, 34)
        ));

        let tcp_resp = send_tcp_query(
            tcp_addr,
            &make_query_bytes(0x2222, "example.com.", RecordType::A),
        )
        .await;
        assert_eq!(tcp_resp.metadata.id, 0x2222);
        assert_eq!(tcp_resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        shutdown_tx.send(true).unwrap();
        let _ = stop_doh.send(true);
        tokio::time::timeout(std::time::Duration::from_millis(500), async {
            udp_task.await.unwrap();
            tcp_task.await.unwrap();
        })
        .await
        .expect("UDP and TCP loops must shut down within 500ms");
    }

    #[tokio::test]
    async fn live_adblock_blocks_a_and_aaaa_with_zero_upstream_hits() {
        let _lock = global_state_lock().lock().await;
        let mut blocked = HashSet::new();
        blocked.insert("ads.test.example".to_string());
        let _guard = GlobalStateGuard::new(true, true, Some(blocked));
        let (doh_url, hits, stop_doh) = spawn_mock_doh_server(MockDohMode::ValidA).await;
        let (udp_addr, _tcp_addr, shutdown_tx, udp_task, tcp_task) =
            spawn_live_loops(doh_url).await;

        let a_resp = send_udp_query(
            udp_addr,
            &make_query_bytes(0x3001, "ads.test.example.", RecordType::A),
        )
        .await;
        assert_eq!(a_resp.metadata.id, 0x3001);
        assert_eq!(a_resp.metadata.response_code, ResponseCode::NoError);
        assert!(matches!(
            a_resp.answers.first().map(|r| &r.data),
            Some(RData::A(ip)) if ip.0 == std::net::Ipv4Addr::UNSPECIFIED
        ));

        let aaaa_resp = send_udp_query(
            udp_addr,
            &make_query_bytes(0x3002, "ads.test.example.", RecordType::AAAA),
        )
        .await;
        assert_eq!(aaaa_resp.metadata.id, 0x3002);
        assert_eq!(aaaa_resp.metadata.response_code, ResponseCode::NoError);
        assert!(aaaa_resp.answers.is_empty());
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        shutdown_tx.send(true).unwrap();
        let _ = stop_doh.send(true);
        let _ = (udp_task.await, tcp_task.await);
    }

    #[tokio::test]
    async fn live_ram_cache_rewrites_txid_and_invalidates_on_settings_change() {
        let _lock = global_state_lock().lock().await;
        let _guard = GlobalStateGuard::new(false, true, Some(HashSet::new()));
        let (doh_url, hits, stop_doh) = spawn_mock_doh_server(MockDohMode::ValidA).await;
        let (udp_addr, _tcp_addr, shutdown_tx, udp_task, tcp_task) =
            spawn_live_loops(doh_url).await;

        let first = send_udp_query(
            udp_addr,
            &make_query_bytes(0x4001, "cache.example.", RecordType::A),
        )
        .await;
        assert_eq!(first.metadata.id, 0x4001);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let second = send_udp_query(
            udp_addr,
            &make_query_bytes(0x4002, "cache.example.", RecordType::A),
        )
        .await;
        assert_eq!(second.metadata.id, 0x4002);
        assert_eq!(second.metadata.response_code, ResponseCode::NoError);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Toggling adblock invalidates the cache.
        update_dns_settings_cache(DnsSettings {
            protocol: "doh".into(),
            adblock: true,
            cache: true,
            socks5_proxy: String::new(),
            health_check_targets: vec!["example.com".into()],
        })
        .unwrap();
        let third = send_udp_query(
            udp_addr,
            &make_query_bytes(0x4003, "cache.example.", RecordType::A),
        )
        .await;
        assert_eq!(third.metadata.id, 0x4003);
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        shutdown_tx.send(true).unwrap();
        let _ = stop_doh.send(true);
        let _ = (udp_task.await, tcp_task.await);
    }

    #[tokio::test]
    async fn live_upstream_faults_return_servfail_and_are_never_cached() {
        let _lock = global_state_lock().lock().await;
        for (idx, mode) in [
            MockDohMode::Http500,
            MockDohMode::WrongContentType,
            MockDohMode::WrongTxId,
            MockDohMode::Oversized,
        ]
        .into_iter()
        .enumerate()
        {
            let _guard = GlobalStateGuard::new(false, true, Some(HashSet::new()));
            let (doh_url, hits, stop_doh) = spawn_mock_doh_server(mode).await;
            let (udp_addr, _tcp_addr, shutdown_tx, udp_task, tcp_task) =
                spawn_live_loops(doh_url).await;

            let qid = 0x5000 + idx as u16;
            let domain = format!("fault-{idx}.example.");
            let r1 = send_udp_query(udp_addr, &make_query_bytes(qid, &domain, RecordType::A)).await;
            assert_eq!(r1.metadata.id, qid);
            assert_eq!(r1.metadata.response_code, ResponseCode::ServFail);
            assert_eq!(r1.queries.len(), 1);
            assert_eq!(hits.load(Ordering::SeqCst), 1);

            // Second identical query must still hit upstream (SERVFAIL not cached).
            let r2 = send_udp_query(
                udp_addr,
                &make_query_bytes(qid + 100, &domain, RecordType::A),
            )
            .await;
            assert_eq!(r2.metadata.id, qid + 100);
            assert_eq!(r2.metadata.response_code, ResponseCode::ServFail);
            assert_eq!(hits.load(Ordering::SeqCst), 2);

            shutdown_tx.send(true).unwrap();
            let _ = stop_doh.send(true);
            let _ = (udp_task.await, tcp_task.await);
        }
    }

    #[tokio::test]
    async fn live_large_udp_response_without_edns_returns_truncated() {
        let _lock = global_state_lock().lock().await;
        let _guard = GlobalStateGuard::new(false, false, Some(HashSet::new()));
        let (doh_url, _hits, stop_doh) = spawn_mock_doh_server(MockDohMode::LargeTxt).await;
        let (udp_addr, _tcp_addr, shutdown_tx, udp_task, tcp_task) =
            spawn_live_loops(doh_url).await;

        let resp = send_udp_query(
            udp_addr,
            &make_query_bytes(0x6001, "big.example.", RecordType::TXT),
        )
        .await;
        assert_eq!(resp.metadata.id, 0x6001);
        assert!(resp.metadata.truncation);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);

        shutdown_tx.send(true).unwrap();
        let _ = stop_doh.send(true);
        let _ = (udp_task.await, tcp_task.await);
    }
}
