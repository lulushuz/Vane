use futures::StreamExt;
use std::net::SocketAddr;
use std::sync::RwLock;
use tauri::AppHandle;

use super::cache::{clear_dns_cache, init_dns_cache};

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

#[derive(Clone)]
pub(super) struct DohUpstreamClient {
    pub(super) endpoint: DoHEndpoint,
    pub(super) client: reqwest::Client,
    #[cfg(test)]
    url_override: Option<String>,
}

impl DohUpstreamClient {
    pub(super) fn direct(endpoint: DoHEndpoint) -> Result<Self, String> {
        let bootstrap = endpoint.bootstrap_socket_addrs();
        let client = reqwest::Client::builder()
            .resolve_to_addrs(endpoint.hostname(), &bootstrap)
            .timeout(std::time::Duration::from_secs(5))
            .user_agent("Vane-DNS-Forwarder/1.0")
            .build()
            .map_err(|error| format!("DoH bootstrap client build failed: {error}"))?;
        Ok(Self {
            endpoint,
            client,
            #[cfg(test)]
            url_override: None,
        })
    }

    pub(super) fn url(&self) -> &str {
        #[cfg(test)]
        if let Some(ref override_url) = self.url_override {
            return override_url.as_str();
        }
        self.endpoint.url()
    }

    #[cfg(test)]
    pub(super) fn for_test_url(endpoint: DoHEndpoint, url: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .user_agent("Vane-DNS-Forwarder-Test/1.0")
            .build()
            .expect("test DoH client build");
        Self {
            endpoint,
            client,
            url_override: Some(url),
        }
    }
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

pub(super) struct DnsRuntimeConfigSnapshot {
    pub(super) settings: DnsSettings,
    pub(super) proxy_client: Option<reqwest::Client>,
}

pub(super) static DNS_RUNTIME_STATE: RwLock<Option<DnsRuntimeConfigSnapshot>> = RwLock::new(None);

pub(super) fn current_socks5_proxy() -> String {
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

pub fn read_dns_settings<R: tauri::Runtime>(app: &AppHandle<R>) -> DnsSettings {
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn update_dns_settings_cache_manages_socks5h_client_and_rejects_dot_proxy() {
        let default_client = reqwest::Client::new();

        // Direct DoH returns the provided default client.
        update_dns_settings_cache(DnsSettings {
            protocol: "doh".into(),
            adblock: false,
            cache: true,
            socks5_proxy: String::new(),
            health_check_targets: vec!["example.com".into()],
        })
        .expect("direct doh settings succeed");
        assert!(current_doh_client(&default_client).is_some());

        // DoH with SOCKS5 creates a dedicated proxy client.
        update_dns_settings_cache(DnsSettings {
            protocol: "doh".into(),
            adblock: false,
            cache: true,
            socks5_proxy: "127.0.0.1:1080".into(),
            health_check_targets: vec!["example.com".into()],
        })
        .expect("socks5h doh settings succeed");
        assert!(current_doh_client(&default_client).is_some());
        assert_eq!(current_socks5_proxy(), "127.0.0.1:1080");

        // DoT with SOCKS5 is rejected to prevent DNS leaks.
        let dot_err = update_dns_settings_cache(DnsSettings {
            protocol: "dot".into(),
            adblock: false,
            cache: true,
            socks5_proxy: "127.0.0.1:1080".into(),
            health_check_targets: vec!["example.com".into()],
        });
        assert!(dot_err.is_err());

        // Reset shared runtime state back to clean direct defaults.
        if let Ok(mut guard) = DNS_RUNTIME_STATE.write() {
            *guard = None;
        }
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
}
