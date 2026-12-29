use futures::StreamExt;
use std::collections::HashSet;
use std::sync::RwLock;
use tauri::{AppHandle, Manager};

use super::doh::current_socks5_proxy;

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

pub(super) fn is_domain_blocked(domain: &str) -> bool {
    let guard = match ADBLOCK_LIST.read() {
        Ok(g) => g,
        Err(_) => return false,
    };
    let Some(ref set) = *guard else {
        return false;
    };
    is_domain_blocked_in_set(set, domain)
}

#[cfg(test)]
pub(super) fn replace_adblock_list_for_test(
    next: Option<HashSet<String>>,
) -> Option<HashSet<String>> {
    let mut guard = ADBLOCK_LIST.write().expect("adblock write lock");
    std::mem::replace(&mut *guard, next)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
