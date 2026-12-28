use serde::{Deserialize, Serialize};
#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
#[cfg(target_os = "windows")]
use std::process::Command;
use tauri::{AppHandle, Manager};

/// Constant for CREATE_NO_WINDOW flag on Windows to prevent console window flashing.
#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

/// Known trusted DNS providers
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsProvider {
    pub id: String,
    pub name: String,
    pub primary: String,
    pub secondary: String,
    pub description: String,
}

fn default_true() -> bool {
    true
}

/// Network adapter DNS configuration snapshot (IPv4 + IPv6)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkAdapter {
    pub name: String,
    pub current_primary_dns: Option<String>,
    pub current_secondary_dns: Option<String>,
    pub is_dhcp: bool,
    #[serde(default)]
    pub current_primary_dns_v6: Option<String>,
    #[serde(default)]
    pub current_secondary_dns_v6: Option<String>,
    #[serde(default = "default_true")]
    pub is_dhcp_v6: bool,
    #[serde(default)]
    pub device: Option<String>,
}

/// DNS modification result
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyDnsResult {
    pub success: bool,
    pub applied_adapters: Vec<String>,
    pub error: Option<String>,
}

const DNS_SNAPSHOT_FILE: &str = "dns_restore_snapshot.json";

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedDnsSnapshot {
    version: u8,
    adapters: Vec<NetworkAdapter>,
}

fn dns_snapshot_path(app: &AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map(|directory| directory.join(DNS_SNAPSHOT_FILE))
        .map_err(|error| format!("DNS recovery path could not be resolved: {error}"))
}

pub fn save_dns_restore_snapshot(
    app: &AppHandle,
    adapters: &[NetworkAdapter],
) -> Result<(), String> {
    if adapters.is_empty() {
        return Err(
            "The current DNS configuration is empty; recovery snapshot was not written.".into(),
        );
    }
    let path = dns_snapshot_path(app)?;
    if path.exists() {
        let existing = std::fs::read(&path).map_err(|error| {
            format!("Existing DNS recovery snapshot could not be read: {error}")
        })?;
        let existing: PersistedDnsSnapshot = serde_json::from_slice(&existing)
            .map_err(|error| format!("Existing DNS recovery snapshot is corrupt: {error}"))?;
        if existing.version != 1 || existing.adapters.is_empty() {
            return Err(
                "Existing DNS recovery snapshot has an unsupported or empty format.".into(),
            );
        }
        return Ok(());
    }
    let payload = serde_json::to_vec_pretty(&PersistedDnsSnapshot {
        version: 1,
        adapters: adapters.to_vec(),
    })
    .map_err(|error| format!("DNS recovery snapshot could not be serialized: {error}"))?;
    crate::settings::atomic_replace_bytes(&path, &payload)
        .map_err(|error| format!("DNS recovery snapshot could not be persisted: {error}"))
}

pub fn clear_dns_restore_snapshot(app: &AppHandle) -> Result<(), String> {
    let path = dns_snapshot_path(app)?;
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "DNS recovery snapshot could not be removed: {error}"
        )),
    }
}

pub fn load_dns_restore_snapshot(app: &AppHandle) -> Result<Option<Vec<NetworkAdapter>>, String> {
    let path = dns_snapshot_path(app)?;
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("DNS recovery snapshot could not be read: {error}")),
    };
    let snapshot: PersistedDnsSnapshot = serde_json::from_slice(&bytes)
        .map_err(|error| format!("DNS recovery snapshot is corrupt: {error}"))?;
    if snapshot.version != 1 || snapshot.adapters.is_empty() {
        return Err("DNS recovery snapshot has an unsupported or empty format.".into());
    }
    Ok(Some(snapshot.adapters))
}

pub fn recover_stale_dns_snapshot(app: &AppHandle) -> Result<bool, String> {
    let path = dns_snapshot_path(app)?;
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(format!("DNS recovery snapshot could not be read: {error}")),
    };
    let snapshot: PersistedDnsSnapshot = serde_json::from_slice(&bytes)
        .map_err(|error| format!("DNS recovery snapshot is corrupt: {error}"))?;
    if snapshot.version != 1 || snapshot.adapters.is_empty() {
        return Err("DNS recovery snapshot has an unsupported or empty format.".into());
    }
    let restored = restore_dns_snapshot(&snapshot.adapters);
    if !restored.success {
        return Err(format!(
            "Saved DNS configuration could not be restored: {:?}",
            restored.error
        ));
    }
    clear_dns_restore_snapshot(app)?;
    Ok(true)
}

#[derive(Debug, thiserror::Error)]
pub enum DnsError {
    #[error("Komut çalıştırılamadı: {0}")]
    CommandFailed(String),
    #[error("Adaptör bulunamadı")]
    NoAdapterFound,
    #[error("Yetki hatası")]
    PermissionDenied,
}

pub fn builtin_providers() -> Vec<DnsProvider> {
    vec![
        DnsProvider {
            id: "cloudflare".into(),
            name: "Cloudflare".into(),
            primary: "1.1.1.1".into(),
            secondary: "1.0.0.1".into(),
            description: "Speed & Privacy - Fastest DNS".into(),
        },
        DnsProvider {
            id: "google".into(),
            name: "Google".into(),
            primary: "8.8.8.8".into(),
            secondary: "8.8.4.4".into(),
            description: "Reliable & Stable".into(),
        },
        DnsProvider {
            id: "quad9".into(),
            name: "Quad9".into(),
            primary: "9.9.9.9".into(),
            secondary: "149.112.112.112".into(),
            description: "Security Focused - Blocks Malware".into(),
        },
        DnsProvider {
            id: "opendns".into(),
            name: "OpenDNS".into(),
            primary: "208.67.222.222".into(),
            secondary: "208.67.220.220".into(),
            description: "Filtering & Security".into(),
        },
        DnsProvider {
            id: "adguard".into(),
            name: "AdGuard".into(),
            primary: "94.140.14.14".into(),
            secondary: "94.140.15.15".into(),
            description: "Blocks Ads & Trackers".into(),
        },
        DnsProvider {
            id: "nextdns".into(),
            name: "NextDNS".into(),
            primary: "45.90.28.167".into(),
            secondary: "45.90.30.167".into(),
            description: "Block Ads & Trackers".into(),
        },
        DnsProvider {
            id: "yandex".into(),
            name: "Yandex".into(),
            primary: "77.88.8.8".into(),
            secondary: "77.88.8.1".into(),
            description: "Fast & Reliable".into(),
        },
        DnsProvider {
            id: "mullvad".into(),
            name: "Mullvad".into(),
            primary: "194.242.2.4".into(),
            secondary: "194.242.2.5".into(),
            description: "Privacy First (No Logging)".into(),
        },
    ]
}

/// Maps well-known IPv4 DNS pairs (including local loopback and single-primary custom entries)
/// to their IPv6 equivalents.
pub(crate) fn ipv6_pair_for_ipv4(
    primary: &str,
    secondary: &str,
) -> Option<(&'static str, &'static str)> {
    match (primary, secondary) {
        ("127.0.0.1", "127.0.0.1") | ("127.0.0.1", "") => Some(("::1", "::1")),
        ("1.1.1.1", "1.0.0.1") => Some(("2606:4700:4700::1111", "2606:4700:4700::1001")),
        ("1.1.1.1", "") => Some(("2606:4700:4700::1111", "2606:4700:4700::1111")),
        ("8.8.8.8", "8.8.4.4") => Some(("2001:4860:4860::8888", "2001:4860:4860::8844")),
        ("8.8.8.8", "") => Some(("2001:4860:4860::8888", "2001:4860:4860::8888")),
        ("9.9.9.9", "149.112.112.112") => Some(("2620:fe::fe", "2620:fe::9")),
        ("9.9.9.9", "") => Some(("2620:fe::fe", "2620:fe::fe")),
        ("208.67.222.222", "208.67.220.220") => Some(("2620:119:35::35", "2620:119:53::53")),
        ("208.67.222.222", "") => Some(("2620:119:35::35", "2620:119:35::35")),
        ("94.140.14.14", "94.140.15.15") => Some(("2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff")),
        ("94.140.14.14", "") => Some(("2a10:50c0::ad1:ff", "2a10:50c0::ad1:ff")),
        ("77.88.8.8", "77.88.8.1") => Some(("2a02:6b8::feed:0ff", "2a02:6b8:0:1::feed:0ff")),
        ("77.88.8.8", "") => Some(("2a02:6b8::feed:0ff", "2a02:6b8::feed:0ff")),
        ("45.90.28.167", "45.90.30.167") => Some(("2a07:a8c0::", "2a07:a8c1::")),
        ("45.90.28.167", "") => Some(("2a07:a8c0::", "2a07:a8c0::")),
        ("194.242.2.4", "194.242.2.5") => Some(("2a07:e340::4", "2a07:e340::5")),
        ("194.242.2.4", "") => Some(("2a07:e340::4", "2a07:e340::4")),
        _ => None,
    }
}

pub(crate) fn validate_apply_dns_pair(primary: &str, secondary: &str) -> Result<(), &'static str> {
    let primary = primary.trim();
    let secondary = secondary.trim();
    if primary.parse::<std::net::Ipv4Addr>().is_err()
        || (!secondary.is_empty() && secondary.parse::<std::net::Ipv4Addr>().is_err())
    {
        return Err("DNS addresses must be valid IPv4 addresses.");
    }
    Ok(())
}

#[cfg(any(test, not(target_os = "windows")))]
pub(crate) fn format_linux_dns_list(primary: &str, secondary: &str) -> String {
    let primary = primary.trim();
    let secondary = secondary.trim();
    if secondary.is_empty() || secondary == primary {
        primary.to_string()
    } else {
        format!("{primary} {secondary}")
    }
}

/// Splits an `nmcli -t` line left-to-right while unescaping `\:` and `\\`.
#[cfg(any(test, not(target_os = "windows")))]
fn split_nmcli_terse_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some(':') => current.push(':'),
                Some('\\') => current.push('\\'),
                Some(other) => {
                    current.push('\\');
                    current.push(other);
                }
                None => current.push('\\'),
            },
            ':' => {
                fields.push(std::mem::take(&mut current));
            }
            other => current.push(other),
        }
    }
    fields.push(current);
    fields
}

#[cfg(any(test, target_os = "windows"))]
fn parse_dns_string_list(value: Option<&serde_json::Value>) -> Vec<String> {
    match value {
        Some(serde_json::Value::Array(values)) => values
            .iter()
            .filter_map(|v| {
                v.as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .collect(),
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                vec![]
            } else {
                vec![trimmed.to_string()]
            }
        }
        _ => vec![],
    }
}

#[cfg(any(test, target_os = "windows"))]
fn parse_windows_adapters_json(bytes: &[u8]) -> Result<Vec<NetworkAdapter>, String> {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Ok(vec![]);
    }
    let value: serde_json::Value =
        serde_json::from_str(trimmed).map_err(|e| format!("Invalid Windows adapter JSON: {e}"))?;
    let items: Vec<&serde_json::Value> = match &value {
        serde_json::Value::Array(values) => values.iter().collect(),
        serde_json::Value::Object(_) => vec![&value],
        serde_json::Value::Null => vec![],
        _ => return Err("Unexpected Windows adapter JSON root type.".into()),
    };
    Ok(items
        .into_iter()
        .filter_map(|item| {
            let name = item.get("name")?.as_str()?.to_string();
            let dns = parse_dns_string_list(item.get("dns"));
            let dns6 = parse_dns_string_list(item.get("dns6"));
            let is_dhcp = item.get("dhcp").and_then(|v| v.as_bool()).unwrap_or(true);
            let is_dhcp_v6 = item.get("dhcp6").and_then(|v| v.as_bool()).unwrap_or(true);
            Some(NetworkAdapter {
                name,
                current_primary_dns: dns.first().cloned(),
                current_secondary_dns: dns.get(1).cloned(),
                is_dhcp,
                current_primary_dns_v6: dns6.first().cloned(),
                current_secondary_dns_v6: dns6.get(1).cloned(),
                is_dhcp_v6,
                device: None,
            })
        })
        .collect())
}

#[cfg(any(test, target_os = "windows"))]
fn build_windows_netsh_ipv4_set_args(adapter: &str, primary: &str) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv4".into(),
        "set".into(),
        "dnsservers".into(),
        format!("name={adapter}"),
        "source=static".into(),
        format!("address={primary}"),
        "validate=no".into(),
    ]
}

#[cfg(any(test, target_os = "windows"))]
fn build_windows_netsh_ipv4_add_args(adapter: &str, secondary: &str) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv4".into(),
        "add".into(),
        "dnsservers".into(),
        format!("name={adapter}"),
        format!("address={secondary}"),
        "index=2".into(),
        "validate=no".into(),
    ]
}

#[cfg(any(test, target_os = "windows"))]
fn build_windows_netsh_ipv4_dhcp_args(adapter: &str) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv4".into(),
        "set".into(),
        "dnsservers".into(),
        format!("name={adapter}"),
        "source=dhcp".into(),
    ]
}

#[cfg(any(test, target_os = "windows"))]
fn build_windows_netsh_ipv6_set_args(adapter: &str, primary_v6: &str) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv6".into(),
        "set".into(),
        "dnsservers".into(),
        format!("name={adapter}"),
        "source=static".into(),
        format!("address={primary_v6}"),
        "validate=no".into(),
    ]
}

#[cfg(any(test, target_os = "windows"))]
fn build_windows_netsh_ipv6_add_args(adapter: &str, secondary_v6: &str) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv6".into(),
        "add".into(),
        "dnsservers".into(),
        format!("name={adapter}"),
        format!("address={secondary_v6}"),
        "index=2".into(),
        "validate=no".into(),
    ]
}

#[cfg(any(test, target_os = "windows"))]
fn build_windows_netsh_ipv6_dhcp_args(adapter: &str) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv6".into(),
        "set".into(),
        "dnsservers".into(),
        format!("name={adapter}"),
        "source=dhcp".into(),
    ]
}

/// Reads network adapters through PowerShell networking cmdlets and Tcpip/Tcpip6 registry.
/// Uses O(N) hash-map lookups so discovery stays fast even with many virtual interfaces.
#[cfg(target_os = "windows")]
fn query_windows_adapters(only_active: bool) -> Vec<NetworkAdapter> {
    let filter_clause = if only_active {
        r#"Where-Object { $_.Status -eq 'Up' -and ($routed -contains $_.ifIndex -or ($routed.Count -eq 0 -and $_.InterfaceDescription -notmatch 'VirtualBox|VMware|Hyper-V|Loopback|Npcap|TAP|Wintun')) } | "#
    } else {
        ""
    };
    let script = format!(
        r#"$routed = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceIndex); $cimMap = @{{}}; Get-CimInstance Win32_NetworkAdapterConfiguration -ErrorAction SilentlyContinue | ForEach-Object {{ $cimMap[[int]$_.InterfaceIndex] = $_.SettingID }}; $dns4Map = @{{}}; Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object {{ $dns4Map[[int]$_.InterfaceIndex] = @($_.ServerAddresses) }}; $dns6Map = @{{}}; Get-DnsClientServerAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue | ForEach-Object {{ $dns6Map[[int]$_.InterfaceIndex] = @($_.ServerAddresses) }}; $items = @(Get-NetAdapter | {filter_clause}ForEach-Object {{ $i = $_; $idx = [int]$i.ifIndex; $guid = $cimMap[$idx]; $s4 = if ($guid) {{ (Get-ItemProperty -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\' + $guid) -ErrorAction SilentlyContinue).NameServer }} else {{ '' }}; $s6 = if ($guid) {{ (Get-ItemProperty -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\' + $guid) -ErrorAction SilentlyContinue).NameServer }} else {{ '' }}; $d4 = if ($dns4Map.ContainsKey($idx)) {{ @($dns4Map[$idx]) }} else {{ @() }}; $d6 = if ($dns6Map.ContainsKey($idx)) {{ @($dns6Map[$idx]) }} else {{ @() }}; [pscustomobject]@{{ name = $i.Name; dns = $d4; dhcp = [string]::IsNullOrWhiteSpace($s4); dns6 = $d6; dhcp6 = [string]::IsNullOrWhiteSpace($s6) }} }}); ConvertTo-Json -InputObject @($items) -Compress"#
    );
    let output = Command::new(crate::security::system_bin::windows_powershell_path())
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let Ok(out) = output else {
        return vec![];
    };
    if !out.status.success() {
        tracing::error!(
            "Windows adapter discovery failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        return vec![];
    }
    match parse_windows_adapters_json(&out.stdout) {
        Ok(adapters) => adapters,
        Err(error) => {
            tracing::error!("Windows adapter discovery returned invalid JSON: {error}");
            vec![]
        }
    }
}

#[cfg(target_os = "windows")]
pub fn get_active_adapters() -> Vec<NetworkAdapter> {
    query_windows_adapters(true)
}

#[cfg(any(test, not(target_os = "windows")))]
fn is_ignored_linux_adapter(conn_type: &str, device: &str) -> bool {
    matches!(
        conn_type,
        "loopback" | "bridge" | "tun" | "wireguard" | "veth" | "dummy"
    ) || device == "lo"
        || device.starts_with("docker")
        || device.starts_with("br-")
        || device.starts_with("veth")
        || device.starts_with("virbr")
}

#[cfg(not(target_os = "windows"))]
fn parse_nmcli_dns_values(stdout: &[u8]) -> (Option<String>, Option<String>) {
    let mut primary = None;
    let mut secondary = None;
    let text = String::from_utf8_lossy(stdout);
    for line in text.lines() {
        let fields = split_nmcli_terse_fields(line);
        if fields.len() >= 2 {
            let val = fields[1..].join(":");
            let val = val.trim();
            if !val.is_empty() {
                if primary.is_none() {
                    primary = Some(val.to_string());
                } else if secondary.is_none() {
                    secondary = Some(val.to_string());
                }
            }
        }
    }
    (primary, secondary)
}

#[cfg(not(target_os = "windows"))]
fn resolve_nmcli_path() -> Result<PathBuf, String> {
    #[cfg(target_os = "linux")]
    {
        crate::security::system_bin::linux_nmcli_path()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err("nmcli is only supported on Linux.".into())
    }
}

#[cfg(not(target_os = "windows"))]
fn nmcli_ignore_auto_dns_is_dhcp(conn_name: &str, key: &str) -> bool {
    let Ok(nmcli) = resolve_nmcli_path() else {
        return true;
    };
    std::process::Command::new(nmcli)
        .args(["-t", "-f", key, "connection", "show", conn_name])
        .output()
        .ok()
        .map(|o| {
            let text = String::from_utf8_lossy(&o.stdout);
            !text.lines().any(|line| {
                let fields = split_nmcli_terse_fields(line);
                fields.len() >= 2 && fields[1].trim() == "yes"
            })
        })
        .unwrap_or(true)
}

#[cfg(not(target_os = "windows"))]
fn resolve_resolvectl_path() -> Result<PathBuf, String> {
    #[cfg(target_os = "linux")]
    {
        crate::security::system_bin::linux_resolvectl_path()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err("resolvectl is only supported on Linux.".into())
    }
}

#[cfg(any(test, not(target_os = "windows")))]
fn parse_resolvectl_status(stdout: &str) -> Vec<NetworkAdapter> {
    struct LinkSection {
        name: String,
        current_dns: Vec<String>,
        dns_servers: Vec<String>,
        has_dns_scope: bool,
        has_default_route: bool,
        has_catchall_domain: bool,
        in_dns_servers: bool,
        in_dns_domain: bool,
    }

    fn push_dns_tokens(target: &mut Vec<String>, value: &str) {
        for token in value.split_whitespace() {
            let ip_part = token.split('#').next().unwrap_or(token).trim();
            if ip_part.parse::<std::net::IpAddr>().is_ok()
                && !target.iter().any(|existing| existing == ip_part)
            {
                target.push(ip_part.to_string());
            }
        }
    }

    fn finalize_section(section: LinkSection, out: &mut Vec<NetworkAdapter>) {
        if is_ignored_linux_adapter("", &section.name) {
            return;
        }
        let mut combined = Vec::new();
        for ip in section.current_dns.into_iter().chain(section.dns_servers) {
            if !combined.iter().any(|existing| existing == &ip) {
                combined.push(ip);
            }
        }
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for ip in combined {
            match ip.parse::<std::net::IpAddr>() {
                Ok(std::net::IpAddr::V4(_)) => v4.push(ip),
                Ok(std::net::IpAddr::V6(_)) => v6.push(ip),
                Err(_) => {}
            }
        }
        if !section.has_default_route && !section.has_dns_scope && v4.is_empty() && v6.is_empty() {
            return;
        }
        let is_static_override = section.has_catchall_domain;
        out.push(NetworkAdapter {
            name: section.name.clone(),
            current_primary_dns: v4.first().cloned(),
            current_secondary_dns: v4.get(1).cloned(),
            is_dhcp: v4.is_empty() || !is_static_override,
            current_primary_dns_v6: v6.first().cloned(),
            current_secondary_dns_v6: v6.get(1).cloned(),
            is_dhcp_v6: v6.is_empty() || !is_static_override,
            device: Some(section.name),
        });
    }

    let mut adapters = Vec::new();
    let mut current: Option<LinkSection> = None;

    for raw_line in stdout.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !raw_line.starts_with(char::is_whitespace)
            && (trimmed == "Global" || trimmed.starts_with("Link "))
        {
            if let Some(section) = current.take() {
                finalize_section(section, &mut adapters);
            }
            if let Some(rest) = trimmed.strip_prefix("Link ") {
                if let (Some(open), Some(close)) = (rest.find('('), rest.find(')')) {
                    if close > open + 1 {
                        let ifname = rest[open + 1..close].trim();
                        if !ifname.is_empty() {
                            current = Some(LinkSection {
                                name: ifname.to_string(),
                                current_dns: Vec::new(),
                                dns_servers: Vec::new(),
                                has_dns_scope: false,
                                has_default_route: false,
                                has_catchall_domain: false,
                                in_dns_servers: false,
                                in_dns_domain: false,
                            });
                        }
                    }
                }
            }
            continue;
        }

        let Some(section) = current.as_mut() else {
            continue;
        };
        if let Some((key, value)) = trimmed.split_once(':').filter(|(k, v)| {
            (v.is_empty() || v.starts_with(' '))
                && !k.is_empty()
                && k.bytes().all(|b| b.is_ascii_alphabetic() || b == b' ')
        }) {
            let key = key.trim();
            let value = value.trim();
            section.in_dns_servers = false;
            section.in_dns_domain = false;
            match key {
                "Current Scopes" => {
                    section.has_dns_scope = value.split_whitespace().any(|tok| tok == "DNS");
                }
                "Protocols" => {
                    section.has_default_route =
                        value.split_whitespace().any(|tok| tok == "+DefaultRoute");
                }
                "Current DNS Server" => {
                    push_dns_tokens(&mut section.current_dns, value);
                }
                "DNS Servers" => {
                    push_dns_tokens(&mut section.dns_servers, value);
                    section.in_dns_servers = true;
                }
                "DNS Domain" => {
                    if value.split_whitespace().any(|tok| tok == "~.") {
                        section.has_catchall_domain = true;
                    }
                    section.in_dns_domain = true;
                }
                _ => {}
            }
        } else if section.in_dns_servers {
            push_dns_tokens(&mut section.dns_servers, trimmed);
        } else if section.in_dns_domain && trimmed.split_whitespace().any(|tok| tok == "~.") {
            section.has_catchall_domain = true;
        }
    }

    if let Some(section) = current.take() {
        finalize_section(section, &mut adapters);
    }
    adapters
}

#[cfg(any(test, not(target_os = "windows")))]
fn build_resolvectl_dns_args(
    link: &str,
    primary: &str,
    secondary: &str,
    ipv6_pair: Option<(&str, &str)>,
) -> Vec<String> {
    let mut args = vec!["dns".to_string(), link.to_string(), primary.to_string()];
    if !secondary.is_empty() && secondary != primary {
        args.push(secondary.to_string());
    }
    if let Some((p6, s6)) = ipv6_pair {
        if !p6.is_empty() {
            args.push(p6.to_string());
            if !s6.is_empty() && s6 != p6 {
                args.push(s6.to_string());
            }
        }
    }
    args
}

#[cfg(any(test, not(target_os = "windows")))]
fn build_resolvectl_domain_args(link: &str) -> Vec<String> {
    vec!["domain".to_string(), link.to_string(), "~.".to_string()]
}

#[cfg(not(target_os = "windows"))]
enum LinuxDnsBackend {
    Nmcli(PathBuf, Vec<NetworkAdapter>),
    Resolvectl(PathBuf, Vec<NetworkAdapter>),
}

#[cfg(not(target_os = "windows"))]
fn list_active_resolvectl_adapters(
    resolvectl: &std::path::Path,
) -> Result<Vec<NetworkAdapter>, String> {
    let output = std::process::Command::new(resolvectl)
        .arg("status")
        .output()
        .map_err(|error| format!("Failed to execute resolvectl: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "resolvectl status failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_resolvectl_status(&stdout))
}

#[cfg(not(target_os = "windows"))]
fn list_active_nmcli_adapters(nmcli: &std::path::Path) -> Result<Vec<NetworkAdapter>, String> {
    let output = std::process::Command::new(nmcli)
        .args([
            "-t",
            "-f",
            "NAME,TYPE,DEVICE,STATE",
            "connection",
            "show",
            "--active",
        ])
        .output()
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                "nmcli command not found (NetworkManager or systemd-resolved is required for system DNS management)."
                    .to_string()
            } else {
                format!("Failed to execute nmcli: {error}")
            }
        })?;

    if !output.status.success() {
        return Err(format!(
            "nmcli connection query failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    let mut adapters = vec![];
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let fields = split_nmcli_terse_fields(line);
        if fields.len() == 4 && fields[3] == "activated" {
            let name = fields[0].clone();
            let conn_type = fields[1].as_str();
            let device = fields[2].as_str();
            if is_ignored_linux_adapter(conn_type, device) {
                continue;
            }

            let (primary, secondary) = std::process::Command::new(nmcli)
                .args(["-t", "-f", "IP4.DNS", "device", "show", device])
                .output()
                .map(|d_out| parse_nmcli_dns_values(&d_out.stdout))
                .unwrap_or((None, None));
            let (primary_v6, secondary_v6) = std::process::Command::new(nmcli)
                .args(["-t", "-f", "IP6.DNS", "device", "show", device])
                .output()
                .map(|d_out| parse_nmcli_dns_values(&d_out.stdout))
                .unwrap_or((None, None));

            let is_dhcp = nmcli_ignore_auto_dns_is_dhcp(&name, "ipv4.ignore-auto-dns");
            let is_dhcp_v6 = nmcli_ignore_auto_dns_is_dhcp(&name, "ipv6.ignore-auto-dns");

            adapters.push(NetworkAdapter {
                name,
                current_primary_dns: primary,
                current_secondary_dns: secondary,
                is_dhcp,
                current_primary_dns_v6: primary_v6,
                current_secondary_dns_v6: secondary_v6,
                is_dhcp_v6,
                device: Some(device.to_string()),
            });
        }
    }
    Ok(adapters)
}

#[cfg(not(target_os = "windows"))]
fn detect_linux_dns_backend() -> Result<LinuxDnsBackend, String> {
    let nmcli_err = match resolve_nmcli_path() {
        Ok(nmcli) => match list_active_nmcli_adapters(&nmcli) {
            Ok(adapters) if !adapters.is_empty() => {
                return Ok(LinuxDnsBackend::Nmcli(nmcli, adapters));
            }
            Ok(_) => "No active NetworkManager connection found.".to_string(),
            Err(err) => err,
        },
        Err(err) => err,
    };

    match resolve_resolvectl_path() {
        Ok(resolvectl) => match list_active_resolvectl_adapters(&resolvectl) {
            Ok(adapters) if !adapters.is_empty() => {
                tracing::info!(
                    "Using systemd-resolved (resolvectl) fallback for system DNS management ({} active link(s)).",
                    adapters.len()
                );
                Ok(LinuxDnsBackend::Resolvectl(resolvectl, adapters))
            }
            Ok(_) => Err(format!(
                "{nmcli_err} Fallback systemd-resolved check found no active DNS link."
            )),
            Err(resolvectl_err) => Err(format!("{nmcli_err} {resolvectl_err}")),
        },
        Err(_) => Err(nmcli_err),
    }
}

#[cfg(not(target_os = "windows"))]
fn list_active_linux_adapters() -> Result<Vec<NetworkAdapter>, String> {
    match detect_linux_dns_backend()? {
        LinuxDnsBackend::Nmcli(_, adapters) | LinuxDnsBackend::Resolvectl(_, adapters) => {
            Ok(adapters)
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn get_active_adapters() -> Vec<NetworkAdapter> {
    list_active_linux_adapters().unwrap_or_default()
}

#[cfg(not(target_os = "windows"))]
fn apply_nmcli_connection_changes(conn_name: &str, device: Option<&str>) {
    let Ok(nmcli) = resolve_nmcli_path() else {
        tracing::warn!("nmcli binary not found; cannot reapply connection '{conn_name}'.");
        return;
    };
    if let Some(dev) = device.filter(|d| !d.is_empty()) {
        let reapply_ok = std::process::Command::new(&nmcli)
            .args(["device", "reapply", dev])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if reapply_ok {
            return;
        }
        tracing::warn!(
            "nmcli device reapply failed for '{dev}' (connection '{conn_name}'); falling back to connection up."
        );
    }
    match std::process::Command::new(&nmcli)
        .args(["con", "up", conn_name])
        .output()
    {
        Ok(output) if output.status.success() => {}
        Ok(output) => {
            tracing::warn!(
                "nmcli con up failed for '{conn_name}' (exit={:?}): {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Err(error) => {
            tracing::warn!("Failed to execute nmcli con up for '{conn_name}': {error}");
        }
    }
}

/// Applies the given DNS (IPv4 + matching IPv6 when known) to all active adapters.
#[cfg(target_os = "windows")]
pub fn apply_dns(primary: &str, secondary: &str) -> ApplyDnsResult {
    let primary = primary.trim();
    let secondary = secondary.trim();
    let has_secondary = !secondary.is_empty();
    if let Err(err) = validate_apply_dns_pair(primary, secondary) {
        return ApplyDnsResult {
            success: false,
            applied_adapters: vec![],
            error: Some(err.into()),
        };
    }
    let adapters = get_active_adapters();

    if adapters.is_empty() {
        return ApplyDnsResult {
            success: false,
            applied_adapters: vec![],
            error: Some("No active network adapter found.".into()),
        };
    }

    let ipv6_pair = ipv6_pair_for_ipv4(primary, secondary);
    let mut applied = vec![];
    let mut errors = Vec::new();

    for adapter in &adapters {
        let primary_args = build_windows_netsh_ipv4_set_args(&adapter.name, primary);
        let primary_res = Command::new(crate::security::system_bin::windows_netsh_path())
            .args(&primary_args)
            .creation_flags(CREATE_NO_WINDOW)
            .output();

        let primary_ok = primary_res
            .as_ref()
            .map(|o| o.status.success())
            .unwrap_or(false);

        if primary_ok {
            let secondary_ok = if !has_secondary || secondary == primary {
                true
            } else {
                let secondary_args = build_windows_netsh_ipv4_add_args(&adapter.name, secondary);
                Command::new(crate::security::system_bin::windows_netsh_path())
                    .args(&secondary_args)
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                    .map(|output| output.status.success())
                    .unwrap_or(false)
            };
            if secondary_ok {
                if let Some((p6, s6)) = ipv6_pair {
                    let v6_set_args = build_windows_netsh_ipv6_set_args(&adapter.name, p6);
                    match Command::new(crate::security::system_bin::windows_netsh_path())
                        .args(&v6_set_args)
                        .creation_flags(CREATE_NO_WINDOW)
                        .output()
                    {
                        Ok(o) if o.status.success() => {
                            if s6 != p6 {
                                let v6_add_args =
                                    build_windows_netsh_ipv6_add_args(&adapter.name, s6);
                                if let Ok(add_out) =
                                    Command::new(crate::security::system_bin::windows_netsh_path())
                                        .args(&v6_add_args)
                                        .creation_flags(CREATE_NO_WINDOW)
                                        .output()
                                {
                                    if !add_out.status.success() {
                                        tracing::warn!(
                                            "Secondary IPv6 DNS could not be applied to '{}': {}",
                                            adapter.name,
                                            String::from_utf8_lossy(&add_out.stderr).trim()
                                        );
                                    }
                                }
                            }
                        }
                        Ok(o) => {
                            tracing::warn!(
                                "IPv6 DNS apply skipped/failed for '{}' (IPv6 may be disabled): {}",
                                adapter.name,
                                String::from_utf8_lossy(&o.stderr).trim()
                            );
                        }
                        Err(e) => {
                            tracing::warn!("IPv6 DNS apply error for '{}': {e}", adapter.name);
                        }
                    }
                }
                applied.push(adapter.name.clone());
            } else {
                errors.push(format!(
                    "Secondary DNS could not be applied to '{}'.",
                    adapter.name
                ));
            }
        } else {
            let err = primary_res
                .map(|o| String::from_utf8_lossy(&o.stderr).to_string())
                .unwrap_or_else(|e| e.to_string());
            errors.push(format!("Adapter '{}' failed: {}", adapter.name, err.trim()));
        }
    }

    if errors.is_empty() {
        let verified = get_active_adapters();
        for adapter in &adapters {
            let matches = verified
                .iter()
                .find(|item| item.name == adapter.name)
                .is_some_and(|item| {
                    item.current_primary_dns.as_deref() == Some(primary)
                        && (!has_secondary
                            || secondary == primary
                            || item.current_secondary_dns.as_deref() == Some(secondary))
                });
            if !matches {
                errors.push(format!(
                    "Windows did not report the expected DNS values for '{}'.",
                    adapter.name
                ));
            }
        }
    }

    let is_successful = !applied.is_empty() && errors.is_empty();
    ApplyDnsResult {
        success: is_successful,
        applied_adapters: applied,
        error: if !is_successful || !errors.is_empty() {
            Some(errors.join(" "))
        } else {
            None
        },
    }
}

#[cfg(not(target_os = "windows"))]
fn apply_resolvectl_dns_for_link(
    resolvectl: &std::path::Path,
    link: &str,
    primary: &str,
    secondary: &str,
    ipv6_pair: Option<(&str, &str)>,
) -> Result<(), String> {
    let dns_args = build_resolvectl_dns_args(link, primary, secondary, ipv6_pair);
    let dns_out = std::process::Command::new(resolvectl)
        .args(&dns_args)
        .output()
        .map_err(|e| format!("resolvectl dns failed for '{link}': {e}"))?;
    if !dns_out.status.success() {
        return Err(format!(
            "resolvectl dns failed for '{link}': {}",
            String::from_utf8_lossy(&dns_out.stderr).trim()
        ));
    }

    let domain_args = build_resolvectl_domain_args(link);
    let domain_out = std::process::Command::new(resolvectl)
        .args(&domain_args)
        .output()
        .map_err(|e| format!("resolvectl domain failed for '{link}': {e}"))?;
    if !domain_out.status.success() {
        return Err(format!(
            "resolvectl domain failed for '{link}': {}",
            String::from_utf8_lossy(&domain_out.stderr).trim()
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub fn apply_dns(primary: &str, secondary: &str) -> ApplyDnsResult {
    let primary = primary.trim();
    let secondary = secondary.trim();
    if let Err(err) = validate_apply_dns_pair(primary, secondary) {
        return ApplyDnsResult {
            success: false,
            applied_adapters: vec![],
            error: Some(err.into()),
        };
    }

    let backend = match detect_linux_dns_backend() {
        Ok(backend) => backend,
        Err(error) => {
            return ApplyDnsResult {
                success: false,
                applied_adapters: vec![],
                error: Some(error),
            };
        }
    };

    let mut applied = vec![];
    let mut errors = Vec::new();
    let ipv6_pair = ipv6_pair_for_ipv4(primary, secondary);

    match backend {
        LinuxDnsBackend::Nmcli(nmcli, adapters) => {
            let dns_string = format_linux_dns_list(primary, secondary);
            for adapter in &adapters {
                let mod_res = if let Some((p6, s6)) = ipv6_pair {
                    let dns6_string = if s6 == p6 {
                        p6.to_string()
                    } else {
                        format!("{p6} {s6}")
                    };
                    let both_res = std::process::Command::new(&nmcli)
                        .args([
                            "con",
                            "mod",
                            &adapter.name,
                            "ipv4.dns",
                            &dns_string,
                            "ipv4.ignore-auto-dns",
                            "yes",
                            "ipv6.dns",
                            &dns6_string,
                            "ipv6.ignore-auto-dns",
                            "yes",
                        ])
                        .output();
                    match both_res {
                        Ok(o) if o.status.success() => Ok(o),
                        Ok(o) => {
                            tracing::warn!(
                                "nmcli IPv4+IPv6 DNS update failed for '{}': {}; retrying IPv4-only.",
                                adapter.name,
                                String::from_utf8_lossy(&o.stderr).trim()
                            );
                            std::process::Command::new(&nmcli)
                                .args([
                                    "con",
                                    "mod",
                                    &adapter.name,
                                    "ipv4.dns",
                                    &dns_string,
                                    "ipv4.ignore-auto-dns",
                                    "yes",
                                ])
                                .output()
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    std::process::Command::new(&nmcli)
                        .args([
                            "con",
                            "mod",
                            &adapter.name,
                            "ipv4.dns",
                            &dns_string,
                            "ipv4.ignore-auto-dns",
                            "yes",
                        ])
                        .output()
                };

                match mod_res {
                    Ok(o) if o.status.success() => {
                        apply_nmcli_connection_changes(&adapter.name, adapter.device.as_deref());
                        applied.push(adapter.name.clone());
                    }
                    Ok(o) => errors.push(format!(
                        "nmcli DNS apply failed for '{}': {}",
                        adapter.name,
                        String::from_utf8_lossy(&o.stderr).trim()
                    )),
                    Err(e) => errors.push(format!(
                        "nmcli DNS apply failed for '{}': {e}",
                        adapter.name
                    )),
                }
            }
        }
        LinuxDnsBackend::Resolvectl(resolvectl, adapters) => {
            for adapter in &adapters {
                let link = adapter.device.as_deref().unwrap_or(&adapter.name);
                match apply_resolvectl_dns_for_link(
                    &resolvectl,
                    link,
                    primary,
                    secondary,
                    ipv6_pair,
                ) {
                    Ok(()) => applied.push(adapter.name.clone()),
                    Err(err) => errors.push(err),
                }
            }
        }
    }

    ApplyDnsResult {
        success: !applied.is_empty() && errors.is_empty(),
        applied_adapters: applied,
        error: (!errors.is_empty()).then(|| errors.join(" ")),
    }
}

/// Reverts DNS (IPv4 + best-effort IPv6) back to DHCP (automatic).
#[cfg(target_os = "windows")]
pub fn reset_dns_to_dhcp() -> ApplyDnsResult {
    let adapters = get_active_adapters();
    if adapters.is_empty() {
        return ApplyDnsResult {
            success: false,
            applied_adapters: vec![],
            error: Some("No active network adapter was found for DHCP DNS restore.".into()),
        };
    }
    let mut applied = vec![];
    let mut errors = Vec::new();

    for adapter in &adapters {
        let v4_args = build_windows_netsh_ipv4_dhcp_args(&adapter.name);
        let res = Command::new(crate::security::system_bin::windows_netsh_path())
            .args(&v4_args)
            .creation_flags(CREATE_NO_WINDOW)
            .output();

        match res {
            Ok(output) if output.status.success() => {
                let v6_args = build_windows_netsh_ipv6_dhcp_args(&adapter.name);
                if let Ok(v6_out) = Command::new(crate::security::system_bin::windows_netsh_path())
                    .args(&v6_args)
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                {
                    if !v6_out.status.success() {
                        tracing::warn!(
                            "IPv6 DHCP DNS restore skipped/failed for '{}': {}",
                            adapter.name,
                            String::from_utf8_lossy(&v6_out.stderr).trim()
                        );
                    }
                }
                applied.push(adapter.name.clone());
            }
            Ok(output) => errors.push(format!(
                "DHCP DNS restore failed for '{}': {}",
                adapter.name,
                String::from_utf8_lossy(&output.stderr).trim()
            )),
            Err(error) => errors.push(format!(
                "DHCP DNS restore failed for '{}': {error}",
                adapter.name
            )),
        }
    }

    ApplyDnsResult {
        success: !adapters.is_empty() && errors.is_empty() && applied.len() == adapters.len(),
        applied_adapters: applied,
        error: (!errors.is_empty()).then(|| errors.join(" ")),
    }
}

#[cfg(target_os = "windows")]
pub fn restore_dns_snapshot(adapters: &[NetworkAdapter]) -> ApplyDnsResult {
    let mut applied = Vec::new();
    let mut errors = Vec::new();
    for adapter in adapters {
        let args = if adapter.is_dhcp || adapter.current_primary_dns.is_none() {
            build_windows_netsh_ipv4_dhcp_args(&adapter.name)
        } else {
            build_windows_netsh_ipv4_set_args(
                &adapter.name,
                adapter.current_primary_dns.as_deref().unwrap_or_default(),
            )
        };
        let result = Command::new(crate::security::system_bin::windows_netsh_path())
            .args(&args)
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        match result {
            Ok(output) if output.status.success() => {
                if !adapter.is_dhcp {
                    if let (Some(primary), Some(secondary)) = (
                        adapter.current_primary_dns.as_deref(),
                        adapter.current_secondary_dns.as_deref(),
                    ) {
                        if !secondary.is_empty() && secondary != primary {
                            let sec_args =
                                build_windows_netsh_ipv4_add_args(&adapter.name, secondary);
                            let secondary_ok =
                                Command::new(crate::security::system_bin::windows_netsh_path())
                                    .args(&sec_args)
                                    .creation_flags(CREATE_NO_WINDOW)
                                    .output()
                                    .map(|output| output.status.success())
                                    .unwrap_or(false);
                            if !secondary_ok {
                                errors.push(format!(
                                    "Secondary DNS restore failed for '{}'.",
                                    adapter.name
                                ));
                                continue;
                            }
                        }
                    }
                }
                // Best-effort IPv6 restore (adapter may have IPv6 disabled).
                let v6_args = if adapter.is_dhcp_v6 || adapter.current_primary_dns_v6.is_none() {
                    build_windows_netsh_ipv6_dhcp_args(&adapter.name)
                } else {
                    build_windows_netsh_ipv6_set_args(
                        &adapter.name,
                        adapter
                            .current_primary_dns_v6
                            .as_deref()
                            .unwrap_or_default(),
                    )
                };
                if let Ok(v6_out) = Command::new(crate::security::system_bin::windows_netsh_path())
                    .args(&v6_args)
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                {
                    if v6_out.status.success() {
                        if !adapter.is_dhcp_v6 {
                            if let (Some(p6), Some(s6)) = (
                                adapter.current_primary_dns_v6.as_deref(),
                                adapter.current_secondary_dns_v6.as_deref(),
                            ) {
                                if !s6.is_empty() && s6 != p6 {
                                    let sec6_args =
                                        build_windows_netsh_ipv6_add_args(&adapter.name, s6);
                                    let _ = Command::new(
                                        crate::security::system_bin::windows_netsh_path(),
                                    )
                                    .args(&sec6_args)
                                    .creation_flags(CREATE_NO_WINDOW)
                                    .output();
                                }
                            }
                        }
                    } else {
                        tracing::warn!(
                            "IPv6 DNS snapshot restore skipped/failed for '{}': {}",
                            adapter.name,
                            String::from_utf8_lossy(&v6_out.stderr).trim()
                        );
                    }
                }
                applied.push(adapter.name.clone());
            }
            Ok(output) => errors.push(format!(
                "DNS restore failed for '{}': {}",
                adapter.name,
                String::from_utf8_lossy(&output.stderr).trim()
            )),
            Err(error) => errors.push(format!(
                "DNS restore failed for '{}': {error}",
                adapter.name
            )),
        }
    }
    if errors.is_empty() {
        let current = query_windows_adapters(false);
        for expected in adapters {
            let verified = current
                .iter()
                .find(|adapter| adapter.name == expected.name)
                .is_some_and(|adapter| {
                    if expected.is_dhcp || expected.current_primary_dns.is_none() {
                        adapter.is_dhcp
                    } else {
                        !adapter.is_dhcp
                            && adapter.current_primary_dns == expected.current_primary_dns
                            && (expected.current_secondary_dns.is_none()
                                || adapter.current_secondary_dns == expected.current_secondary_dns)
                    }
                });
            if !verified {
                errors.push(format!(
                    "Windows did not verify the restored DNS snapshot for '{}'.",
                    expected.name
                ));
            }
        }
    }
    ApplyDnsResult {
        success: !adapters.is_empty() && errors.is_empty() && applied.len() == adapters.len(),
        applied_adapters: applied,
        error: (!errors.is_empty()).then(|| errors.join(" ")),
    }
}

#[cfg(not(target_os = "windows"))]
pub fn restore_dns_snapshot(adapters: &[NetworkAdapter]) -> ApplyDnsResult {
    if adapters.is_empty() {
        return reset_dns_to_dhcp();
    }
    let backend = match detect_linux_dns_backend() {
        Ok(backend) => backend,
        Err(error) => {
            return ApplyDnsResult {
                success: false,
                applied_adapters: vec![],
                error: Some(error),
            };
        }
    };

    let mut applied = Vec::new();
    let mut errors = Vec::new();

    match backend {
        LinuxDnsBackend::Nmcli(nmcli, active_list) => {
            let active_map: std::collections::HashMap<String, Option<String>> = active_list
                .into_iter()
                .map(|a| (a.name, a.device))
                .collect();

            for adapter in adapters {
                let (dns_arg, ignore_auto) = match (
                    adapter.is_dhcp,
                    adapter.current_primary_dns.as_deref(),
                    adapter.current_secondary_dns.as_deref(),
                ) {
                    (true, _, _) | (false, None, _) => (String::new(), "no"),
                    (false, Some(p), Some(s)) if !s.is_empty() && s != p => {
                        (format!("{p} {s}"), "yes")
                    }
                    (false, Some(p), _) => (p.to_string(), "yes"),
                };
                let (dns6_arg, ignore_auto_v6) = match (
                    adapter.is_dhcp_v6,
                    adapter.current_primary_dns_v6.as_deref(),
                    adapter.current_secondary_dns_v6.as_deref(),
                ) {
                    (true, _, _) | (false, None, _) => (String::new(), "no"),
                    (false, Some(p), Some(s)) if !s.is_empty() && s != p => {
                        (format!("{p} {s}"), "yes")
                    }
                    (false, Some(p), _) => (p.to_string(), "yes"),
                };

                // Always persist restored settings via `nmcli con mod` even for disconnected profiles.
                let both_res = std::process::Command::new(&nmcli)
                    .args([
                        "con",
                        "mod",
                        &adapter.name,
                        "ipv4.dns",
                        &dns_arg,
                        "ipv4.ignore-auto-dns",
                        ignore_auto,
                        "ipv6.dns",
                        &dns6_arg,
                        "ipv6.ignore-auto-dns",
                        ignore_auto_v6,
                    ])
                    .output();
                let mod_res = match both_res {
                    Ok(o) if o.status.success() => Ok(o),
                    Ok(o) => {
                        tracing::warn!(
                            "nmcli IPv4+IPv6 DNS restore failed for '{}': {}; retrying IPv4-only.",
                            adapter.name,
                            String::from_utf8_lossy(&o.stderr).trim()
                        );
                        std::process::Command::new(&nmcli)
                            .args([
                                "con",
                                "mod",
                                &adapter.name,
                                "ipv4.dns",
                                &dns_arg,
                                "ipv4.ignore-auto-dns",
                                ignore_auto,
                            ])
                            .output()
                    }
                    Err(e) => Err(e),
                };

                match mod_res {
                    Ok(o) if o.status.success() => {
                        // Only reapply live if the profile is currently active.
                        if let Some(active_dev) = active_map.get(&adapter.name) {
                            apply_nmcli_connection_changes(
                                &adapter.name,
                                active_dev.as_deref().or(adapter.device.as_deref()),
                            );
                        }
                        applied.push(adapter.name.clone());
                    }
                    Ok(o) => errors.push(format!(
                        "DNS restore failed for '{}': {}",
                        adapter.name,
                        String::from_utf8_lossy(&o.stderr).trim()
                    )),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => errors.push(
                        "nmcli command not found (NetworkManager or systemd-resolved is required for system DNS management)."
                            .to_string(),
                    ),
                    Err(e) => errors.push(format!("DNS restore failed for '{}': {e}", adapter.name)),
                }
            }
        }
        LinuxDnsBackend::Resolvectl(resolvectl, _) => {
            for adapter in adapters {
                let link = adapter.device.as_deref().unwrap_or(&adapter.name);
                if adapter.is_dhcp || adapter.current_primary_dns.is_none() {
                    match std::process::Command::new(&resolvectl)
                        .args(["revert", link])
                        .output()
                    {
                        Ok(o) if o.status.success() => applied.push(adapter.name.clone()),
                        Ok(o) => errors.push(format!(
                            "resolvectl revert failed for '{link}': {}",
                            String::from_utf8_lossy(&o.stderr).trim()
                        )),
                        Err(e) => {
                            errors.push(format!("resolvectl revert failed for '{link}': {e}"))
                        }
                    }
                } else {
                    let primary = adapter.current_primary_dns.as_deref().unwrap_or_default();
                    let secondary = adapter.current_secondary_dns.as_deref().unwrap_or_default();
                    let v6_pair = if !adapter.is_dhcp_v6 {
                        adapter.current_primary_dns_v6.as_deref().map(|p6| {
                            (
                                p6,
                                adapter.current_secondary_dns_v6.as_deref().unwrap_or(p6),
                            )
                        })
                    } else {
                        None
                    };
                    match apply_resolvectl_dns_for_link(
                        &resolvectl,
                        link,
                        primary,
                        secondary,
                        v6_pair,
                    ) {
                        Ok(()) => applied.push(adapter.name.clone()),
                        Err(err) => errors.push(err),
                    }
                }
            }
        }
    }

    ApplyDnsResult {
        success: !applied.is_empty() && errors.is_empty(),
        applied_adapters: applied,
        error: (!errors.is_empty()).then(|| errors.join(" ")),
    }
}

#[cfg(not(target_os = "windows"))]
pub fn reset_dns_to_dhcp() -> ApplyDnsResult {
    let backend = match detect_linux_dns_backend() {
        Ok(backend) => backend,
        Err(error) => {
            return ApplyDnsResult {
                success: false,
                applied_adapters: vec![],
                error: Some(error),
            };
        }
    };
    let mut applied = vec![];
    let mut errors = Vec::new();

    match backend {
        LinuxDnsBackend::Nmcli(nmcli, adapters) => {
            for adapter in &adapters {
                let both_res = std::process::Command::new(&nmcli)
                    .args([
                        "con",
                        "mod",
                        &adapter.name,
                        "ipv4.dns",
                        "",
                        "ipv4.ignore-auto-dns",
                        "no",
                        "ipv6.dns",
                        "",
                        "ipv6.ignore-auto-dns",
                        "no",
                    ])
                    .output();
                let mod_res = match both_res {
                    Ok(o) if o.status.success() => Ok(o),
                    Ok(o) => {
                        tracing::warn!(
                            "nmcli IPv4+IPv6 DHCP reset failed for '{}': {}; retrying IPv4-only.",
                            adapter.name,
                            String::from_utf8_lossy(&o.stderr).trim()
                        );
                        std::process::Command::new(&nmcli)
                            .args([
                                "con",
                                "mod",
                                &adapter.name,
                                "ipv4.dns",
                                "",
                                "ipv4.ignore-auto-dns",
                                "no",
                            ])
                            .output()
                    }
                    Err(e) => Err(e),
                };

                match mod_res {
                    Ok(o) if o.status.success() => {
                        apply_nmcli_connection_changes(&adapter.name, adapter.device.as_deref());
                        applied.push(adapter.name.clone());
                    }
                    Ok(o) => errors.push(format!(
                        "DHCP reset failed for '{}': {}",
                        adapter.name,
                        String::from_utf8_lossy(&o.stderr).trim()
                    )),
                    Err(e) => errors.push(format!("DHCP reset failed for '{}': {e}", adapter.name)),
                }
            }
        }
        LinuxDnsBackend::Resolvectl(resolvectl, adapters) => {
            for adapter in &adapters {
                let link = adapter.device.as_deref().unwrap_or(&adapter.name);
                match std::process::Command::new(&resolvectl)
                    .args(["revert", link])
                    .output()
                {
                    Ok(o) if o.status.success() => applied.push(adapter.name.clone()),
                    Ok(o) => errors.push(format!(
                        "resolvectl revert failed for '{link}': {}",
                        String::from_utf8_lossy(&o.stderr).trim()
                    )),
                    Err(e) => errors.push(format!("resolvectl revert failed for '{link}': {e}")),
                }
            }
        }
    }

    ApplyDnsResult {
        success: !applied.is_empty() && errors.is_empty(),
        applied_adapters: applied,
        error: (!errors.is_empty()).then(|| errors.join(" ")),
    }
}

/// Checks if the current DNS is a known trusted DNS.
/// Returns `false` if ISP DNS is used.
#[cfg(target_os = "windows")]
pub fn is_using_trusted_dns() -> bool {
    let trusted = [
        "127.0.0.1",
        "1.1.1.1",
        "1.0.0.1", // Cloudflare
        "8.8.8.8",
        "8.8.4.4", // Google
        "9.9.9.9",
        "149.112.112.112", // Quad9
        "208.67.222.222",
        "208.67.220.220", // OpenDNS
        "94.140.14.14",
        "94.140.15.15", // AdGuard
        "45.90.28.167",
        "45.90.30.167", // NextDNS
        "77.88.8.8",
        "77.88.8.1", // Yandex
        "194.242.2.4",
        "194.242.2.5", // Mullvad
    ];

    let adapters = get_active_adapters();
    for adapter in adapters {
        if let Some(primary) = &adapter.current_primary_dns {
            if trusted.contains(&primary.as_str()) {
                return true;
            }
        }
    }
    false
}

#[cfg(not(target_os = "windows"))]
pub fn is_using_trusted_dns() -> bool {
    let trusted = [
        "127.0.0.1",
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "149.112.112.112",
        "208.67.222.222",
        "208.67.220.220",
        "94.140.14.14",
        "94.140.15.15",
        "45.90.28.167",
        "45.90.30.167",
        "77.88.8.8",
        "77.88.8.1",
        "194.242.2.4",
        "194.242.2.5",
    ];

    let adapters = get_active_adapters();
    for adapter in adapters {
        if let Some(primary) = &adapter.current_primary_dns {
            if trusted.contains(&primary.as_str()) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_nmcli_terse_fields_unescapes_colons_and_backslashes_left_to_right() {
        let fields = split_nmcli_terse_fields(r"Home\: Office\\5G:802-11-wireless:wlan0:activated");
        assert_eq!(
            fields,
            vec!["Home: Office\\5G", "802-11-wireless", "wlan0", "activated"]
        );

        let trailing_escape = split_nmcli_terse_fields(r"My\\:ethernet:eth0:activated");
        assert_eq!(
            trailing_escape,
            vec!["My\\", "ethernet", "eth0", "activated"]
        );

        let v6 = split_nmcli_terse_fields(r"IP6.DNS[1]:2606\:4700\:4700\:\:1111");
        assert_eq!(v6, vec!["IP6.DNS[1]", "2606:4700:4700::1111"]);
    }

    #[test]
    fn parse_windows_adapters_json_handles_empty_single_and_array() {
        assert!(parse_windows_adapters_json(b"[]").unwrap().is_empty());
        assert!(parse_windows_adapters_json(b"   ").unwrap().is_empty());

        let single = br#"{"name":"Wi-Fi","dns":["1.1.1.1","1.0.0.1"],"dhcp":false,"dns6":["2606:4700:4700::1111"],"dhcp6":false}"#;
        let parsed = parse_windows_adapters_json(single).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "Wi-Fi");
        assert_eq!(parsed[0].current_primary_dns.as_deref(), Some("1.1.1.1"));
        assert_eq!(parsed[0].current_secondary_dns.as_deref(), Some("1.0.0.1"));
        assert!(!parsed[0].is_dhcp);
        assert_eq!(
            parsed[0].current_primary_dns_v6.as_deref(),
            Some("2606:4700:4700::1111")
        );
        assert_eq!(parsed[0].current_secondary_dns_v6, None);
        assert!(!parsed[0].is_dhcp_v6);

        let array = br#"[{"name":"Ethernet","dns":[null,"8.8.8.8"],"dhcp":true,"dns6":"2001:4860:4860::8888","dhcp6":true}]"#;
        let parsed_arr = parse_windows_adapters_json(array).unwrap();
        assert_eq!(parsed_arr.len(), 1);
        assert_eq!(
            parsed_arr[0].current_primary_dns.as_deref(),
            Some("8.8.8.8")
        );
        assert_eq!(
            parsed_arr[0].current_primary_dns_v6.as_deref(),
            Some("2001:4860:4860::8888")
        );
    }

    #[test]
    fn ipv6_pair_for_ipv4_maps_loopback_and_known_providers() {
        assert_eq!(
            ipv6_pair_for_ipv4("127.0.0.1", "127.0.0.1"),
            Some(("::1", "::1"))
        );
        assert_eq!(
            ipv6_pair_for_ipv4("1.1.1.1", "1.0.0.1"),
            Some(("2606:4700:4700::1111", "2606:4700:4700::1001"))
        );
        assert_eq!(
            ipv6_pair_for_ipv4("8.8.8.8", "8.8.4.4"),
            Some(("2001:4860:4860::8888", "2001:4860:4860::8844"))
        );
        assert_eq!(ipv6_pair_for_ipv4("192.0.2.1", "192.0.2.2"), None);
        assert_eq!(
            ipv6_pair_for_ipv4("1.1.1.1", ""),
            Some(("2606:4700:4700::1111", "2606:4700:4700::1111"))
        );
        assert_eq!(
            ipv6_pair_for_ipv4("8.8.8.8", ""),
            Some(("2001:4860:4860::8888", "2001:4860:4860::8888"))
        );
        assert_eq!(ipv6_pair_for_ipv4("192.0.2.1", ""), None);
    }

    #[test]
    fn apply_dns_pair_accepts_empty_secondary_and_formats_linux_list() {
        assert!(validate_apply_dns_pair("1.1.1.1", "").is_ok());
        assert!(validate_apply_dns_pair("1.1.1.1", "   ").is_ok());
        assert!(validate_apply_dns_pair("1.1.1.1", "1.0.0.1").is_ok());
        assert!(validate_apply_dns_pair("", "1.0.0.1").is_err());
        assert!(validate_apply_dns_pair("1.1.1.1", "not-an-ip").is_err());
        assert_eq!(format_linux_dns_list("1.1.1.1", ""), "1.1.1.1");
        assert_eq!(format_linux_dns_list("1.1.1.1", "1.1.1.1"), "1.1.1.1");
        assert_eq!(
            format_linux_dns_list("1.1.1.1", "1.0.0.1"),
            "1.1.1.1 1.0.0.1"
        );
    }

    #[test]
    fn windows_netsh_arg_builders_use_named_adapter_and_validate_no() {
        assert_eq!(
            build_windows_netsh_ipv4_set_args("static", "127.0.0.1"),
            vec![
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                "name=static",
                "source=static",
                "address=127.0.0.1",
                "validate=no",
            ]
        );
        assert_eq!(
            build_windows_netsh_ipv4_add_args("Wi-Fi", "1.0.0.1"),
            vec![
                "interface",
                "ipv4",
                "add",
                "dnsservers",
                "name=Wi-Fi",
                "address=1.0.0.1",
                "index=2",
                "validate=no",
            ]
        );
        assert_eq!(
            build_windows_netsh_ipv4_dhcp_args("Wi-Fi"),
            vec![
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                "name=Wi-Fi",
                "source=dhcp",
            ]
        );
        assert_eq!(
            build_windows_netsh_ipv6_set_args("Wi-Fi", "::1"),
            vec![
                "interface",
                "ipv6",
                "set",
                "dnsservers",
                "name=Wi-Fi",
                "source=static",
                "address=::1",
                "validate=no",
            ]
        );
        assert_eq!(
            build_windows_netsh_ipv6_add_args("Wi-Fi", "2606:4700:4700::1001"),
            vec![
                "interface",
                "ipv6",
                "add",
                "dnsservers",
                "name=Wi-Fi",
                "address=2606:4700:4700::1001",
                "index=2",
                "validate=no",
            ]
        );
        assert_eq!(
            build_windows_netsh_ipv6_dhcp_args("Wi-Fi"),
            vec![
                "interface",
                "ipv6",
                "set",
                "dnsservers",
                "name=Wi-Fi",
                "source=dhcp",
            ]
        );
    }

    #[test]
    fn network_adapter_deserializes_legacy_snapshot_with_ipv6_defaults() {
        let legacy = r#"{"name":"eth0","currentPrimaryDns":"192.168.1.1","currentSecondaryDns":null,"isDhcp":true}"#;
        let decoded: NetworkAdapter = serde_json::from_str(legacy).unwrap();
        assert!(decoded.is_dhcp_v6);
        assert_eq!(decoded.current_primary_dns_v6, None);
        assert_eq!(decoded.current_secondary_dns_v6, None);
        assert_eq!(decoded.device, None);
    }

    #[test]
    fn parse_resolvectl_status_skips_ignored_links_and_splits_v4_v6() {
        let sample = r#"
Global
         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
       DNS Servers: 9.9.9.9

Link 1 (lo)
    Current Scopes: none
         Protocols: -DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported

Link 2 (enp3s0)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
Current DNS Server: 1.1.1.1
       DNS Servers: 1.1.1.1 1.0.0.1#cloudflare-dns.com
                    2606:4700:4700::1111 2606:4700:4700::1001
        DNS Domain: ~.

Link 3 (docker0)
    Current Scopes: DNS
         Protocols: +DefaultRoute
       DNS Servers: 172.17.0.1

Link 4 (wlan0)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
       DNS Servers: 192.168.1.1

Link 5 (veth1234abcd)
    Current Scopes: none
"#;
        let parsed = parse_resolvectl_status(sample);
        assert_eq!(parsed.len(), 2);

        assert_eq!(parsed[0].name, "enp3s0");
        assert_eq!(parsed[0].device.as_deref(), Some("enp3s0"));
        assert_eq!(parsed[0].current_primary_dns.as_deref(), Some("1.1.1.1"));
        assert_eq!(parsed[0].current_secondary_dns.as_deref(), Some("1.0.0.1"));
        assert!(!parsed[0].is_dhcp);
        assert_eq!(
            parsed[0].current_primary_dns_v6.as_deref(),
            Some("2606:4700:4700::1111")
        );
        assert_eq!(
            parsed[0].current_secondary_dns_v6.as_deref(),
            Some("2606:4700:4700::1001")
        );
        assert!(!parsed[0].is_dhcp_v6);

        assert_eq!(parsed[1].name, "wlan0");
        assert_eq!(
            parsed[1].current_primary_dns.as_deref(),
            Some("192.168.1.1")
        );
        assert_eq!(parsed[1].current_secondary_dns, None);
        assert!(parsed[1].is_dhcp);
        assert!(parsed[1].is_dhcp_v6);
    }

    #[test]
    fn build_resolvectl_dns_args_deduplicates_and_formats_domain_override() {
        assert_eq!(
            build_resolvectl_dns_args("enp3s0", "127.0.0.1", "127.0.0.1", Some(("::1", "::1")),),
            vec!["dns", "enp3s0", "127.0.0.1", "::1"]
        );
        assert_eq!(
            build_resolvectl_dns_args(
                "wlan0",
                "1.1.1.1",
                "1.0.0.1",
                Some(("2606:4700:4700::1111", "2606:4700:4700::1001")),
            ),
            vec![
                "dns",
                "wlan0",
                "1.1.1.1",
                "1.0.0.1",
                "2606:4700:4700::1111",
                "2606:4700:4700::1001",
            ]
        );
        assert_eq!(
            build_resolvectl_domain_args("wlan0"),
            vec!["domain", "wlan0", "~."]
        );
    }
}
