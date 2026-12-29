<p align="center">
  <img src="src-tauri/icons/icon.png" width="160" alt="Vane Logo">
</p>

<h1 align="center">Vane DPI</h1>

<p align="center">
  <strong>Advanced DPI Bypass and Encrypted DNS Control Center (Powered by Zapret)</strong>
</p>

<p align="center">
  <a href="docs/translations/README.tr.md"><img src="https://img.shields.io/badge/Türkçe-TR-red?style=flat-square&labelColor=black" alt="Türkçe"></a>
  <a href="docs/translations/README.ru.md"><img src="https://img.shields.io/badge/Русский-RU-blue?style=flat-square&labelColor=black" alt="Русский"></a>
  <a href="docs/translations/README.zh.md"><img src="https://img.shields.io/badge/简体中文-ZH-yellow?style=flat-square&labelColor=black" alt="简体中文"></a>
  <a href="docs/translations/README.fa.md"><img src="https://img.shields.io/badge/فارسی-FA-green?style=flat-square&labelColor=black" alt="فارسی"></a>
</p>

<p align="center">
  <a href="https://archey.com.tr"><img src="docs/assets/archey-badge.svg" alt="Made By Archey"></a>
  <img src="https://img.shields.io/github/actions/workflow/status/lulushuz/Vane/releases.yml?style=flat-square&label=build&labelColor=black" alt="Build Status">
  <img src="https://img.shields.io/github/license/lulushuz/Vane?style=flat-square&color=blue&labelColor=black" alt="License">
  <img src="https://img.shields.io/github/v/release/lulushuz/Vane?style=flat-square&color=blue&label=release&labelColor=black" alt="Release Version">
  <a href="https://discord.com/users/852103749228036136"><img src="https://img.shields.io/badge/Discord-lulushu-5865F2?style=flat-square&logo=discord&logoColor=white&labelColor=black" alt="Discord"></a>
</p>

<p align="center">
  <img src="docs/assets/VanePre.png" width="580" alt="Vane Desktop Interface Preview">
</p>

---

## Table of Contents

- [1. What is Vane?](#1-what-is-vane)
  - [What Vane Automates](#what-vane-automates)
- [2. Core System Features](#2-core-system-features)
  - [2.1. DNS Guard: Local Encrypted DNS Resolver](#21-dns-guard-local-encrypted-dns-resolver)
  - [2.2. AdBlock DNS Filtering](#22-adblock-dns-filtering)
  - [2.3. Dual-Stack DNS Kill Switch](#23-dual-stack-dns-kill-switch)
  - [2.4. Auto-Recovery Watchdog](#24-auto-recovery-watchdog)
  - [2.5. SOCKS5 Upstream Proxy](#25-socks5-upstream-proxy)
  - [2.6. Remote Preset Synchronization](#26-remote-preset-synchronization)
  - [2.7. Tagged Logging Console](#27-tagged-logging-console)
  - [2.8. Platform-Aware Auto-Start](#28-platform-aware-auto-start)
  - [2.9. Network Change Detection](#29-network-change-detection)
- [3. Security and System Architecture](#3-security-and-system-architecture)
  - [3.1. Supply-Chain and TOCTOU Binary Verification](#31-supply-chain-and-toctou-binary-verification)
  - [3.2. Privilege Isolation and Sandbox Integrity](#32-privilege-isolation-and-sandbox-integrity)
  - [3.3. IPC and WebView Hardening](#33-ipc-and-webview-hardening)
- [4. Built-in Presets and Quick Bypass Guide](#4-built-in-presets-and-quick-bypass-guide)
- [5. Linux and Windows Firewall Architecture](#5-linux-and-windows-firewall-architecture)
  - [5.1. Windows: WinDivert Pipeline](#51-windows-windivert-pipeline)
  - [5.2. Linux: Primary nftables Backend](#52-linux-primary-nftables-backend)
  - [5.3. Linux: iptables Fallback Lifecycle](#53-linux-iptables-fallback-lifecycle)
  - [5.4. Orphaned Filter Recovery](#54-orphaned-filter-recovery)
- [6. Installation and Building from Source](#6-installation-and-building-from-source)
  - [6.1. System Requirements](#61-system-requirements)
  - [6.2. Installation Packages](#62-installation-packages)
  - [6.3. Compilation Steps](#63-compilation-steps)
  - [6.4. Verification Gates](#64-verification-gates)
- [7. Troubleshooting, Limitations, License and Credits](#7-troubleshooting-limitations-license-and-credits)
  - [7.1. Troubleshooting](#71-troubleshooting)
  - [7.2. Technical Limitations](#72-technical-limitations)
  - [7.3. Credits and License](#73-credits-and-license)
  - [7.4. Community and Support](#74-community-and-support)

---

## 1. What is Vane?

Vane is an open-source graphical desktop application that controls the [zapret](https://github.com/bol-van/zapret) packet inspection evasion engine. It wraps the low-level `winws` (Windows) and `nfqws` (Linux) binaries into a lightweight desktop interface built with Tauri v2, Rust, React 18, and Zustand.

**Vane is not a VPN.** It never routes your internet traffic through a remote server or commercial proxy cluster. Instead, it runs on your local workstation, capturing and modifying outgoing connection handshakes at the packet level. These micro-modifications confuse Deep Packet Inspection (DPI) equipment deployed by internet service providers, allowing access to restricted domains while preserving your full native bandwidth and ping.

### What Vane Automates

| Task | Manual Zapret Setup | With Vane |
|------|---------------------|-----------|
| **Binary Integrity** | Unchecked local files | SHA-256 manifest + pre-spawn TOCTOU verification |
| **Engine Execution** | Long terminal commands with 20+ raw flags | One-click activation with `RuntimeCoordinator` state & bounded crash auto-restart |
| **DNS Encryption** | Manual OS stub configuration | Built-in DoH / DoT encrypted DNS with transactional rollback |
| **DNS Leak Protection** | External tools or unmanaged leaks | Dual-Stack (IPv4 + IPv6) Kill Switch |
| **Firewall Setup** | Manual driver installation or iptables commands | Automated nftables / iptables / WinDivert rulesets |
| **Crash and Filter Cleanup** | Lingering rules and broken networking | Windows Job Objects + Linux Orphan Recovery (`linux-engine-filter.json`) |
| **Preset Management** | Editing raw shell scripts | Visual editor, `.vane` bundle import/export, signed remote sync |
| **Connectivity Checks** | Manual curl or ping tests | Built-in health badge checking configured target reachability |

---

## 2. Core System Features

### 2.1. DNS Guard: Local Encrypted DNS Resolver

DNS Guard runs an embedded local resolver listening on `127.0.0.1:53` (with unprivileged Linux loopback NAT fallback to `15353`, or an ephemeral high loopback port if busy). It intercepts standard plaintext UDP/TCP port 53 DNS queries and forwards them over encrypted transport channels.

| Provider | Mode | Canonical Endpoint / Server | Status |
|----------|------|-----------------------------|--------|
| **Cloudflare** | Local Forwarder (DoH / DoT) & System DNS | `https://cloudflare-dns.com/dns-query` | ✅ Supported |
| **Google** | Local Forwarder (DoH / DoT) & System DNS | `https://dns.google/dns-query` | ✅ Supported |
| **AdGuard** | Direct System DNS | `94.140.14.14` / `94.140.15.15` | ✅ Supported (direct DNS) |
| **Custom** | Direct System DNS | User-specified IPv4 address(es) | ✅ Supported (direct DNS) |

**Protocol and Operational Capabilities:**

| Feature | Status |
|---------|--------|
| DNS-over-HTTPS (DoH) | ✅ Supported |
| DNS-over-TLS (DoT) | ✅ Supported |
| DNS-over-QUIC | ❌ Not supported (Use DoH or DoT) |
| In-memory DNS cache | ✅ Supported (with TTL compliance, 5,000-entry LRU limit) |
| Local domain fallback (`.local`, `.lan`) | ✅ Supported |
| Concurrency bounding | 100 parallel asynchronous workers |
| SOCKS5 proxy support for DoH | ✅ Supported (`socks5h://`, unauthenticated) |
| Transactional rollback on failure | ✅ Supported (`DnsTransactionManager`) |

> [!NOTE]
> Canonical preset files use the `.vane` extension. Legacy `.json` files remain fully supported for import compatibility.

### 2.2. AdBlock DNS Filtering

DNS Guard can optionally download and cache the [StevenBlack hosts list](https://github.com/StevenBlack/hosts), containing over 100,000 domains known for tracking, telemetry, and advertising. When enabled, queries matching a blocked domain receive an immediate `0.0.0.0` response without sending an upstream request.

### 2.3. Dual-Stack DNS Kill Switch

Standard DNS encryption leaves your connection vulnerable if an application queries an alternate public DNS server directly over plaintext port 53. Vane provides a Dual-Stack Kill Switch that isolates outbound port 53 traffic:

- **Windows:** Injects Windows Firewall rules using `netsh advfirewall` covering all IPv4 destinations (`0.0.0.0-127.0.0.0,127.0.0.2-255.255.255.255`) and IPv6 destinations (`::-::0,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff`), preserving local loopback traffic (`127.0.0.1` and `::1`).
- **Linux:** Deploys `nftables` (primary) or `iptables`/`ip6tables` (fallback) rules via the root-owned typed `vane-net-helper`, blocking outbound plaintext port 53 traffic outside loopback while exempting DoH (`tcp dport 443`) and DoT (`tcp dport 853`).

### 2.4. Auto-Recovery Watchdog

The Watchdog task periodically probes the configured target domain (default: `example.com`) over the active DoH or DoT upstream. After 3 consecutive resolution failures, it safely reverts system DNS and disables the Kill Switch and forwarder via `DnsTransactionManager`, persists the updated flags, and notifies the UI.

### 2.5. SOCKS5 Upstream Proxy

For networks where DoH endpoints face IP-level blocks, Vane routes outgoing DoH queries through an unauthenticated `socks5h://` upstream proxy so hostname resolution occurs on the proxy side. Because DoT does not route through SOCKS5 in the current resolver, selecting DoT while a SOCKS5 proxy is active is rejected to prevent DNS leaks.

### 2.6. Remote Preset Synchronization

You can synchronize verified bypass presets from the configured remote manifest:
- Presets load from local cache during startup without blocking on network latency.
- Background updates verify payload authenticity using cryptographic Minisign signatures.
- Built-in default presets cannot be overwritten by remote definitions.

### 2.7. Tagged Logging Console

Vane captures engine output and structured runtime events in real time using categorized tags:
- `[ENGINE]`: Low-level zapret engine lifecycle and packet events.
- `[DNS]`: DNS Guard resolution, watchdog, proxy, and cache activity.
- `[PATTERN]`: Bypass mode and domain list updates.
- `[SECURITY]`: Kill Switch state changes and privilege/integrity checks.
- `[SYSTEM]`: Settings recovery and network change events.
- `[ADBLOCK]`: AdBlock list status and filtering events.
- `[ERROR]`: Errors and critical failures.

Logs are selectable for manual copy, include one-click **Copy** and backend-synced **Clear** toolbar buttons, and can be exported with crash metadata via the redacted **Support Bundle** card in the Feedback tab. On Linux, DNS status detection includes a `systemd-resolved` (`resolvectl`) fallback when NetworkManager is unavailable.

### 2.8. Platform-Aware Auto-Start

Vane adapts login startup integration to the host operating system:
- **Windows:** Registers a Windows Task Scheduler job running with highest available privileges (`/rl highest`) so WinDivert can initialize without repeated UAC prompts.
- **Linux:** Writes an XDG desktop autostart entry (`~/.config/autostart/vane.desktop`) to launch Vane in tray mode within your desktop session.

### 2.9. Network Change Detection

- **Windows:** Listens to operating system `WM_DEVICECHANGE` events to detect adapter changes with zero polling overhead and notifies the UI to refresh DNS status.
- **Linux:** Automatic netlink network-change watching is not yet implemented; DNS status refreshes on user actions and startup.

---

## 3. Security and System Architecture

```
+--------------------------------------------------------------------------+
|                             Vane Architecture                            |
+--------------------------------------------------------------------------+
|  [ Web UI: React 18 + Zustand ]                                          |
|         |                                                                |
|  [ Tauri IPC Bridge ] -- (Strict CSP, Path & SSRF Allowlisting)          |
|         |                                                                |
|  [ Rust Core: RuntimeCoordinator, EngineManager, DnsTransactionManager ] |
|  [ Diagnostics: Panic Hook Crash Report, Redacted Support Bundle Export ]  |
|         |                                                                |
|   +-----+--------------------------------+                               |
|   | (Windows)                            | (Linux)                       |
|   v                                      v                               |
| [ WinDivert64.sys Driver ]         [ nftables / iptables via helper ]    |
| [ winws.exe Daemon ]               [ nfqws Daemon (Isolated setcap) ]    |
| [ Windows Job Object (Auto-Kill) ] [ Orphan Filter Recovery Tracker ]    |
+--------------------------------------------------------------------------+
```

### 3.1. Supply-Chain and TOCTOU Binary Verification

Vane embeds cryptographic SHA-256 digests and sizes into its compiled manifests (`src-tauri/security/native-artifacts.json` and `content-artifacts.json`). Before spawning `winws`, `WinDivert64.sys`, or `nfqws`, `Sha256ArtifactIntegrityVerifier` verifies file permissions/ownership (on Unix), size, and SHA-256 checksum. On Windows, the executable handle is locked with restrictive sharing while verifying; remote updates and remote preset downloads require valid Minisign Ed25519 signatures (see [SECURITY.md](SECURITY.md)).

### 3.2. Privilege Isolation and Sandbox Integrity

- **Linux Capability Restriction:** Root privileges (`pkexec setcap cap_net_admin,cap_net_raw+ep`) apply strictly to the isolated staged `nfqws` binary. Vane never assigns capabilities to the primary Tauri binary (`current_exe`), keeping WebKitGTK and its bubblewrap (`bwrap`) sandbox rootless and intact.
- **Typed Privileged Helper:** On Linux, firewall, Kill Switch, and DNS NAT operations execute through a root-owned POSIX shell helper (`vane-net-helper`) installed via `pkexec` bootstrap and invoked with strictly validated positional arguments (no arbitrary shell interpolation from user input).
- **Windows FFI Containment:** Unsafe Rust operations are isolated to narrow Win32 RAII/FFI boundaries (Windows Job Object management in `job.rs`, process token privilege checks, and liveness checks).

### 3.3. IPC and WebView Hardening

The frontend interface communicates with the Rust backend through a locked-down IPC layer:
- **Minimal Capability Scope:** The `default.json` capability configuration excludes `shell:allow-execute`, `fs:allow-read`, and `fs:allow-write`; `dialog:default` and window maximize/minimize permissions are scoped strictly to the `settings` window.
- **Path Traversal Defenses:** Export paths must pass `resolve_safe_export_path`, restricting file writes to Downloads, Documents, Desktop, or Temp directories and enforcing `.vane` or `.json` extensions.
- **SSRF Protection:** The `get_engine_health` command enforces a maximum of 16 targets (`MAX_HEALTH_TARGETS`) and confirms that every resolved target IP satisfies `is_public_ip`, blocking private, loopback, and carrier-grade NAT ranges.
- **Strict Hostlist Validation:** Presets cannot supply arbitrary `--hostlist=` or `--hostlist-exclude=` paths; Pattern mode writes canonicalized domain lists strictly inside Vane's app data directory.

---

## 4. Built-in Presets and Quick Bypass Guide

Vane ships with 12 built-in presets defined in [`presets/builtin.json`](presets/builtin.json):

| Preset ID | Label | Target Ports | Primary Strategy | Category |
|-----------|-------|--------------|------------------|----------|
| `default` | **Default** | TCP `80,443`, UDP `443` | `fake,multidisorder`, `split-pos=1`, `badseq`, `autottl` | `standard` |
| `aggressive-ttl` | **Aggressive TTL Strict** | TCP `80,443` | `fake`, `ttl=5`, `badseq` | `desyncFake` |
| `standard-split` | **Standard Split** | TCP `80,443` | `multisplit`, `split-pos=2` | `standard` |
| `youtube-quic` | **YouTube & QUIC Focus** | UDP `443` | `fake`, `autottl` | `quic` |
| `discord-voip` | **Discord & VoIP Fix** | UDP `50000-65535` | `fake`, `any-protocol`, `cutoff=d3` | `aggressive` |
| `deep-fragmentation` | **Deep Fragmentation** | TCP `443` | `syndata,multisplit`, `md5sig`, `split-pos=1` | `fragment` |
| `heavy-censorship` | **Heavy Censorship Evasion** | TCP `80,443` | `fake`, `repeats=6`, `any-protocol`, `cutoff=d3` | `aggressive` |
| `lightweight-gaming` | **Lightweight Gaming** | TCP `443` | `multisplit`, `split-pos=1` | `desync` |
| `oob-advanced` | **Faked Split Advanced** | TCP `443` | `fakedsplit`, `split-pos=1` | `desyncFake` |
| `https-sni-ghost` | **HTTPS SNI Ghost** | TCP `443` | `syndata,fake`, `autottl`, `md5sig` | `fragment` |
| `tr-1` | **TR 1 (Classic Split)** | TCP `80,443`, UDP `443` | `split`, `split-pos=4`, `md5sig`, `autottl` | `standard` |
| `tr-2` | **TR 2 (MultiSplit Focus)** | TCP `80,443`, UDP `443` | `multisplit`, `split-pos=1`, `badseq`, `autottl` | `standard` |

> [!TIP]
> **Technical Reference:** For packet flow details, TCP segmentation internals, fooling modes (`badsum`, `badseq`, `md5sig`), and parameter definitions, consult the [DPI and Zapret Internals Guide](docs/DPI_AND_ZAPRET_INTERNALS.md).

---

## 5. Linux and Windows Firewall Architecture

```
+--------------------------------------------------------------------------+
|                        Linux Packet Processing Loop                      |
+--------------------------------------------------------------------------+
| Outgoing Packet                                                          |
|       |                                                                  |
|       v                                                                  |
| [ nftables / iptables OUTPUT via vane-net-helper ]                       |
|   |-- (oifname "lo" return) -------------> Skip local loopback           |
|   |-- (mark 0x40000000 return) ----------> Skip packets sent by nfqws    |
|   +-- (tcp/udp target ports) ------------> NFQUEUE 1024..=61023 (bypass) |
|                                                     |                    |
|                                                     v                    |
|                                            [ nfqws daemon ]              |
|                                            Apply desync & reinject       |
+--------------------------------------------------------------------------+
```

### 5.1. Windows: WinDivert Pipeline

On Windows, Vane controls the `winws-x86_64-pc-windows-msvc.exe` executable, which interacts with the network stack via the signed `WinDivert64.sys` kernel driver. Process lifecycles are bound to a Windows Job Object configured with `KILL_ON_JOB_CLOSE`. When Vane exits or terminates unexpectedly, Windows automatically halts the daemon and releases network filters.

### 5.2. Linux: Primary nftables Backend

On Linux distributions with `nftables`, Vane manages rules through `vane-net-helper`:
- **Per-Generation Tables:** Each engine start uses a unique table name `vane_tbl_<prefix>_g<generation>` and a dynamically assigned NFQUEUE number in `1024..=61023`, preventing stale cleanup tasks from colliding with newer engine generations.
- **Loopback & Mark Exemption:** `oifname "lo" return` preserves local DNS and loopback traffic; `meta mark and 0x40000000 == 0x40000000 return` prevents reinjection loops.
- **Port Range Preservation:** Multi-port specifications such as `50000-65535` are preserved verbatim.

### 5.3. Linux: iptables Fallback Lifecycle

When `nftables` is unavailable, `vane-net-helper` deploys dedicated per-generation `iptables` / `ip6tables` chains, inserts the `0x40000000` mark exemption and `NFQUEUE --queue-num <qnum> --queue-bypass` rules, and cleanly unlinks, flushes, and removes the chains on teardown.

### 5.4. Orphaned Filter Recovery

Active Linux firewall, DNS NAT, and Kill Switch ownership records are persisted before applying rules (`linux-engine-filter.json`, `linux-dns-nat.json`, and Kill Switch metadata). On startup, Vane validates identifiers against strict allowlists and removes leftover rules automatically before starting new sessions.

---

## 6. Installation and Building from Source

### 6.1. System Requirements

| Platform | Minimum OS Version | Dependencies | Privileges |
|----------|--------------------|--------------|------------|
| **Windows** | Windows 10 (1809+) or Windows 11 | None (WinDivert driver embedded) | Administrator (UAC elevation) |
| **Linux** | Ubuntu 22.04+, Debian 12+, Fedora 38+, Arch | `libwebkit2gtk-4.1`, `nftables` or `iptables`, `polkit`, `libcap`, `NetworkManager` | Standard user (`pkexec` bootstrap for helper & `nfqws`) |

### 6.2. Installation Packages

Pre-compiled binaries are published on the [GitHub Releases](https://github.com/lulushuz/Vane/releases) page:
- **Windows:** Download and execute `Vane_0.4.0_x64-setup.exe` (NSIS installer).
- **Linux:** Download `vane_0.4.0_amd64.deb`, the `.rpm` package, or the portable `.AppImage` build.

```bash
# Debian / Ubuntu installation
sudo dpkg -i vane_0.4.0_amd64.deb

# AppImage execution
chmod +x Vane_0.4.0_amd64.AppImage
./Vane_0.4.0_amd64.AppImage
```

### 6.3. Compilation Steps

To build Vane from source:

```bash
# 1. Clone repository
git clone https://github.com/lulushuz/Vane.git
cd Vane

# 2. Install JavaScript dependencies
npm install

# 3. Launch development instance with hot-reload
npm run tauri dev

# 4. Compile optimized production release
npm run tauri build
```

### 6.4. Verification Gates

Before submitting code changes, verify your build passes the repository checks:

```bash
# Verify version consistency and artifact manifests
node scripts/release/check-version.cjs
node scripts/audit/update-artifact-manifest.js

# Rust formatting, linting, and unit/characterization tests
cargo fmt --manifest-path src-tauri/Cargo.toml --check
cargo clippy --manifest-path src-tauri/Cargo.toml --workspace --all-targets --all-features --locked -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml --locked

# Frontend tests, TypeScript check, and production bundle
npm test
npm run build
```

---

## 7. Troubleshooting, Limitations, License and Credits

### 7.1. Troubleshooting

| Symptom | Probable Cause | Corrective Action |
|---------|----------------|-------------------|
| **Engine fails to start on Windows** | Driver conflict with third-party tools | Exit GoodbyeDPI or other WinDivert services |
| **DNS resolution failure** | Upstream DoH blocked by ISP | Enable SOCKS5 upstream proxy in DNS settings (with DoH) |
| **Linux sandbox error on startup** | Capabilities applied to main binary | Verify `setcap` is applied only to staged `nfqws` |
| **Discord voice connection stuck** | UDP port ranges blocked | Select the `discord-voip` preset |
| **High latency during web browsing** | Window size (`wssize`) set too low | Increase `--wssize` value or use standard presets |
| **Rules remain after reboot on Linux** | Previous session crashed uncleanly | Vane removes stale rules automatically on launch |

### 7.2. Technical Limitations

Packet-level evasion operates within physical protocol boundaries:
- **IP Routing Blocks:** If an ISP drops all IP packets routed to a destination address, packet modification cannot restore connectivity. Use a proxy or VPN for IP-level blacklists.
- **Stateful Proxy Reassembly:** ISPs deploying terminating TCP proxies absorb manipulated segments and reconstruct standard streams before forwarding.
- **Root Certificate Inspection:** Evasion tools cannot bypass corporate SSL/TLS inspection proxies where custom CA certificates are installed in your workstation trust store.

### 7.3. Credits and License

- **[zapret](https://github.com/bol-van/zapret)** by bol-van: Packet manipulation core (`winws` and `nfqws`).
- **[WinDivert](https://reqrypt.org/windivert.html)** by basil00: Windows user-mode packet capture driver.
- **[Tauri](https://tauri.app)**: Cross-platform desktop application framework.
- **[StevenBlack/hosts](https://github.com/StevenBlack/hosts)**: Curated AdBlock hosts list.
- **[Minisign](https://jedisct1.github.io/minisign/)**: Cryptographic signature validation.

This project is licensed under the **GNU General Public License v3.0 only** (`GPL-3.0-only`). See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for complete terms.

### 7.4. Community and Support

- **Bug Reports and Discussions:** [GitHub Issues](https://github.com/lulushuz/Vane/issues)
- **Discord Contact:** [lulushu (Discord ID: 852103749228036136)](https://discord.com/users/852103749228036136)
- **Security Contacts:** Refer to [SECURITY.md](SECURITY.md) for vulnerability disclosure procedures.
