# Linux Acceptance Test Specification — Vane DPI v0.2.0

## Overview
This document specifies the privileged manual acceptance test matrix for Linux environments (Ubuntu 22.04 / 24.04 LTS) using the verified 3-stage draft release artifacts from `.github/workflows/releases.yml`.

## Release Verification Commands
- Package resource check (Stage 2 CI gate — zero git working-tree mutation):
  ```bash
  node scripts/release/verify-linux-packages.cjs --deb <pkg.deb> --rpm <pkg.rpm> --appimage <pkg.AppImage> --output artifacts/evidence/linux-package-verification.json
  ```
- Privileged VM acceptance runner:
  ```bash
  sudo VANE_PACKAGE_PATH=<pkg.deb> VANE_FOREIGN_TABLE=<fixture> VANE_CLI_PATH=<vane-bin> bash scripts/acceptance/linux/run-all.sh true
  ```

## Acceptance Matrix

| Test ID | Test Category | Description | Execution Result |
| :--- | :--- | :--- | :---: |
| **LNX-01** | Packaging | `.deb` / `.rpm` / `.AppImage` extraction, `nfqws` SHA-256 & exec bit | NOT EXECUTED (VM Pending) |
| **LNX-02** | Filter Planner | `nftables` / `iptables` queue rule planning & NAT guard apply | NOT EXECUTED (VM Pending) |
| **LNX-03** | Rule Ownership | Table/chain comment ownership & foreign rule safety | NOT EXECUTED (VM Pending) |
| **LNX-04** | Engine Lifecycle | Start, pattern restart, stop, startup orphan recovery | NOT EXECUTED (VM Pending) |
| **LNX-05** | Diagnostics | Local checks & redacted diagnostics bundle export | NOT EXECUTED (VM Pending) |
| **LNX-06** | Uninstallation | Clean removal with zero orphan `nftables` chains or staged helpers | NOT EXECUTED (VM Pending) |
