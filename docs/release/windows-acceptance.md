# Windows Acceptance Test Specification — Vane DPI v0.2.0

## Overview
This document specifies the privileged manual acceptance test matrix for Windows 10/11 environments using the verified 3-stage draft release artifacts from `.github/workflows/releases.yml` and the automated harness `scripts/windows/Invoke-VaneAcceptance.ps1`.

## Release Verification Commands
- Package resource check (Stage 2 CI gate):
  ```powershell
  node scripts/release/verify-packaged-resources.cjs --installer <path-to-setup.exe> --extractor 'C:\Program Files\7-Zip\7z.exe' --extractor-installer <pinned-7z-installer.exe> --output artifacts/evidence/nsis-package-verification.json
  ```
- Harness regression check:
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows\Test-VaneAcceptanceHarness.ps1
  ```
- Guided VM evidence snapshot:
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows\Invoke-VaneAcceptance.ps1 -Mode Guided
  ```

## Acceptance Matrix

| Test ID | Test Category | Description | Execution Result |
| :--- | :--- | :--- | :---: |
| **WIN-01** | Installation | NSIS installer Authenticode/updater signature & per-machine install | NOT EXECUTED (VM Pending) |
| **WIN-02** | Engine Lifecycle | Start, stop, preset change, `winws` generation & clean shutdown | NOT EXECUTED (VM Pending) |
| **WIN-03** | Pattern Transaction | Whitelist, blacklist, all modes, revision commit & rollback | NOT EXECUTED (VM Pending) |
| **WIN-04** | DNS & Kill Switch | DoH/DoT transition, IPv4/IPv6 WinDivert/firewall kill switch rules | NOT EXECUTED (VM Pending) |
| **WIN-05** | Optimizer | Candidate measurement, original state restore | NOT EXECUTED (VM Pending) |
| **WIN-06** | Diagnostics | Local consistency checks, manual HTTPS probe & redacted bundle export | NOT EXECUTED (VM Pending) |
| **WIN-07** | Artifact Tamper | Modified `winws`/driver fails closed on launch | NOT EXECUTED (VM Pending) |
| **WIN-08** | Uninstallation | Clean removal, zero foreign process/rule impact | NOT EXECUTED (VM Pending) |
