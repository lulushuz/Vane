# Security Policy

We take the security of Vane seriously. This document outlines how to report security vulnerabilities and our policy regarding security updates.

## Supported Versions

Only the latest stable release of Vane is supported with security updates. We recommend always running the latest version.

| Version | Supported |
| ------- | --------- |
| v0.2.0+ | ✅ |
| < v0.2.0| ❌ |

## Reporting a Vulnerability

**Please do not report security vulnerabilities via public GitHub issues.**

If you identify a security vulnerability in Vane, please report it privately through one of the following channels:

| Channel | Contact |
|---------|---------|
| 📧 Email | **alp@archey.com.tr** |
| 💬 Discord | **[lulushu](https://discord.com/users/852103749228036136)** (ID: 852103749228036136) |
| 🔒 GitHub | Security → Advisories → New private advisory |

### Reporting Guidelines

1. Include a **detailed description** of the vulnerability.
2. Provide clear **steps to reproduce** the issue.
3. Attach a **Proof of Concept (PoC)** if available.
4. Specify the **affected version(s)** and operating system.

We will acknowledge your report within **48 hours**, validate the vulnerability, and coordinate a release patch. We follow responsible disclosure principles and ask that you give us reasonable time to patch the issue before making it public.

## Security Disclosure Process

1. **Report received** — You receive an acknowledgment within 48 hours.
2. **Validation** — We reproduce and verify the issue.
3. **Patch development** — A fix is developed and tested.
4. **Release** — A new version is published with the patch.
5. **Public disclosure** — After the fix is distributed, the vulnerability may be publicly disclosed.

## Presets & Binary Verification

Vane uses separate Minisign Ed25519 public keys for application updates and remote preset manifests.

### Application Updater (Tauri) Public Key
Key ID: `7C5B2A952B3E3C8E` (embedded in `src-tauri/tauri.conf.json` → `plugins.updater.pubkey`):

```text
untrusted comment: minisign public key: 7C5B2A952B3E3C8E
RWSOPD4rlSpbfGeqBE+JNz4WPbI5E1Au0fFmiZwhd1SQRkrQT4RvPtwV
```

### Remote Presets Manifest Public Key
Embedded in `src-tauri/src/presets/remote.rs` → `MANIFEST_PUBLIC_KEY`:

```text
RWQo/mHXZdRyPdQNeH2YrFR8+knwokccmntw3cd24APtrqtxnbHGGaY7
```

Verify a downloaded remote preset payload with `minisign`:

```bash
minisign -Vm presets.json -x presets.json.minisig -P RWQo/mHXZdRyPdQNeH2YrFR8+knwokccmntw3cd24APtrqtxnbHGGaY7
```

Verify a release update artifact with `minisign`:

```bash
minisign -Vm <file> -P RWSOPD4rlSpbfGeqBE+JNz4WPbI5E1Au0fFmiZwhd1SQRkrQT4RvPtwV
```
