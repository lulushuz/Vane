use crate::config::preset::Preset;
use futures::StreamExt;
use minisign_verify::{PublicKey, Signature};
use serde::{Deserialize, Serialize};
use std::path::Path;

async fn read_limited_text(response: reqwest::Response, maximum: usize) -> Result<String, String> {
    if response
        .content_length()
        .is_some_and(|length| length > maximum as u64)
    {
        return Err(format!("response exceeds {maximum} bytes"));
    }
    let mut bytes = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| e.to_string())?;
        if bytes.len() + chunk.len() > maximum {
            return Err(format!("response exceeds {maximum} bytes"));
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).map_err(|e| e.to_string())
}

/// The remote URL serving the dynamic presets manifest.
/// Points to the raw presets.json in the lulushuz/Vane-Presets GitHub repository.
pub const REMOTE_PRESETS_URL: &str =
    "https://raw.githubusercontent.com/lulushuz/Vane-Presets/main/presets.json";

/// The signature URL (Minisign ed25519 signature of the presets.json file).
/// Will be used once a signing pipeline is set up in the presets repo.
pub const REMOTE_PRESETS_SIG_URL: &str =
    "https://raw.githubusercontent.com/lulushuz/Vane-Presets/main/presets.json.minisig";

/// Embedded Minisign public key for verifying the remote JSON.
pub const MANIFEST_PUBLIC_KEY: &str = "RWQo/mHXZdRyPdQNeH2YrFR8+knwokccmntw3cd24APtrqtxnbHGGaY7";

/// Minimum accepted remote preset manifest version when no higher cached version exists.
pub const EMBEDDED_PRESETS_BASELINE_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemVerIdentifier {
    Numeric(u64),
    AlphaNumeric(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<SemVerIdentifier>,
}

fn parse_numeric_no_leading_zero(part: &str) -> Result<u64, String> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid numeric semver component: '{part}'"));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(format!("leading zeros forbidden in semver: '{part}'"));
    }
    part.parse::<u64>()
        .map_err(|_| format!("semver numeric overflow: '{part}'"))
}

pub fn parse_semver(raw: &str) -> Result<SemVer, String> {
    let without_build = raw.split_once('+').map(|(core, _)| core).unwrap_or(raw);
    let (core, pre_str) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };
    let core_parts: Vec<&str> = core.split('.').collect();
    if core_parts.len() != 3 {
        return Err(format!("semver must be MAJOR.MINOR.PATCH: '{raw}'"));
    }
    let major = parse_numeric_no_leading_zero(core_parts[0])?;
    let minor = parse_numeric_no_leading_zero(core_parts[1])?;
    let patch = parse_numeric_no_leading_zero(core_parts[2])?;

    let mut prerelease = Vec::new();
    if let Some(pre) = pre_str {
        if pre.is_empty() {
            return Err(format!("empty prerelease section in semver: '{raw}'"));
        }
        for ident in pre.split('.') {
            if ident.is_empty()
                || !ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(format!(
                    "invalid prerelease identifier '{ident}' in '{raw}'"
                ));
            }
            if ident.bytes().all(|b| b.is_ascii_digit()) {
                prerelease.push(SemVerIdentifier::Numeric(parse_numeric_no_leading_zero(
                    ident,
                )?));
            } else {
                prerelease.push(SemVerIdentifier::AlphaNumeric(ident.to_string()));
            }
        }
    }

    Ok(SemVer {
        major,
        minor,
        patch,
        prerelease,
    })
}

pub fn compare_semver(a: &SemVer, b: &SemVer) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a.major, a.minor, a.patch).cmp(&(b.major, b.minor, b.patch)) {
        Ordering::Equal => {}
        non_eq => return non_eq,
    }
    match (a.prerelease.is_empty(), b.prerelease.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => {
            for (ia, ib) in a.prerelease.iter().zip(b.prerelease.iter()) {
                let ord = match (ia, ib) {
                    (SemVerIdentifier::Numeric(na), SemVerIdentifier::Numeric(nb)) => na.cmp(nb),
                    (SemVerIdentifier::Numeric(_), SemVerIdentifier::AlphaNumeric(_)) => {
                        Ordering::Less
                    }
                    (SemVerIdentifier::AlphaNumeric(_), SemVerIdentifier::Numeric(_)) => {
                        Ordering::Greater
                    }
                    (SemVerIdentifier::AlphaNumeric(sa), SemVerIdentifier::AlphaNumeric(sb)) => {
                        sa.cmp(sb)
                    }
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            a.prerelease.len().cmp(&b.prerelease.len())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionTransition {
    UpdateAllowed,
    Unchanged,
    Downgrade { incoming: String, floor: String },
}

pub fn check_remote_version_transition(
    incoming: &str,
    cached_version: Option<&str>,
) -> Result<VersionTransition, String> {
    let incoming_ver = parse_semver(incoming)?;
    let baseline_ver = parse_semver(EMBEDDED_PRESETS_BASELINE_VERSION)?;

    let (floor_str, floor_ver) = match cached_version {
        Some(cached) => {
            let cached_ver = parse_semver(cached)?;
            if compare_semver(&cached_ver, &baseline_ver) == std::cmp::Ordering::Greater {
                (cached.to_string(), cached_ver)
            } else {
                (EMBEDDED_PRESETS_BASELINE_VERSION.to_string(), baseline_ver)
            }
        }
        None => (EMBEDDED_PRESETS_BASELINE_VERSION.to_string(), baseline_ver),
    };

    match compare_semver(&incoming_ver, &floor_ver) {
        std::cmp::Ordering::Less => Ok(VersionTransition::Downgrade {
            incoming: incoming.to_string(),
            floor: floor_str,
        }),
        std::cmp::Ordering::Equal if cached_version == Some(incoming) => {
            Ok(VersionTransition::Unchanged)
        }
        _ => Ok(VersionTransition::UpdateAllowed),
    }
}

/// The manifest fetched from the remote endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemotePresetsManifest {
    /// Semantic version string. Used to diff against cached version.
    pub version: String,
    /// ISO date string for display purposes (e.g. "2026-04-18").
    pub updated_at: String,
    pub presets: Vec<Preset>,
}

pub type PresetManifest = RemotePresetsManifest;

#[derive(Debug, thiserror::Error)]
pub enum PresetError {
    #[error("I/O Hatası: {0}")]
    Io(#[from] std::io::Error),
    #[error("Doğrulama Hatası: {0}")]
    Verification(String),
    #[error("JSON Serileştirme Hatası: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Genel Hata: {0}")]
    General(String),
}

/// Categorizes the outcome of a remote fetch attempt.
#[derive(Debug)]
pub enum RemoteFetchOutcome {
    /// New presets downloaded and cached. (manifest, signature, raw_json)
    Updated(RemotePresetsManifest, String, String),
    /// Remote version matches cache — no write needed.
    VersionUnchanged,
    /// Network is unreachable — caller should surface "offline" badge.
    Offline,
    /// Response received but JSON parsing failed.
    ParseError(String),
    /// Signature verification failed. Potential compromise or tampering.
    SignatureInvalid,
    /// Remote manifest version is lower than the cached or embedded baseline floor.
    VersionDowngrade { incoming: String, floor: String },
}

/// Fetches the remote presets manifest with a strict timeout and zero redirects.
///
/// Returns `RemoteFetchOutcome::Offline` for any network error,
/// so callers can always fall back to the local cache without panicking.
pub async fn fetch_remote_presets(
    _client: &reqwest::Client,
    cached_version: Option<&str>,
) -> RemoteFetchOutcome {
    fetch_remote_presets_from_urls(
        REMOTE_PRESETS_URL,
        REMOTE_PRESETS_SIG_URL,
        MANIFEST_PUBLIC_KEY,
        cached_version,
    )
    .await
}

pub(crate) async fn fetch_remote_presets_from_urls(
    manifest_url: &str,
    sig_url: &str,
    pubkey_b64: &str,
    cached_version: Option<&str>,
) -> RemoteFetchOutcome {
    let client = match reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(5))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("Failed to build dedicated remote presets HTTP client: {e}");
            return RemoteFetchOutcome::Offline;
        }
    };

    let response = match client
        .get(manifest_url)
        .timeout(std::time::Duration::from_secs(5))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("Remote presets fetch failed (offline?): {}", e);
            return RemoteFetchOutcome::Offline;
        }
    };
    if !response.status().is_success() {
        tracing::warn!(
            "Remote presets fetch returned non-success status: {}",
            response.status()
        );
        return RemoteFetchOutcome::Offline;
    }

    let text = match read_limited_text(response, 1024 * 1024).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("Failed to read remote presets response: {}", e);
            return RemoteFetchOutcome::Offline;
        }
    };

    // ─── CVE-5: Mandatory Minisign ED25519 Verification (fail-closed) ───
    if pubkey_b64.is_empty() {
        tracing::error!("Remote presets public key is empty; refusing unsigned manifest.");
        return RemoteFetchOutcome::SignatureInvalid;
    }

    let sig_response = match client
        .get(sig_url)
        .timeout(std::time::Duration::from_secs(3))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("Signature fetch failed (Network or file missing): {}", e);
            return RemoteFetchOutcome::SignatureInvalid;
        }
    };
    if !sig_response.status().is_success() {
        tracing::error!(
            "Signature fetch returned non-success status: {}",
            sig_response.status()
        );
        return RemoteFetchOutcome::SignatureInvalid;
    }

    let sig_text = match read_limited_text(sig_response, 64 * 1024).await {
        Ok(t) => t,
        Err(_) => return RemoteFetchOutcome::SignatureInvalid,
    };

    let pub_key = match PublicKey::from_base64(pubkey_b64) {
        Ok(k) => k,
        Err(e) => {
            tracing::error!("Embedded public key is invalid: {}", e);
            return RemoteFetchOutcome::SignatureInvalid;
        }
    };

    let signature = match Signature::decode(&sig_text) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("Signature file (sig) could not be parsed: {}", e);
            return RemoteFetchOutcome::SignatureInvalid;
        }
    };

    if let Err(e) = pub_key.verify(text.as_bytes(), &signature, false) {
        tracing::error!(
            "CRITICAL WARNING (CVE-5): Presets JSON signature verification failed! Tampering detected: {}",
            e
        );
        return RemoteFetchOutcome::SignatureInvalid;
    }
    tracing::debug!("Remote presets signature verification passed.");
    let signature_data = sig_text;
    // ────────────────────────────────────────────

    let manifest: RemotePresetsManifest = match serde_json::from_str(&text) {
        Ok(m) => m,
        Err(e) => {
            tracing::error!("Remote presets JSON parse error: {}", e);
            return RemoteFetchOutcome::ParseError(e.to_string());
        }
    };

    match check_remote_version_transition(&manifest.version, cached_version) {
        Ok(VersionTransition::Unchanged) => {
            tracing::debug!(
                "Remote presets are up to date (v{}), cache is valid.",
                manifest.version
            );
            return RemoteFetchOutcome::VersionUnchanged;
        }
        Ok(VersionTransition::Downgrade { incoming, floor }) => {
            tracing::error!(
                "Rejected remote presets downgrade: incoming v{incoming} < floor v{floor}"
            );
            return RemoteFetchOutcome::VersionDowngrade { incoming, floor };
        }
        Ok(VersionTransition::UpdateAllowed) => {}
        Err(error) => {
            tracing::error!("Rejected remote presets with invalid semver: {error}");
            return RemoteFetchOutcome::ParseError(error);
        }
    }

    if let Err(error) = crate::config::loader::validate_remote_presets(&manifest.presets) {
        tracing::error!("Rejected remote presets failing local validation: {error}");
        return RemoteFetchOutcome::ParseError(error.to_string());
    }

    tracing::info!(
        "Remote presets updated: v{} ({})",
        manifest.version,
        manifest.updated_at
    );
    RemoteFetchOutcome::Updated(manifest, signature_data, text)
}

/// Loads the cached preset manifest from disk.
///
/// Returns `None` if the cache file doesn't exist or is corrupted.
/// Corruption results in a warning log — not a hard failure.
pub fn load_cached_presets(app_data: &Path) -> Option<RemotePresetsManifest> {
    let manifest = if !MANIFEST_PUBLIC_KEY.is_empty() {
        if let Ok(pub_key) = PublicKey::from_base64(MANIFEST_PUBLIC_KEY) {
            load_cached_presets_verified(app_data, &pub_key).ok()
        } else {
            None
        }
    } else {
        let cache_path = app_data.join("remote_presets_cache.json");
        let content = std::fs::read_to_string(cache_path).ok()?;
        serde_json::from_str(&content).ok()
    }?;
    crate::config::loader::validate_remote_presets(&manifest.presets).ok()?;
    Some(manifest)
}

/// Atomically writes the manifest and signature to the cache files.
///
/// Uses a temp file + rename pattern to prevent partial writes from
/// leaving the cache in a corrupted state on power loss or crash.
pub fn save_cached_presets(
    manifest: &RemotePresetsManifest,
    signature: &str,
    app_data: &Path,
) -> Result<(), String> {
    let content = serde_json::to_string_pretty(manifest)
        .map_err(|e| format!("Serialization error: {}", e))?;

    // We block_on the async save_cached_presets_with_sig for compatibility
    tauri::async_runtime::block_on(async {
        save_cached_presets_with_sig(manifest, &content, signature, app_data).await
    })
    .map_err(|e| e.to_string())
}

pub async fn save_cached_presets_with_sig(
    _manifest: &PresetManifest,
    raw_json: &str,
    signature: &str,
    dir: &Path,
) -> Result<(), PresetError> {
    let cache_path = dir.join("remote_presets_cache.json");
    let sig_path = dir.join("remote_presets_cache.json.minisig");
    crate::settings::atomic_replace_bytes(&sig_path, signature.as_bytes())
        .map_err(PresetError::General)?;
    crate::settings::atomic_replace_bytes(&cache_path, raw_json.as_bytes())
        .map_err(PresetError::General)?;

    tracing::debug!("Remote presets cache and signature successfully written.");
    Ok(())
}

pub fn load_cached_presets_verified(
    dir: &Path,
    public_key: &minisign_verify::PublicKey,
) -> Result<PresetManifest, PresetError> {
    let cache_path = dir.join("remote_presets_cache.json");
    let sig_path = dir.join("remote_presets_cache.json.minisig");

    let cache_exists = cache_path.exists();
    let sig_exists = sig_path.exists();

    match (cache_exists, sig_exists) {
        (false, false) => Err(PresetError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "Önbellek dosyası bulunamadı",
        ))),
        (true, false) => {
            // JSON exists but signature missing - clean it up (legacy or tamper)
            let _ = std::fs::remove_file(&cache_path);
            Err(PresetError::Verification(
                "Önbellek imza dosyası eksik, önbellek silindi".into(),
            ))
        }
        (false, true) => {
            // Signature exists but JSON missing - clean it up
            let _ = std::fs::remove_file(&sig_path);
            Err(PresetError::Verification(
                "Önbellek JSON dosyası eksik, imza silindi".into(),
            ))
        }
        (true, true) => {
            let content = std::fs::read_to_string(&cache_path)?;
            let sig_content = std::fs::read_to_string(&sig_path)?;

            let signature = Signature::decode(&sig_content).map_err(|e| {
                let _ = std::fs::remove_file(&cache_path);
                let _ = std::fs::remove_file(&sig_path);
                PresetError::Verification(format!(
                    "Önbellek imzası çözümlenemedi, dosyalar silindi: {}",
                    e
                ))
            })?;

            if let Err(e) = public_key.verify(content.as_bytes(), &signature, false) {
                let _ = std::fs::remove_file(&cache_path);
                let _ = std::fs::remove_file(&sig_path);
                return Err(PresetError::Verification(format!(
                    "CRITICAL WARNING (Cache Tampering Detected): Önbellek imza doğrulaması başarısız! Dosyalar silindi: {}",
                    e
                )));
            }

            let manifest = serde_json::from_str::<PresetManifest>(&content)?;
            tracing::info!(
                "Verified remote presets loaded from cache: v{}",
                manifest.version
            );
            Ok(manifest)
        }
    }
}

#[cfg(test)]
mod semver_tests {
    use super::*;

    #[test]
    fn semver_parser_fails_closed_on_invalid_inputs() {
        for bad in [
            "not-a-ver",
            "1.0",
            "01.0.0",
            "1.02.0",
            "1.0.0-",
            "1.0.0-bad_pre",
            "",
        ] {
            assert!(
                parse_semver(bad).is_err(),
                "invalid semver unexpectedly parsed: {bad}"
            );
        }
        assert!(check_remote_version_transition("not-a-ver", Some("1.0.0")).is_err());
        assert!(check_remote_version_transition("1.1.0", Some("bad")).is_err());
    }

    #[test]
    fn semver_transition_handles_prerelease_and_baseline_floor() {
        assert_eq!(
            check_remote_version_transition("1.2.0", Some("1.2.0-rc.1")).unwrap(),
            VersionTransition::UpdateAllowed
        );
        assert_eq!(
            check_remote_version_transition("1.2.0-rc.1", Some("1.2.0")).unwrap(),
            VersionTransition::Downgrade {
                incoming: "1.2.0-rc.1".into(),
                floor: "1.2.0".into(),
            }
        );
        assert_eq!(
            check_remote_version_transition("1.2.0-rc.10", Some("1.2.0-rc.2")).unwrap(),
            VersionTransition::UpdateAllowed
        );
        assert_eq!(
            check_remote_version_transition("0.9.9", None).unwrap(),
            VersionTransition::Downgrade {
                incoming: "0.9.9".into(),
                floor: EMBEDDED_PRESETS_BASELINE_VERSION.into(),
            }
        );
        assert_eq!(
            check_remote_version_transition("1.0.0", None).unwrap(),
            VersionTransition::UpdateAllowed
        );
        assert_eq!(
            check_remote_version_transition("1.0.0", Some("1.0.0")).unwrap(),
            VersionTransition::Unchanged
        );
    }
}
