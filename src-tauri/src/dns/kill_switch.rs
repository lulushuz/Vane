use crate::dns::firewall_plan::{
    rebuild_owned_kill_switch_plan, FirewallExecutor, FirewallPlatform, KillSwitchOwnership,
    SystemFirewallExecutor,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tauri::{AppHandle, Manager};

const KILL_SWITCH_METADATA_FILE: &str = "dns-kill-switch.json";

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedKillSwitchMetadata {
    pub schema_version: u8,
    pub platform: FirewallPlatform,
    pub installation_id: String,
    pub instance_id: String,
    pub dns_revision: u64,
    pub dns_fingerprint: String,
    pub rule_names: Vec<String>,
    pub created_at: String,
    #[serde(default)]
    pub backend: Option<String>,
}

fn metadata_file_path(app: &AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_data_dir()
        .map(|directory| directory.join(KILL_SWITCH_METADATA_FILE))
        .map_err(|error| format!("AppData dir could not be resolved: {error}"))
}

pub fn save_kill_switch_metadata(
    app: &AppHandle,
    ownership: &KillSwitchOwnership,
) -> Result<(), String> {
    let path = metadata_file_path(app)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let payload = PersistedKillSwitchMetadata {
        schema_version: 2,
        platform: ownership.platform,
        installation_id: ownership.installation_id.clone(),
        instance_id: ownership.instance_id.clone(),
        dns_revision: ownership.revision.get(),
        dns_fingerprint: ownership.fingerprint.as_str().to_string(),
        rule_names: ownership.rule_ids.clone(),
        created_at: format!("{now}"),
        backend: ownership.linux_backend.clone(),
    };

    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| format!("KillSwitch metadata serialization failed: {e}"))?;

    crate::settings::atomic_replace_bytes(&path, &bytes)
        .map_err(|e| format!("KillSwitch metadata persistence failed: {e}"))
}

pub fn clear_kill_switch_metadata(app: &AppHandle) -> Result<(), String> {
    let path = metadata_file_path(app)?;
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("KillSwitch metadata could not be cleared: {e}")),
    }
}

pub(crate) fn is_valid_installation_id(value: &str) -> bool {
    (8..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

pub(crate) fn safe_identifier_prefix(value: &str, max_len: usize) -> String {
    value
        .bytes()
        .filter(|byte| byte.is_ascii_alphanumeric() || *byte == b'_' || *byte == b'-')
        .take(max_len)
        .map(char::from)
        .collect()
}

pub(crate) fn installation_short_prefix(installation_id: &str, max_len: usize) -> String {
    let trimmed = installation_id
        .strip_prefix("vane-inst-")
        .unwrap_or(installation_id);
    let prefix = safe_identifier_prefix(trimmed, max_len);
    if prefix.is_empty() {
        "v".to_string()
    } else {
        prefix
    }
}

pub(crate) fn load_or_create_installation_id_at(file_path: &std::path::Path) -> String {
    if file_path.exists() {
        if let Ok(content) = std::fs::read_to_string(file_path) {
            let id = content.trim();
            if is_valid_installation_id(id) {
                return id.to_string();
            }
        }
    }
    let new_id = format!("vn{:016x}", rand::random::<u64>());
    let _ = crate::settings::atomic_replace_bytes(file_path, new_id.as_bytes());
    new_id
}

pub fn get_or_create_installation_id(app: &AppHandle) -> String {
    let file_path = match app.path().app_data_dir() {
        Ok(dir) => dir.join("installation_id.txt"),
        Err(_) => return "vane-default-inst-id".to_string(),
    };
    load_or_create_installation_id_at(&file_path)
}

pub fn load_persisted_kill_switch_ownership(
    app: &AppHandle,
    active_installation_id: &str,
) -> Result<Option<KillSwitchOwnership>, String> {
    let path = metadata_file_path(app)?;
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("KillSwitch metadata could not be read: {error}")),
    };
    let metadata: PersistedKillSwitchMetadata =
        serde_json::from_slice(&bytes).map_err(|error| {
            format!("KillSwitch metadata is malformed or has an unsupported schema: {error}")
        })?;
    if metadata.schema_version != 2 {
        return Err(format!(
            "Unsupported KillSwitch metadata schema {}; platform cannot be safely inferred.",
            metadata.schema_version
        ));
    }
    if metadata.installation_id != active_installation_id {
        return Err(
            "KillSwitch metadata belongs to a foreign installation; cleanup was not attempted."
                .into(),
        );
    }
    Ok(Some(KillSwitchOwnership {
        installation_id: metadata.installation_id,
        instance_id: metadata.instance_id,
        revision: crate::dns::runtime_config::DnsConfigRevision(metadata.dns_revision),
        fingerprint: crate::dns::runtime_config::DnsConfigFingerprint(metadata.dns_fingerprint),
        platform: metadata.platform,
        rule_ids: metadata.rule_names,
        linux_backend: metadata.backend,
    }))
}

pub fn recover_orphan_kill_switch_rules(
    app: &AppHandle,
    active_installation_id: &str,
) -> Result<bool, String> {
    let Some(ownership) = load_persisted_kill_switch_ownership(app, active_installation_id)? else {
        return Ok(false);
    };
    let plan = rebuild_owned_kill_switch_plan(&ownership);
    let executor = SystemFirewallExecutor::new(ownership.platform);
    executor
        .remove_plan(&plan)
        .map_err(|error| format!("Orphan KillSwitch cleanup failed: {error}"))?;
    clear_kill_switch_metadata(app)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_roundtrip_preserves_linux_backend_and_accepts_legacy_json() {
        let meta = PersistedKillSwitchMetadata {
            schema_version: 2,
            platform: FirewallPlatform::Linux,
            installation_id: "vn0123456789abcdef".into(),
            instance_id: "dns-inst-1".into(),
            dns_revision: 3,
            dns_fingerprint: "fp".into(),
            rule_names: vec!["r1".into()],
            created_at: "100".into(),
            backend: Some("iptables".into()),
        };
        let json = serde_json::to_string(&meta).unwrap();
        let decoded: PersistedKillSwitchMetadata = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.backend.as_deref(), Some("iptables"));

        let legacy_json = r#"{
            "schemaVersion": 2,
            "platform": "linux",
            "installationId": "vn0123456789abcdef",
            "instanceId": "dns-inst-1",
            "dnsRevision": 3,
            "dnsFingerprint": "fp",
            "ruleNames": ["r1"],
            "createdAt": "100"
        }"#;
        let legacy: PersistedKillSwitchMetadata = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.backend, None);
    }

    #[test]
    fn installation_prefix_strips_legacy_prefix_and_handles_utf8_safely() {
        assert_eq!(
            installation_short_prefix("vane-inst-aaaa1111-bbb", 8),
            "aaaa1111"
        );
        assert_eq!(
            installation_short_prefix("vane-inst-bbbb2222-ccc", 8),
            "bbbb2222"
        );
        assert_eq!(installation_short_prefix("inst-12345678", 8), "inst-123");
        assert_eq!(installation_short_prefix("inst12345678", 8), "inst1234");
        assert_eq!(installation_short_prefix("üöçığş-12345678", 8), "-1234567");
        assert_eq!(installation_short_prefix("üöçığş12345678", 8), "12345678");
        assert_eq!(installation_short_prefix("üöçığş", 8), "v");
    }

    #[test]
    fn load_or_create_installation_id_regenerates_corrupt_or_non_ascii_files() {
        let dir = std::env::temp_dir().join(format!("vane_inst_id_test_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("installation_id.txt");

        let created = load_or_create_installation_id_at(&file);
        assert!(is_valid_installation_id(&created));
        assert!(created.starts_with("vn"));
        assert_eq!(load_or_create_installation_id_at(&file), created);

        std::fs::write(&file, "üöçiğş-bad!").unwrap();
        let regenerated = load_or_create_installation_id_at(&file);
        assert!(is_valid_installation_id(&regenerated));
        assert_ne!(regenerated, "üöçiğş-bad!");

        std::fs::write(&file, "short").unwrap();
        let regenerated2 = load_or_create_installation_id_at(&file);
        assert!(is_valid_installation_id(&regenerated2));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
