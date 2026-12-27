use crate::config::preset::{builtin_presets, Preset};
use crate::config::validator::{validate_preset, PresetSource};
use crate::engine::error::EngineError;

/*
   Structure responsible for loading and querying presets.
   Separation of Concerns (Single Responsibility):
   - JSON parsing → this layer
   - Binary spawning → EngineManager
   - UI state → frontend store
*/
pub struct ConfigLoader {
    presets: Vec<Preset>,
}

/*
   Security: Ensures the ID only contains alphanumeric characters, hyphens, or underscores.
   Prevents Path Traversal vulnerabilities (e.g. `../`).
*/
const MAX_PRESET_ID_LEN: usize = 64;

fn is_valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_PRESET_ID_LEN
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

impl Default for ConfigLoader {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfigLoader {
    /*
       Loads built-in presets. User custom preset directory
       is appended later via `load_custom_presets_from`.
    */
    pub fn new() -> Self {
        let presets = builtin_presets();
        for p in &presets {
            if let Err(e) = validate_preset(p, PresetSource::BuiltIn) {
                panic!("Built-in preset {} failed validation: {}", p.id, e);
            }
        }
        Self { presets }
    }

    /*
       Loads custom preset JSON files from user's AppData directory.
       Skips corrupted files (does not emit critical errors to user).
    */
    pub fn load_custom_presets_from(&mut self, dir: &std::path::Path) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };

        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }

            let Ok(content) = std::fs::read_to_string(&path) else {
                tracing::warn!("Custom preset okunamadı: {:?}", path);
                continue;
            };

            match serde_json::from_str::<Preset>(&content) {
                Ok(mut preset) => {
                    if !is_valid_id(&preset.id)
                        || validate_preset(&preset, PresetSource::Custom).is_err()
                        || crate::engine::sanitizer::validate_preset_args(&preset.args).is_err()
                    {
                        tracing::error!(
                            "Unsafe or invalid custom preset was quarantined: {:?}",
                            path
                        );
                        continue;
                    }
                    preset.is_custom = true;
                    // Prevent collision with built-in presets
                    if !self.presets.iter().any(|p| p.id == preset.id) {
                        self.presets.push(preset);
                    }
                }
                Err(e) => {
                    let backup_path = path.with_extension("json.bak");
                    let recovered = std::fs::read_to_string(&backup_path)
                        .ok()
                        .and_then(|backup| serde_json::from_str::<Preset>(&backup).ok())
                        .filter(|preset| {
                            is_valid_id(&preset.id)
                                && validate_preset(preset, PresetSource::Custom).is_ok()
                                && crate::engine::sanitizer::validate_preset_args(&preset.args)
                                    .is_ok()
                        });
                    if let Some(mut preset) = recovered {
                        preset.is_custom = true;
                        tracing::error!(
                            "Custom preset was damaged and recovered from backup: {:?}",
                            path
                        );
                        if !self.presets.iter().any(|item| item.id == preset.id) {
                            self.presets.push(preset);
                        }
                    } else {
                        tracing::error!(
                            "Custom preset is damaged and has no valid backup {:?}: {}",
                            path,
                            e
                        );
                    }
                }
            }
        }
    }

    // Returns all presets (built-in + custom).
    pub fn all_presets(&self) -> Vec<Preset> {
        self.presets.clone()
    }

    // Finds a preset by ID; returns `None` if not found.
    pub fn find_preset(&self, id: &str) -> Option<Preset> {
        self.presets.iter().find(|p| p.id == id).cloned()
    }

    // Saves a new custom preset and adds it to memory.
    pub fn save_custom_preset(
        &mut self,
        mut preset: Preset,
        dir: &std::path::Path,
    ) -> Result<(), EngineError> {
        if !is_valid_id(&preset.id) {
            return Err(EngineError::InvalidId(preset.id.clone()));
        }

        if self
            .presets
            .iter()
            .any(|p| p.id == preset.id && !p.is_custom)
        {
            return Err(EngineError::InvalidPreset(
                "Cannot overwrite a built-in or remote preset.".into(),
            ));
        }

        preset.is_custom = true;

        /*
           Security: authoritative validation of arguments before disk persistence.
        */
        validate_preset(&preset, PresetSource::Custom)
            .map_err(|e| EngineError::InvalidPreset(e.to_string()))?;
        crate::engine::sanitizer::validate_preset_args(&preset.args)?;

        let filename = format!("{}.json", preset.id);
        let path = dir.join(filename);

        let content = serde_json::to_string_pretty(&preset)
            .map_err(|e| EngineError::ConfigParseError(e.to_string()))?;

        std::fs::create_dir_all(dir).map_err(|e| EngineError::IoError(e.to_string()))?;

        if path.exists() {
            let previous = std::fs::read(&path).map_err(|e| EngineError::IoError(e.to_string()))?;
            if serde_json::from_slice::<Preset>(&previous).is_ok() {
                crate::settings::atomic_replace_bytes(&path.with_extension("json.bak"), &previous)
                    .map_err(EngineError::IoError)?;
            }
        }
        crate::settings::atomic_replace_bytes(&path, content.as_bytes())
            .map_err(EngineError::IoError)?;

        // Update the in-memory list
        if let Some(existing) = self.presets.iter_mut().find(|p| p.id == preset.id) {
            *existing = preset;
        } else {
            self.presets.push(preset);
        }

        Ok(())
    }

    /*
       Loads presets fetched from a remote source (GitHub Gist, CDN, etc.).
       Remote presets are appended after built-in and custom presets.
       Presets with colliding IDs are silently skipped to prevent
       a malicious remote source from overwriting built-in presets.
    */
    pub fn load_remote_presets(&mut self, remote_presets: Vec<crate::config::preset::Preset>) {
        let mut added = 0usize;
        for preset in remote_presets {
            if validate_remote_preset(&preset).is_err() {
                tracing::error!(
                    "Remote preset was rejected by local validation: {}",
                    preset.id
                );
                continue;
            }
            if !self.presets.iter().any(|p| p.id == preset.id) {
                self.presets.push(preset);
                added += 1;
            }
        }
        tracing::info!("Remote presets yüklendi: {} yeni preset eklendi.", added);
    }

    // Deletes the custom preset with the specified ID.
    pub fn delete_custom_preset(
        &mut self,
        id: &str,
        dir: &std::path::Path,
    ) -> Result<(), EngineError> {
        if !is_valid_id(id) {
            return Err(EngineError::InvalidId(id.to_string()));
        }

        if let Some(existing) = self.presets.iter().find(|p| p.id == id) {
            if !existing.is_custom {
                return Err(EngineError::InvalidPreset(
                    "Cannot delete a built-in or remote preset.".into(),
                ));
            }
        }

        let filename = format!("{}.json", id);
        let path = dir.join(filename);

        if path.exists() {
            std::fs::remove_file(&path).map_err(|e| EngineError::IoError(e.to_string()))?;
        }
        let backup = path.with_extension("json.bak");
        if backup.exists() {
            std::fs::remove_file(backup).map_err(|e| EngineError::IoError(e.to_string()))?;
        }

        self.presets.retain(|p| p.id != id);
        Ok(())
    }
}

pub fn validate_remote_presets(
    presets: &[crate::config::preset::Preset],
) -> Result<(), EngineError> {
    for preset in presets {
        validate_remote_preset(preset)?;
    }
    Ok(())
}

fn validate_remote_preset(preset: &crate::config::preset::Preset) -> Result<(), EngineError> {
    if !is_valid_id(&preset.id) {
        return Err(EngineError::InvalidId(preset.id.clone()));
    }
    validate_preset(preset, PresetSource::RemoteSigned)
        .map_err(|e| EngineError::InvalidPreset(e.to_string()))?;
    crate::engine::sanitizer::validate_preset_args(&preset.args)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_template_matches_builtin_and_passes_all_validators() {
        let raw = include_str!("../../../presets/remote_template.json");
        let manifest: crate::presets::remote::RemotePresetsManifest =
            serde_json::from_str(raw).expect("remote_template.json must deserialize cleanly");
        let builtin = crate::config::preset::builtin_presets();

        assert_eq!(manifest.presets.len(), builtin.len());
        let remote_ids: Vec<&str> = manifest.presets.iter().map(|p| p.id.as_str()).collect();
        let builtin_ids: Vec<&str> = builtin.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(remote_ids, builtin_ids);

        validate_remote_presets(&manifest.presets)
            .expect("all remote_template.json presets must pass validate_remote_presets");
        for preset in &manifest.presets {
            crate::engine::sanitizer::validate_preset_args(&preset.args).unwrap_or_else(|e| {
                panic!("preset '{}' failed sanitizer validation: {e}", preset.id)
            });
        }
    }

    #[test]
    fn builtin_presets_cannot_be_overwritten_or_deleted_and_custom_flag_is_forced() {
        let temp = crate::characterization::TempTestDir::new("m3-1-loader");
        let mut loader = ConfigLoader::new();

        let overwrite = Preset {
            id: "default".into(),
            label: "Tampered".into(),
            description: String::new(),
            icon: "zap".into(),
            args: vec!["--wf-tcp=80,443".into(), "--dpi-desync=fake".into()],
            is_custom: true,
            priority: 0,
            category: Default::default(),
        };
        assert!(loader.save_custom_preset(overwrite, temp.path()).is_err());
        assert!(loader.delete_custom_preset("default", temp.path()).is_err());
        assert!(!loader.find_preset("default").unwrap().is_custom);

        let too_long = Preset {
            id: "a".repeat(65),
            label: "Too Long".into(),
            description: String::new(),
            icon: "zap".into(),
            args: vec!["--wf-tcp=443".into(), "--dpi-desync=fake".into()],
            is_custom: true,
            priority: 0,
            category: Default::default(),
        };
        assert!(loader.save_custom_preset(too_long, temp.path()).is_err());

        let custom = Preset {
            id: "custom-forced-flag".into(),
            label: "Custom".into(),
            description: String::new(),
            icon: "zap".into(),
            args: vec!["--wf-tcp=443".into(), "--dpi-desync=fake".into()],
            is_custom: false,
            priority: 0,
            category: Default::default(),
        };
        loader.save_custom_preset(custom, temp.path()).unwrap();
        assert!(loader.find_preset("custom-forced-flag").unwrap().is_custom);
    }
}
