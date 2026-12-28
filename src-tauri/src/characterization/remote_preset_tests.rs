#[cfg(test)]
mod tests {
    use crate::characterization::TempTestDir;
    use crate::presets::remote::{
        load_cached_presets_verified, MANIFEST_PUBLIC_KEY, REMOTE_PRESETS_SIG_URL,
        REMOTE_PRESETS_URL,
    };
    use minisign_verify::PublicKey;
    use std::fs;

    const TEST_MINISIGN_PUBKEY: &str = "RWQRIjNEVWZ3iHNmrRhiyhWP4q68lBjPIdHZaCGArbkmgqAOyp5j/S0z";
    const TEST_SIGNED_MANIFEST: &str =
        r#"{"version":"1.2.3","updatedAt":"2026-07-29","presets":[]}"#;
    const TEST_VALID_MINISIG: &str = "untrusted comment: signature from vane test key\nRUQRIjNEVWZ3iNKcuAKFIe+iXcxX7+UNp8XvdZbwcC7gr9/7uenWcy87LgmlwrUcTDHahLfIlB8oW2Mulf6r0dL3qzPlouI2SAU=\ntrusted comment: timestamp:1700000000\tfile:presets.json\nC7weWsJW/6sLn0mEK38sJHT/MOOqLkHpEQvo6Hkb/q/EIoZMQ1SdDq5augud6b7Y9i9YuaKbvceOfzFEYWufDA==\n";

    #[test]
    fn m01_manifest_public_key_is_valid_base64() {
        assert!(!MANIFEST_PUBLIC_KEY.is_empty());
        let pub_key = PublicKey::from_base64(MANIFEST_PUBLIC_KEY);
        assert!(pub_key.is_ok(), "Embedded Minisign public key must parse");
    }

    #[test]
    fn m02_remote_preset_urls_enforce_https_raw_github_without_credentials() {
        for raw_url in [REMOTE_PRESETS_URL, REMOTE_PRESETS_SIG_URL] {
            let parsed = reqwest::Url::parse(raw_url).expect("remote preset URL must parse");
            assert_eq!(parsed.scheme(), "https");
            assert_eq!(parsed.host_str(), Some("raw.githubusercontent.com"));
            assert!(parsed.username().is_empty());
            assert!(parsed.password().is_none());
        }
    }

    #[test]
    fn m06_load_cached_presets_verified_cleans_up_missing_signature() {
        let temp = TempTestDir::new("m06");
        let cache_path = temp.path().join("remote_presets_cache.json");
        fs::write(&cache_path, TEST_SIGNED_MANIFEST).unwrap();

        let pub_key = PublicKey::from_base64(MANIFEST_PUBLIC_KEY).unwrap();
        let res = load_cached_presets_verified(temp.path(), &pub_key);

        assert!(res.is_err());
        assert!(!cache_path.exists());
    }

    #[test]
    fn m07_valid_minisign_manifest_passes_and_one_byte_tamper_fails_and_cleans_cache() {
        let pub_key = PublicKey::from_base64(TEST_MINISIGN_PUBKEY).unwrap();
        let temp = TempTestDir::new("m07");

        let cache_path = temp.path().join("remote_presets_cache.json");
        let sig_path = temp.path().join("remote_presets_cache.json.minisig");

        // 1. Valid Ed25519 Minisign signature must verify and return the parsed manifest.
        fs::write(&cache_path, TEST_SIGNED_MANIFEST).unwrap();
        fs::write(&sig_path, TEST_VALID_MINISIG).unwrap();
        let verified = load_cached_presets_verified(temp.path(), &pub_key)
            .expect("valid signed manifest must pass verification");
        assert_eq!(verified.version, "1.2.3");
        assert!(verified.presets.is_empty());

        // 2. Flipping a single byte in the manifest must fail cryptographic verification and remove cache.
        let tampered = TEST_SIGNED_MANIFEST.replace("1.2.3", "1.2.4");
        fs::write(&cache_path, tampered).unwrap();
        let tampered_res = load_cached_presets_verified(temp.path(), &pub_key);
        assert!(tampered_res.is_err());
        assert!(!cache_path.exists());
    }
}
