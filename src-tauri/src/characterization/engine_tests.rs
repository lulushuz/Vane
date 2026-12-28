#[cfg(test)]
mod tests {
    use crate::engine::manager::{EngineManager, EngineStatus};

    #[test]
    fn h01_initial_engine_manager_state_is_stopped_without_applied_config() {
        let manager = EngineManager::new();
        assert_eq!(manager.current_status(), EngineStatus::Stopped);
        assert!(manager.applied_config().is_none());
    }

    #[test]
    fn h02_status_enum_variants_serialization() {
        let stopped = EngineStatus::Stopped;
        let starting = EngineStatus::Starting;
        let running = EngineStatus::Running { pid: 1234 };
        let ready = EngineStatus::Ready {
            pid: 1234,
            generation: 2,
            revision: 7,
            fingerprint: "fp_abc".to_string(),
        };
        let error = EngineStatus::Error {
            message: "Driver failed".to_string(),
            code: Some("DRIVER_ERROR".to_string()),
        };

        assert_eq!(
            serde_json::to_string(&stopped).unwrap(),
            r#"{"variant":"stopped"}"#
        );
        assert_eq!(
            serde_json::to_string(&starting).unwrap(),
            r#"{"variant":"starting"}"#
        );
        assert_eq!(
            serde_json::to_string(&running).unwrap(),
            r#"{"variant":"running","pid":1234}"#
        );
        let ready_json = serde_json::to_value(&ready).unwrap();
        assert_eq!(ready_json["variant"], "ready");
        assert_eq!(ready_json["pid"], 1234);
        assert_eq!(ready_json["generation"], 2);
        assert_eq!(ready_json["revision"], 7);
        assert_eq!(ready_json["fingerprint"], "fp_abc");
        assert!(serde_json::to_string(&error)
            .unwrap()
            .contains("DRIVER_ERROR"));
    }
}
