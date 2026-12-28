use crate::engine::runtime_config::{AppliedRuntimeConfig, PreparedRuntimeConfig};
use crate::optimizer::session::{
    OptimizerError, OptimizerSessionId, OriginalEngineState, RestoreOutcome,
};

#[cfg_attr(not(test), allow(dead_code))]
#[allow(async_fn_in_trait)]
pub(crate) trait OptimizerRuntime: Send + Sync {
    async fn capture_original_state(&self) -> Result<OriginalEngineState, OptimizerError>;

    async fn stop_original_for_session(
        &self,
        session_id: &OptimizerSessionId,
    ) -> Result<(), OptimizerError>;

    async fn start_candidate(
        &self,
        session_id: &OptimizerSessionId,
        candidate: PreparedRuntimeConfig,
    ) -> Result<AppliedRuntimeConfig, OptimizerError>;

    async fn stop_candidate(&self, session_id: &OptimizerSessionId) -> Result<(), OptimizerError>;

    async fn restore_original(
        &self,
        session_id: &OptimizerSessionId,
        original: OriginalEngineState,
    ) -> Result<RestoreOutcome, OptimizerError>;
}
