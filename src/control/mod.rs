//! Active response actions (fail-closed, capability-checked, and policy-gated).

pub mod diagnostics;
pub mod isolate;
pub mod lock;
pub mod rollback;
pub mod task_executor;
pub mod terminate;
pub mod unisolate;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseResult {
    pub action: String,
    pub executed: bool,
    pub audit_only: bool,
    pub message: String,
}
