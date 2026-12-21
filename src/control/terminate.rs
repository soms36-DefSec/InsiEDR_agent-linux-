//! Policy-gated process termination.
use crate::control::ResponseResult;
pub fn terminate_process(_pid: u32, audit_only: bool) -> ResponseResult {
    ResponseResult {
        action: "terminate".into(),
        executed: false,
        audit_only,
        message: "audit-only / scaffold".into(),
    }
}
