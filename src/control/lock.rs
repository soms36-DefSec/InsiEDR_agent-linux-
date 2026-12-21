//! Policy-gated user session lock (e.g. loginctl lock-session).
use crate::control::ResponseResult;
pub fn lock_session(_session_id: &str, audit_only: bool) -> ResponseResult {
    ResponseResult {
        action: "lock".into(),
        executed: false,
        audit_only,
        message: "audit-only / scaffold".into(),
    }
}
