//! Removes previously applied InsiEDR network isolation rules.
use crate::control::ResponseResult;
pub fn unisolate_host(audit_only: bool) -> ResponseResult {
    ResponseResult {
        action: "unisolate".into(),
        executed: false,
        audit_only,
        message: "audit-only / scaffold".into(),
    }
}
