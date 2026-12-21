//! Network isolation via nftables/iptables (requires CAP_NET_ADMIN and explicit policy).
use crate::control::ResponseResult;
pub fn isolate_host(audit_only: bool) -> ResponseResult {
    ResponseResult {
        action: "isolate".into(),
        executed: false,
        audit_only,
        message: "audit-only / scaffold".into(),
    }
}
