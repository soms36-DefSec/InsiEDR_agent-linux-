//! Command-line and secret redaction helpers.
pub fn redact_command_line(cmd: &str) -> String {
    let lower = cmd.to_ascii_lowercase();
    if lower.contains("password") || lower.contains("token") || lower.contains("secret") {
        "[REDACTED_SENSITIVE_ARGS]".to_string()
    } else {
        cmd.to_string()
    }
}
