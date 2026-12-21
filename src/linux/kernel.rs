//! Kernel version and BTF availability checks.
pub fn kernel_release() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(v) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
            return v.trim().to_string();
        }
    }
    "unknown".to_string()
}
