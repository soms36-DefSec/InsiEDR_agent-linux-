//! eBPF runtime capability checks (BTF, kernel version, CAP_BPF/CAP_PERFMON).
pub fn is_ebpf_supported() -> bool {
    crate::linux::capabilities::HostCapabilities::detect().ebpf_supported
}
