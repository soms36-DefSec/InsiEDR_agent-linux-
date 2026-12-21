//! Optional standalone helper for loading and validating InsiEDR eBPF CO-RE objects.

fn main() {
    #[cfg(target_os = "linux")]
    {
        println!("insiedr-ebpf-loader: Linux target detected; libbpf feature is required for live loading.");
    }
    #[cfg(not(target_os = "linux"))]
    {
        println!(
            "insiedr-ebpf-loader: unsupported platform (requires Linux kernel with eBPF support)."
        );
    }
}
