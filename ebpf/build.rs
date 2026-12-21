fn main() {
    // eBPF C compilation (clang -target bpf + BTF CO-RE) is enabled explicitly
    // on Linux build hosts via scripts/build_ebpf.sh.
    println!("cargo:rerun-if-changed=build.rs");
}
