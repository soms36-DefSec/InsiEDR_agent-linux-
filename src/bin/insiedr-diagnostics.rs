//! InsiEDR Linux diagnostics and capability inspection CLI.

use insiedr_linux::linux::capabilities::HostCapabilities;
use insiedr_linux::linux::distro::detect_distro;
use insiedr_linux::linux::kernel::kernel_release;

fn main() {
    let caps = HostCapabilities::detect();
    let distro = detect_distro();
    let kernel = kernel_release();
    println!("InsiEDR Linux Diagnostics");
    println!("Distribution: {}", distro.pretty_name);
    println!("Kernel:       {}", kernel);
    println!("Capabilities: {:?}", caps);
}
