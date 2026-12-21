//! Disk pressure and priority-based watermark monitoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoragePressure {
    Normal,
    High,
    Critical,
}
