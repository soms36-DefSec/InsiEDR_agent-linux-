//! USB device insertion/removal monitoring via sysfs (`/sys/bus/usb/devices`).

use crate::collectors::event_normalizer::normalize_with_provenance;
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};
use crate::linux::capabilities::HostCapabilities;
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
struct UsbDeviceInfo {
    sysname: String,
    id_vendor: Option<String>,
    id_product: Option<String>,
    manufacturer: Option<String>,
    product: Option<String>,
    serial: Option<String>,
}

#[derive(Debug, Default)]
pub struct UsbDevicesCollector {
    known_devices: HashMap<String, UsbDeviceInfo>,
    initialized: bool,
}

impl UsbDevicesCollector {
    pub fn new() -> Self {
        Self::default()
    }

    fn read_trimmed(path: &Path) -> Option<String> {
        fs::read_to_string(path).ok().map(|s| s.trim().to_string())
    }
}

impl Collector for UsbDevicesCollector {
    fn id(&self) -> &str {
        "usb_devices"
    }

    fn version(&self) -> &str {
        "0.2.0"
    }

    fn capability(&self) -> CollectorCapability {
        CollectorCapability {
            id: self.id().to_string(),
            version: self.version().to_string(),
            requires_ebpf: false,
            requires_root_or_caps: vec![],
            requires_user_session: false,
            fallback_source: Some("sysfs_usb".into()),
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        let caps = HostCapabilities::detect();
        if !caps.is_linux {
            AvailabilityStatus::Unsupported
        } else if Path::new("/sys/bus/usb/devices").exists() {
            AvailabilityStatus::Available
        } else {
            AvailabilityStatus::Unavailable
        }
    }

    fn health(&self) -> CollectorHealth {
        CollectorHealth {
            id: self.id().to_string(),
            status: self.availability(),
            detail: "/sys/bus/usb/devices diff monitor".to_string(),
            last_cursor: Some(format!("devices={}", self.known_devices.len())),
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        let avail = self.availability();
        if avail != AvailabilityStatus::Available {
            return Err(CollectorError::Unsupported(
                "usb_devices requires Linux /sys/bus/usb/devices".into(),
            ));
        }

        let mut current = HashMap::new();
        let mut events = Vec::new();
        let entries = fs::read_dir("/sys/bus/usb/devices")
            .map_err(|e| CollectorError::Runtime(format!("read /sys/bus/usb/devices: {e}")))?;

        for entry in entries.flatten() {
            let path = entry.path();
            let id_vendor = Self::read_trimmed(&path.join("idVendor"));
            let id_product = Self::read_trimmed(&path.join("idProduct"));
            if id_vendor.is_none() && id_product.is_none() {
                continue;
            }
            let sysname = entry.file_name().to_string_lossy().to_string();
            let info = UsbDeviceInfo {
                sysname: sysname.clone(),
                id_vendor,
                id_product,
                manufacturer: Self::read_trimmed(&path.join("manufacturer")),
                product: Self::read_trimmed(&path.join("product")),
                serial: Self::read_trimmed(&path.join("serial")),
            };

            if self.initialized && !self.known_devices.contains_key(&sysname) {
                events.push(normalize_with_provenance(
                    "device",
                    "usb_device_attached",
                    self.id(),
                    "sysfs_usb",
                    None,
                    avail,
                    json!({
                        "sysname": info.sysname,
                        "vendor_id": info.id_vendor,
                        "product_id": info.id_product,
                        "manufacturer": info.manufacturer,
                        "product": info.product,
                        "serial": info.serial,
                    }),
                ));
            }
            current.insert(sysname, info);
        }

        if self.initialized {
            for (sysname, old) in &self.known_devices {
                if !current.contains_key(sysname) {
                    events.push(normalize_with_provenance(
                        "device",
                        "usb_device_removed",
                        self.id(),
                        "sysfs_usb",
                        None,
                        avail,
                        json!({
                            "sysname": old.sysname,
                            "vendor_id": old.id_vendor,
                            "product_id": old.id_product,
                            "manufacturer": old.manufacturer,
                            "product": old.product,
                        }),
                    ));
                }
            }
        }

        self.known_devices = current;
        self.initialized = true;
        Ok(events)
    }
}
