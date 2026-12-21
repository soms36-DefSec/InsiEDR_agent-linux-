//! Linux distribution detection via /etc/os-release (Debian, Ubuntu, Fedora, RHEL).

#[derive(Debug, Clone, Default)]
pub struct DistroInfo {
    pub id: String,
    pub version_id: String,
    pub pretty_name: String,
}

pub fn detect_distro() -> DistroInfo {
    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/etc/os-release") {
            let mut info = DistroInfo::default();
            for line in content.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    let val = v.trim_matches('"').to_string();
                    match k {
                        "ID" => info.id = val,
                        "VERSION_ID" => info.version_id = val,
                        "PRETTY_NAME" => info.pretty_name = val,
                        _ => {}
                    }
                }
            }
            return info;
        }
    }
    DistroInfo {
        id: std::env::consts::OS.to_string(),
        version_id: "unknown".to_string(),
        pretty_name: format!("{} (non-Linux host)", std::env::consts::OS),
    }
}
