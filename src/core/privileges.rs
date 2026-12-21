//! Linux privilege and capability verification helpers.

#[derive(Debug, Clone, Default)]
pub struct PrivilegeState {
    pub effective_uid: u32,
    pub is_root: bool,
    pub has_cap_bpf: bool,
    pub has_cap_perfmon: bool,
    pub has_cap_net_admin: bool,
    pub has_cap_dac_read_search: bool,
}
