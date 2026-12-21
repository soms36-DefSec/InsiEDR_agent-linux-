//! Linux-native key storage abstraction (kernel keyring or restricted secret file).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStorageBackend {
    ProtectedFile,
    KernelKeyring,
    ExternalProvider,
}
