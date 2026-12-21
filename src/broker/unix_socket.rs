//! Unix domain socket client/server helpers for broker IPC.
//! Re-exports the versioned, HMAC-authenticated IPC contracts from `crate::core::ipc`.

pub use crate::core::ipc::{
    client_authenticate, read_frame, server_authenticate, write_frame, IpcAuthenticator,
    IpcEnvelope, IpcError, IpcMessage, DEFAULT_IPC_SOCKET as BROKER_SOCKET_PATH, IPC_SOCKET_MODE,
    MAX_IPC_FRAME_BYTES,
};

#[cfg(unix)]
pub use crate::core::ipc::unix::{bind_secure_unix_socket, UnixIpcClient};
