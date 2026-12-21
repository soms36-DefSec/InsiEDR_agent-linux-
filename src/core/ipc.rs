//! Unix domain socket IPC contracts between insiedr-service and optional insiedr-broker.
//!
//! Uses length-prefixed JSON framing with a hard size limit, protocol version validation,
//! and HMAC-SHA256 authentication on every connection handshake.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const DEFAULT_IPC_SOCKET: &str = "/run/insiedr/broker.sock";
pub const IPC_PROTOCOL_VERSION: u16 = 1;
/// Hard limit on a single IPC frame to prevent memory exhaustion from malformed peers.
pub const MAX_IPC_FRAME_BYTES: usize = 64 * 1024;
/// Required Unix socket mode (owner read/write only).
pub const IPC_SOCKET_MODE: u32 = 0o600;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IPC I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("IPC serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("IPC frame size {0} exceeds maximum {MAX_IPC_FRAME_BYTES}")]
    FrameTooLarge(usize),
    #[error("IPC frame is empty")]
    EmptyFrame,
    #[error("unsupported IPC protocol version: {0}")]
    UnsupportedVersion(u16),
    #[error("authentication failed: {0}")]
    AuthenticationFailed(String),
    #[error("unexpected IPC message: {0}")]
    InvalidMessage(String),
    #[error("peer disconnected")]
    Disconnected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcEnvelope {
    pub version: u16,
    pub payload: IpcMessage,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcMessage {
    /// Client handshake proving knowledge of the shared IPC secret.
    AuthHello {
        client_id: String,
        nonce: String,
        hmac_b64: String,
    },
    /// Server response acknowledging authentication.
    AuthOk { server_version: String },
    /// Session heartbeat or update from the optional desktop broker.
    SessionHeartbeat {
        session_id: String,
        username: String,
        uid: u32,
        session_type: String,
    },
    /// Ping for liveness checks.
    Ping,
    /// Pong response.
    Pong,
    /// Explicit acknowledgement.
    Ack,
    /// Explicit error response.
    Error { code: String, message: String },
}

/// Validates and signs IPC handshakes using HMAC-SHA256.
#[derive(Clone)]
pub struct IpcAuthenticator {
    shared_secret: Vec<u8>,
}

impl IpcAuthenticator {
    pub fn new(shared_secret: Vec<u8>) -> Result<Self, IpcError> {
        if shared_secret.len() < 16 {
            return Err(IpcError::AuthenticationFailed(
                "IPC shared secret must be at least 16 bytes".into(),
            ));
        }
        Ok(Self { shared_secret })
    }

    pub fn sign_handshake(&self, client_id: &str, nonce: &str) -> Result<String, IpcError> {
        let mut mac = HmacSha256::new_from_slice(&self.shared_secret)
            .map_err(|e| IpcError::AuthenticationFailed(e.to_string()))?;
        mac.update(client_id.as_bytes());
        mac.update(b":");
        mac.update(nonce.as_bytes());
        Ok(BASE64.encode(mac.finalize().into_bytes()))
    }

    pub fn verify_handshake(
        &self,
        client_id: &str,
        nonce: &str,
        hmac_b64: &str,
    ) -> Result<(), IpcError> {
        if client_id.trim().is_empty() {
            return Err(IpcError::AuthenticationFailed(
                "client_id must not be empty".into(),
            ));
        }
        if nonce.trim().is_empty() {
            return Err(IpcError::AuthenticationFailed(
                "nonce must not be empty".into(),
            ));
        }
        let provided = BASE64
            .decode(hmac_b64)
            .map_err(|_| IpcError::AuthenticationFailed("invalid base64 signature".into()))?;
        let mut mac = HmacSha256::new_from_slice(&self.shared_secret)
            .map_err(|e| IpcError::AuthenticationFailed(e.to_string()))?;
        mac.update(client_id.as_bytes());
        mac.update(b":");
        mac.update(nonce.as_bytes());
        mac.verify_slice(&provided)
            .map_err(|_| IpcError::AuthenticationFailed("HMAC verification failed".into()))
    }
}

pub fn validate_envelope(env: &IpcEnvelope) -> Result<(), IpcError> {
    if env.version != IPC_PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion(env.version));
    }
    if let IpcMessage::SessionHeartbeat {
        session_id,
        username,
        session_type,
        ..
    } = &env.payload
    {
        if session_id.trim().is_empty()
            || username.trim().is_empty()
            || session_type.trim().is_empty()
        {
            return Err(IpcError::InvalidMessage(
                "session heartbeat fields must not be empty".into(),
            ));
        }
    }
    Ok(())
}

/// Write a single length-prefixed JSON envelope to any async writer.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: IpcMessage,
) -> Result<(), IpcError> {
    let env = IpcEnvelope {
        version: IPC_PROTOCOL_VERSION,
        payload: msg,
    };
    let bytes = serde_json::to_vec(&env)?;
    if bytes.is_empty() {
        return Err(IpcError::EmptyFrame);
    }
    if bytes.len() > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge(bytes.len()));
    }
    let len = bytes.len() as u32;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Read and validate a single length-prefixed JSON envelope from any async reader.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<IpcEnvelope, IpcError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(IpcError::Disconnected);
        }
        Err(e) => return Err(IpcError::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(IpcError::EmptyFrame);
    }
    if len > MAX_IPC_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge(len));
    }
    let mut buf = vec![0u8; len];
    match reader.read_exact(&mut buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(IpcError::Disconnected);
        }
        Err(e) => return Err(IpcError::Io(e)),
    }
    let env: IpcEnvelope = serde_json::from_slice(&buf)?;
    validate_envelope(&env)?;
    Ok(env)
}

/// Perform the server-side handshake on an arbitrary async stream.
pub async fn server_authenticate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    auth: &IpcAuthenticator,
) -> Result<String, IpcError> {
    let env = read_frame(stream).await?;
    match env.payload {
        IpcMessage::AuthHello {
            client_id,
            nonce,
            hmac_b64,
        } => {
            if let Err(err) = auth.verify_handshake(&client_id, &nonce, &hmac_b64) {
                let _ = write_frame(
                    stream,
                    IpcMessage::Error {
                        code: "unauthorized".into(),
                        message: err.to_string(),
                    },
                )
                .await;
                return Err(err);
            }
            write_frame(
                stream,
                IpcMessage::AuthOk {
                    server_version: env!("CARGO_PKG_VERSION").into(),
                },
            )
            .await?;
            Ok(client_id)
        }
        _ => {
            let err = IpcError::AuthenticationFailed("expected auth_hello as first message".into());
            let _ = write_frame(
                stream,
                IpcMessage::Error {
                    code: "unauthorized".into(),
                    message: err.to_string(),
                },
            )
            .await;
            Err(err)
        }
    }
}

/// Perform the client-side handshake on an arbitrary async stream.
pub async fn client_authenticate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    auth: &IpcAuthenticator,
    client_id: &str,
    nonce: &str,
) -> Result<(), IpcError> {
    let hmac_b64 = auth.sign_handshake(client_id, nonce)?;
    write_frame(
        stream,
        IpcMessage::AuthHello {
            client_id: client_id.to_string(),
            nonce: nonce.to_string(),
            hmac_b64,
        },
    )
    .await?;
    let reply = read_frame(stream).await?;
    match reply.payload {
        IpcMessage::AuthOk { .. } => Ok(()),
        IpcMessage::Error { message, .. } => Err(IpcError::AuthenticationFailed(message)),
        other => Err(IpcError::InvalidMessage(format!(
            "expected auth_ok, got {other:?}"
        ))),
    }
}

#[cfg(unix)]
pub mod unix {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use tokio::net::{UnixListener, UnixStream};

    /// Bind a Unix domain socket with least-privilege permissions (`0o600`).
    pub fn bind_secure_unix_socket(path: &Path) -> Result<UnixListener, IpcError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(IPC_SOCKET_MODE))?;
        Ok(listener)
    }

    pub struct UnixIpcClient {
        path: PathBuf,
        auth: IpcAuthenticator,
        client_id: String,
    }

    impl UnixIpcClient {
        pub fn new(path: PathBuf, auth: IpcAuthenticator, client_id: String) -> Self {
            Self {
                path,
                auth,
                client_id,
            }
        }

        pub async fn connect_and_auth(&self) -> Result<UnixStream, IpcError> {
            let mut stream = UnixStream::connect(&self.path).await?;
            let nonce = uuid::Uuid::new_v4().to_string();
            client_authenticate(&mut stream, &self.auth, &self.client_id, &nonce).await?;
            Ok(stream)
        }
    }
}
