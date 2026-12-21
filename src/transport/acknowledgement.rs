//! Server ACK verification prior to spool retirement.
#[derive(Debug, Clone)]
pub struct ServerAck {
    pub batch_id: String,
    pub accepted_count: u32,
}
