//! Remote task acknowledgement contracts.
#[derive(Debug, Clone)]
pub struct TaskAck {
    pub task_id: String,
    pub status: String,
}
