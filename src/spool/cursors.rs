//! Source cursor persistence per collector.
#[derive(Debug, Clone)]
pub struct SourceCursor {
    pub collector_id: String,
    pub cursor_value: String,
}
