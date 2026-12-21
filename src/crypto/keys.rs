//! Key identifier and rotation metadata.
#[derive(Debug, Clone)]
pub struct KeyMetadata {
    pub key_id: String,
    pub algorithm: String,
}
