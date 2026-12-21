//! SHA-256 hashing helpers.
use sha2::{Digest, Sha256};
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{:02x}", b)).collect()
}
