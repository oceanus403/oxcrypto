use super::template::fixed_digest;

fixed_digest! {
    /// BLAKE3 digest algorithms.
    Blake3, "BLAKE3", "oxcrypto.hash.blake3" {
        Blake3 => blake3::Hasher,
    }
}
