use super::template::fixed_digest;

fixed_digest! {
    /// Streebog digest algorithms.
    Streebog, "STREEBOG", "oxcrypto.hash.streebog" {
        Streebog256 => streebog::Streebog256,
        Streebog512 => streebog::Streebog512,
    }
}
