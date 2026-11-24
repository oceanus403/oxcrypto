use super::template::fixed_digest;

fixed_digest! {
    /// SM3 digest algorithms.
    Sm3, "SM3", "oxcrypto.hash.sm3" {
        Sm3 => sm3::Sm3,
    }
}
