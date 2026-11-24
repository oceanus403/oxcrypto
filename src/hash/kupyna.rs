use super::template::fixed_digest;

fixed_digest! {
    /// Kupyna digest algorithms.
    Kupyna, "KUPYNA", "oxcrypto.hash.kupyna" {
        Kupyna224 => kupyna::Kupyna224,
        Kupyna256 => kupyna::Kupyna256,
        Kupyna384 => kupyna::Kupyna384,
        Kupyna512 => kupyna::Kupyna512,
    }
}
