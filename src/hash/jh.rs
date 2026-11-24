use super::template::fixed_digest;

fixed_digest! {
    /// JH digest algorithms.
    Jh, "JH", "oxcrypto.hash.jh" {
        Jh224 => jh::Jh224,
        Jh256 => jh::Jh256,
        Jh384 => jh::Jh384,
        Jh512 => jh::Jh512,
    }
}
