use super::template::fixed_digest;

fixed_digest! {
    /// JH digest algorithms.
    Jh, "JH", "oxcrypto.hash.jh" {
        Jh224 => HashSpec::of::<jh::Jh224>(),
        Jh256 => HashSpec::of::<jh::Jh256>(),
        Jh384 => HashSpec::of::<jh::Jh384>(),
        Jh512 => HashSpec::of::<jh::Jh512>(),
    }
}
