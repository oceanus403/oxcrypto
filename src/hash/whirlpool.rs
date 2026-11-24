use super::template::fixed_digest;

fixed_digest! {
    /// Whirlpool digest algorithms.
    Whirlpool, "WHIRLPOOL", "oxcrypto.hash.whirlpool" {
        Whirlpool => HashSpec::of::<whirlpool::Whirlpool>(),
    }
}
