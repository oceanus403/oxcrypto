use super::template::fixed_digest;

fixed_digest! {
    /// Kupyna digest algorithms.
    Kupyna, "KUPYNA", "oxcrypto.hash.kupyna" {
        Kupyna224 => HashSpec::of::<kupyna::Kupyna224>(),
        Kupyna256 => HashSpec::of::<kupyna::Kupyna256>(),
        Kupyna384 => HashSpec::of::<kupyna::Kupyna384>(),
        Kupyna512 => HashSpec::of::<kupyna::Kupyna512>(),
    }
}
