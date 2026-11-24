use super::template::fixed_digest;

fixed_digest! {
    /// Shabal digest algorithms.
    Shabal, "SHABAL", "oxcrypto.hash.shabal" {
        Shabal192 => HashSpec::of::<shabal::Shabal192>(),
        Shabal224 => HashSpec::of::<shabal::Shabal224>(),
        Shabal256 => HashSpec::of::<shabal::Shabal256>(),
        Shabal384 => HashSpec::of::<shabal::Shabal384>(),
        Shabal512 => HashSpec::of::<shabal::Shabal512>(),
    }
}
