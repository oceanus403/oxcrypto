use super::template::fixed_digest;

fixed_digest! {
    /// Skein digest algorithms.
    Skein, "SKEIN", "oxcrypto.hash.skein" {
        Skein256_256 => HashSpec::of::<skein::Skein256_256>(),
        Skein256_512 => HashSpec::of::<skein::Skein256_512>(),
        Skein512_256 => HashSpec::of::<skein::Skein512_256>(),
        Skein512_512 => HashSpec::of::<skein::Skein512_512>(),
        Skein1024_256 => HashSpec::of::<skein::Skein1024_256>(),
        Skein1024_512 => HashSpec::of::<skein::Skein1024_512>(),
        Skein1024_1024 => HashSpec::of::<skein::Skein1024_1024>(),
    }
}
