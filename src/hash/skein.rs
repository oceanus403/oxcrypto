use digest::consts::{U16, U20, U28, U48};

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
        Skein256_128 => HashSpec::of::<skein::Skein256<U16>>(),
        Skein256_160 => HashSpec::of::<skein::Skein256<U20>>(),
        Skein256_224 => HashSpec::of::<skein::Skein256<U28>>(),
        Skein512_128 => HashSpec::of::<skein::Skein512<U16>>(),
        Skein512_160 => HashSpec::of::<skein::Skein512<U20>>(),
        Skein512_224 => HashSpec::of::<skein::Skein512<U28>>(),
        Skein512_384 => HashSpec::of::<skein::Skein512<U48>>(),
        Skein1024_384 => HashSpec::of::<skein::Skein1024<U48>>(),
    }
}
