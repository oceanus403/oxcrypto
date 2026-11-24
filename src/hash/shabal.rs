use super::template::fixed_digest;

fixed_digest! {
    /// Shabal digest algorithms.
    Shabal, "SHABAL", "oxcrypto.hash.shabal" {
        Shabal192 => shabal::Shabal192,
        Shabal224 => shabal::Shabal224,
        Shabal256 => shabal::Shabal256,
        Shabal384 => shabal::Shabal384,
        Shabal512 => shabal::Shabal512,
    }
}
