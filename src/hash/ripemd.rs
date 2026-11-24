use super::template::fixed_digest;

fixed_digest! {
    /// RIPEMD digest algorithms.
    Ripemd, "RIPEMD", "oxcrypto.hash.ripemd" {
        Ripemd128 => ripemd::Ripemd128,
        Ripemd160 => ripemd::Ripemd160,
        Ripemd256 => ripemd::Ripemd256,
        Ripemd320 => ripemd::Ripemd320,
    }
}
