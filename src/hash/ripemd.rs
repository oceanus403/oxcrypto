use super::template::fixed_digest;

fixed_digest! {
    /// RIPEMD digest algorithms.
    Ripemd, "RIPEMD", "oxcrypto.hash.ripemd" {
        Ripemd128 => HashSpec::with_oid::<ripemd::Ripemd128>(),
        Ripemd160 => HashSpec::with_oid::<ripemd::Ripemd160>(),
        Ripemd256 => HashSpec::with_oid::<ripemd::Ripemd256>(),
        Ripemd320 => HashSpec::of::<ripemd::Ripemd320>(),
    }
}
