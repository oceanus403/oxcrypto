use super::template::fixed_digest;

fixed_digest! {
    /// GOST R 34.11-94 digest algorithms.
    Gost94Family, "GOST94", "oxcrypto.hash.gost94" {
        Gost94CryptoPro => HashSpec::with_oid::<gost94::Gost94CryptoPro>(),
        Gost94S2015 => HashSpec::of::<gost94::Gost94s2015>(),
        Gost94Test => HashSpec::of::<gost94::Gost94Test>(),
        Gost94Ua => HashSpec::with_oid::<gost94::Gost94UA>(),
    }
}
