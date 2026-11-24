use super::template::fixed_digest;

fixed_digest! {
    /// GOST R 34.11-94 digest algorithms.
    Gost94Family, "GOST94", "oxcrypto.hash.gost94" {
        Gost94CryptoPro => gost94::Gost94CryptoPro,
        Gost94S2015 => gost94::Gost94s2015,
        Gost94Test => gost94::Gost94Test,
        Gost94Ua => gost94::Gost94UA,
    }
}
