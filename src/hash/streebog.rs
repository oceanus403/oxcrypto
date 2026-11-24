use super::template::fixed_digest;

fixed_digest! {
    /// Streebog digest algorithms.
    Streebog, "STREEBOG", "oxcrypto.hash.streebog" {
        Streebog256 => HashSpec::with_oid::<streebog::Streebog256>(),
        Streebog512 => HashSpec::with_oid::<streebog::Streebog512>(),
    }
}
