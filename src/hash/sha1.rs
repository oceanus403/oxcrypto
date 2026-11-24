use super::template::fixed_digest;

fixed_digest! {
    /// SHA-1 digest algorithms.
    Sha1, "SHA1", "oxcrypto.hash.sha1" {
        Sha1 => HashSpec::with_oid::<sha1::Sha1>(),
    }
}
