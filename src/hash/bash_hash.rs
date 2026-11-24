use super::template::fixed_digest;

fixed_digest! {
    /// Bash hash digest algorithms.
    BashHashFamily, "BASH_HASH", "oxcrypto.hash.bash_hash" {
        BashHash256 => HashSpec::with_oid::<bash_hash::BashHash256>(),
        BashHash384 => HashSpec::with_oid::<bash_hash::BashHash384>(),
        BashHash512 => HashSpec::with_oid::<bash_hash::BashHash512>(),
    }
}
