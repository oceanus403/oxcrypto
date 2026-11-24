use super::template::fixed_digest;

fixed_digest! {
    /// MD2 digest algorithms.
    Md2, "MD2", "oxcrypto.hash.md2" {
        Md2 => HashSpec::with_oid::<md2::Md2>(),
    }
}
