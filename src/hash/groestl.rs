use super::template::fixed_digest;

fixed_digest! {
    /// Grøstl digest algorithms.
    Groestl, "GROESTL", "oxcrypto.hash.groestl" {
        Groestl224 => HashSpec::of::<groestl::Groestl224>(),
        Groestl256 => HashSpec::of::<groestl::Groestl256>(),
        Groestl384 => HashSpec::of::<groestl::Groestl384>(),
        Groestl512 => HashSpec::of::<groestl::Groestl512>(),
    }
}
