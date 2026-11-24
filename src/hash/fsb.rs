use super::template::fixed_digest;

fixed_digest! {
    /// FSB digest algorithms.
    Fsb, "FSB", "oxcrypto.hash.fsb" {
        Fsb160 => HashSpec::of::<fsb::Fsb160>(),
        Fsb224 => HashSpec::of::<fsb::Fsb224>(),
        Fsb256 => HashSpec::of::<fsb::Fsb256>(),
        Fsb384 => HashSpec::of::<fsb::Fsb384>(),
        Fsb512 => HashSpec::of::<fsb::Fsb512>(),
    }
}
