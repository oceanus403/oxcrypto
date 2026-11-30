use super::template::aead_family;

aead_family! {
    /// Ascon-AEAD128 (NIST SP 800-232) with a 128-bit key, nonce and tag.
    AsconAead128Family, "ASCON_AEAD128", AsconAead128Key, "AsconAEAD128Key",
        "oxcrypto.aead.ascon_aead128" {
        AsconAead128 => ascon_aead::AsconAead128,
    }
}
