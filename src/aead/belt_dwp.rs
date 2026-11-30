use super::template::aead_family;

aead_family! {
    /// belt-dwp (STB 34.101.31-2020) with a 128-bit nonce and a 64-bit tag.
    BeltDwpFamily, "BELT_DWP", BeltDwpKey, "BeltDWPKey", "oxcrypto.aead.belt_dwp" {
        BeltDwp => belt_dwp::BeltDwp,
    }
}
