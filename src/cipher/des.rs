use super::block::block_cipher;

block_cipher! {
    /// DES and Triple DES block ciphers (legacy).
    Des, "DES", "oxcrypto.cipher.des" {
        Des = "DES" => ::des::Des,
        TdesEde2 = "TDES_EDE2" => ::des::TdesEde2,
        TdesEde3 = "TDES_EDE3" => ::des::TdesEde3,
        TdesEee2 = "TDES_EEE2" => ::des::TdesEee2,
        TdesEee3 = "TDES_EEE3" => ::des::TdesEee3,
    }
}
