use super::block::block_cipher;

block_cipher! {
    /// GIFT-128 block cipher.
    Gift, "GIFT", "oxcrypto.cipher.gift" {
        Gift128 = "GIFT128" => ::gift_cipher::Gift128,
    }
}
