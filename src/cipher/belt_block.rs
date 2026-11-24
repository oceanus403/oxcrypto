use super::block::block_cipher;

block_cipher! {
    /// BelT block cipher (STB 34.101.31).
    BeltBlock, "BELT_BLOCK", "oxcrypto.cipher.belt_block" {
        BeltBlock = "BELT_BLOCK" => ::belt_block::BeltBlock,
    }
}
