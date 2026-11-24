use super::block::block_cipher;

block_cipher! {
    /// RC6 block cipher.
    Rc6, "RC6", "oxcrypto.cipher.rc6" {
        Rc6_8_12_4 = "RC6_8_12_4" => ::rc6::RC6_8_12_4,
        Rc6_16_16_8 = "RC6_16_16_8" => ::rc6::RC6_16_16_8,
        Rc6_32_20_16 = "RC6_32_20_16" => ::rc6::RC6_32_20_16,
        Rc6_64_24_24 = "RC6_64_24_24" => ::rc6::RC6_64_24_24,
    }
}
