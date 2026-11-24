use super::block::block_cipher;

block_cipher! {
    /// SM4 block cipher (GB/T 32907-2016).
    Sm4, "SM4", "oxcrypto.cipher.sm4" {
        Sm4 = "SM4" => ::sm4::Sm4,
    }
}
