use super::block::block_cipher;

block_cipher! {
    /// Threefish tweakable block cipher with a zero tweak.
    Threefish, "THREEFISH", "oxcrypto.cipher.threefish" {
        Threefish256 = "THREEFISH256" => ::threefish::Threefish256,
        Threefish512 = "THREEFISH512" => ::threefish::Threefish512,
        Threefish1024 = "THREEFISH1024" => ::threefish::Threefish1024,
    }
}
