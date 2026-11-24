use super::block::block_cipher;

block_cipher! {
    /// Kuznyechik block cipher (GOST R 34.12-2015).
    Kuznyechik, "KUZNYECHIK", "oxcrypto.cipher.kuznyechik" {
        Kuznyechik = "KUZNYECHIK" => ::kuznyechik::Kuznyechik,
    }
}
