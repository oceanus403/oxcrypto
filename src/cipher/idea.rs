use super::block::block_cipher;

block_cipher! {
    /// IDEA block cipher (legacy).
    Idea, "IDEA", "oxcrypto.cipher.idea" {
        Idea = "IDEA" => ::idea::Idea,
    }
}
