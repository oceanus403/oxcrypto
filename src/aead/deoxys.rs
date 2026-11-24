use super::template::aead_family;

aead_family! {
    /// Deoxys-I (64-bit nonce) and Deoxys-II (120-bit nonce, misuse resistant), CAESAR.
    DeoxysFamily, "DEOXYS", DeoxysKey, "DeoxysKey", "oxcrypto.aead.deoxys" {
        #[pyo3(name = "DEOXYS_I_128")]
        DeoxysI128 => deoxys::DeoxysI128,
        #[pyo3(name = "DEOXYS_I_256")]
        DeoxysI256 => deoxys::DeoxysI256,
        #[pyo3(name = "DEOXYS_II_128")]
        DeoxysII128 => deoxys::DeoxysII128,
        #[pyo3(name = "DEOXYS_II_256")]
        DeoxysII256 => deoxys::DeoxysII256,
    }
}
