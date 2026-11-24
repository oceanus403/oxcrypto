use hqc_kem::{DecapsulationKey, Hqc128Params, Hqc192Params, Hqc256Params};

use super::template::{Seeded, kem};

kem! {
    /// HQC (NIST PQC additional KEM selected for standardization).
    /// Private keys serialize as the 32-byte seed.
    Hqc, "HQC", HqcPrivateKey, "HqcPrivateKey", HqcPublicKey, "HqcPublicKey",
    "oxcrypto.kem.hqc_kem" {
        Hqc128 = "HQC_128" => &Seeded::<DecapsulationKey<Hqc128Params>>::BACKEND,
        Hqc192 = "HQC_192" => &Seeded::<DecapsulationKey<Hqc192Params>>::BACKEND,
        Hqc256 = "HQC_256" => &Seeded::<DecapsulationKey<Hqc256Params>>::BACKEND,
    }
}
