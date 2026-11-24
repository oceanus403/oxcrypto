use ml_kem::{DecapsulationKey, MlKem512, MlKem768, MlKem1024};

use super::template::{Seeded, kem};

kem! {
    /// ML-KEM (FIPS 203). Private keys serialize as the 64-byte `d || z` seed.
    MlKem, "ML_KEM", MlKemPrivateKey, "MlKemPrivateKey", MlKemPublicKey, "MlKemPublicKey",
    "oxcrypto.kem.ml_kem" {
        MlKem512 = "ML_KEM_512" => &Seeded::<DecapsulationKey<MlKem512>>::BACKEND,
        MlKem768 = "ML_KEM_768" => &Seeded::<DecapsulationKey<MlKem768>>::BACKEND,
        MlKem1024 = "ML_KEM_1024" => &Seeded::<DecapsulationKey<MlKem1024>>::BACKEND,
    }
}
