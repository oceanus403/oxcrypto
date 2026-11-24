use sntrup_kem::kem::DecapsulationKey;
use sntrup_kem::{
    Sntrup653Params, Sntrup761Params, Sntrup857Params, Sntrup953Params, Sntrup1013Params,
    Sntrup1277Params,
};

use super::template::{Encoded, kem};

kem! {
    /// Streamlined NTRU Prime. Private keys serialize in the full NTRU Prime encoding.
    Sntrup, "SNTRUP", SntrupPrivateKey, "SntrupPrivateKey", SntrupPublicKey, "SntrupPublicKey",
    "oxcrypto.kem.sntrup_kem" {
        Sntrup653 = "SNTRUP653" => &Encoded::<DecapsulationKey<Sntrup653Params>>::BACKEND,
        Sntrup761 = "SNTRUP761" => &Encoded::<DecapsulationKey<Sntrup761Params>>::BACKEND,
        Sntrup857 = "SNTRUP857" => &Encoded::<DecapsulationKey<Sntrup857Params>>::BACKEND,
        Sntrup953 = "SNTRUP953" => &Encoded::<DecapsulationKey<Sntrup953Params>>::BACKEND,
        Sntrup1013 = "SNTRUP1013" => &Encoded::<DecapsulationKey<Sntrup1013Params>>::BACKEND,
        Sntrup1277 = "SNTRUP1277" => &Encoded::<DecapsulationKey<Sntrup1277Params>>::BACKEND,
    }
}
