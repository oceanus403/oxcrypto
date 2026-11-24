use turboshake::{TurboShake128, TurboShake256};

use super::template::extendable_output;

extendable_output! {
    /// TurboSHAKE algorithms with RFC 9861 default domain separation.
    Turboshake, "TURBOSHAKE", "oxcrypto.xof.turboshake" {
        Turboshake128 => TurboShake128::default(),
        Turboshake256 => TurboShake256::default(),
    }
}
