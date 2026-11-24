use turboshake::{TurboShake128, TurboShake256};

use super::template::extendable_output;

extendable_output! {
    /// TurboSHAKE algorithms with RFC 9861 default domain separation.
    Turboshake, "TURBOSHAKE", "oxcrypto.xof.turboshake" {
        Turboshake128 => Box::new(TurboShake128::default()),
        Turboshake256 => Box::new(TurboShake256::default()),
    }
}
