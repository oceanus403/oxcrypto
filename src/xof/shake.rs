use shake::{Shake128, Shake256};

use super::template::extendable_output;

extendable_output! {
    /// SHAKE extendable-output algorithms.
    Shake, "SHAKE", "oxcrypto.xof.shake" {
        Shake128 => Box::new(Shake128::default()),
        Shake256 => Box::new(Shake256::default()),
    }
}
