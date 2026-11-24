use digest::CustomizedInit;
use k12::{CustomKt128, CustomKt256};

use super::template::extendable_output;

extendable_output! {
    /// RFC 9861 KangarooTwelve algorithms.
    K12, "K12", "oxcrypto.xof.k12"
    options(customization: &[u8] = b"" as &[u8]) {
        Kt128 => Box::new(CustomKt128::new_customized(customization)),
        Kt256 => Box::new(CustomKt256::new_customized(customization)),
    }
}
