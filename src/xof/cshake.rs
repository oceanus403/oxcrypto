use cshake::{CShake128, CShake256};

use super::template::extendable_output;

extendable_output! {
    /// NIST SP 800-185 customizable SHAKE.
    Cshake, "CSHAKE", "oxcrypto.xof.cshake"
    options(customization: &[u8] = b"" as &[u8], function_name: &[u8] = b"" as &[u8]) {
        Cshake128 => Box::new(CShake128::new_with_function_name(function_name, customization)),
        Cshake256 => Box::new(CShake256::new_with_function_name(function_name, customization)),
    }
}
