use ascon_xof128::{AsconCxof128, AsconXof128};
use digest::TryCustomizedInit;
use pyo3::exceptions::PyValueError;

use super::template::extendable_output;

extendable_output! {
    /// Ascon-XOF128 as specified by NIST SP 800-232.
    AsconXof, "ASCON_XOF128", "oxcrypto.xof.ascon_xof128" {
        AsconXof128 => Box::new(AsconXof128::default()),
    }
}

extendable_output! {
    /// Ascon-CXOF128 as specified by NIST SP 800-232.
    AsconCxof, "ASCON_CXOF128", "oxcrypto.xof.ascon_xof128"
    options(customization: &[u8] = b"" as &[u8]) {
        AsconCxof128 => Box::new(
            AsconCxof128::try_new_customized(customization).map_err(|_| {
                PyValueError::new_err("customization must be at most 256 bytes")
            })?,
        ),
    }
}
