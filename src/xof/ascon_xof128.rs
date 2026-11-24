use ascon_xof128::AsconXof128;

use super::template::extendable_output;

extendable_output! {
    /// Ascon-XOF128 as specified by NIST SP 800-232.
    AsconXof, "ASCON_XOF128", "oxcrypto.xof.ascon_xof128" {
        AsconXof128 => Box::new(AsconXof128::default()),
    }
}
