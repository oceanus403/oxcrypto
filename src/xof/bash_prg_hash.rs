use bash_prg_hash::{
    BashPrgHash1281, BashPrgHash1282, BashPrgHash1921, BashPrgHash1922, BashPrgHash2561,
    BashPrgHash2562,
};
use digest::TryCustomizedInit;
use pyo3::exceptions::PyValueError;

use super::template::extendable_output;

extendable_output! {
    /// Bash programmable hash with an optional header.
    BashPrg, "BASH_PRG_HASH", "oxcrypto.xof.bash_prg_hash"
    options(header: &[u8] = b"" as &[u8]) {
        BashPrg128_1 => Box::new(BashPrgHash1281::try_new_customized(header).map_err(header_error)?),
        BashPrg128_2 => Box::new(BashPrgHash1282::try_new_customized(header).map_err(header_error)?),
        BashPrg192_1 => Box::new(BashPrgHash1921::try_new_customized(header).map_err(header_error)?),
        BashPrg192_2 => Box::new(BashPrgHash1922::try_new_customized(header).map_err(header_error)?),
        BashPrg256_1 => Box::new(BashPrgHash2561::try_new_customized(header).map_err(header_error)?),
        BashPrg256_2 => Box::new(BashPrgHash2562::try_new_customized(header).map_err(header_error)?),
    }
}

fn header_error(error: bash_prg_hash::InvalidHeaderError) -> pyo3::PyErr {
    PyValueError::new_err(error.to_string())
}
