use digest::block_api::VariableOutputCore;
use pyo3::prelude::*;

use super::template::{HashSpec, RtVariable, fixed_digest, fixed_size, variable_size};

fixed_digest! {
    /// Kupyna digest algorithms.
    KupynaFamily, "KUPYNA", "oxcrypto.hash.kupyna"
        options(#[pyo3(from_py_with = crate::int::digest_size)] digest_size: Option<isize> = None) {
        Kupyna224 => {
            fixed_size(digest_size, 0)?;
            HashSpec::of::<kupyna::Kupyna224>()
        },
        Kupyna256 => {
            fixed_size(digest_size, 0)?;
            HashSpec::of::<kupyna::Kupyna256>()
        },
        Kupyna384 => {
            fixed_size(digest_size, 0)?;
            HashSpec::of::<kupyna::Kupyna384>()
        },
        Kupyna512 => {
            fixed_size(digest_size, 0)?;
            HashSpec::of::<kupyna::Kupyna512>()
        },
        Kupyna => kupyna_variable(digest_size)?,
    }
}

/// Short (narrow-pipe) state for up to 32 bytes, long state above, as in the upstream aliases.
fn kupyna_variable(digest_size: Option<isize>) -> PyResult<HashSpec> {
    let size = variable_size(digest_size, 32, 64)?;
    Ok(if size <= 32 {
        RtVariable::spec(
            kupyna::block_api::KupynaShortVarCore::new(size).expect("size checked"),
            size,
        )
    } else {
        RtVariable::spec(
            kupyna::block_api::KupynaLongVarCore::new(size).expect("size checked"),
            size,
        )
    })
}
