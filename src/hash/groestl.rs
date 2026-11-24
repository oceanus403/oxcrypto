use digest::block_api::VariableOutputCore;
use pyo3::prelude::*;

use super::template::{HashSpec, RtVariable, fixed_digest, fixed_size, variable_size};

fixed_digest! {
    /// Grøstl digest algorithms.
    GroestlFamily, "GROESTL", "oxcrypto.hash.groestl"
        options(#[pyo3(from_py_with = crate::int::digest_size)] digest_size: Option<isize> = None) {
        Groestl224 => {
            fixed_size(digest_size, 0)?;
            HashSpec::of::<groestl::Groestl224>()
        },
        Groestl256 => {
            fixed_size(digest_size, 0)?;
            HashSpec::of::<groestl::Groestl256>()
        },
        Groestl384 => {
            fixed_size(digest_size, 0)?;
            HashSpec::of::<groestl::Groestl384>()
        },
        Groestl512 => {
            fixed_size(digest_size, 0)?;
            HashSpec::of::<groestl::Groestl512>()
        },
        Groestl => groestl_variable(digest_size)?,
    }
}

/// Short (narrow-pipe) state for up to 32 bytes, long state above, as in the upstream aliases.
fn groestl_variable(digest_size: Option<isize>) -> PyResult<HashSpec> {
    let size = variable_size(digest_size, 32, 64)?;
    Ok(if size <= 32 {
        RtVariable::spec(
            groestl::block_api::GroestlShortVarCore::new(size).expect("size checked"),
            size,
        )
    } else {
        RtVariable::spec(
            groestl::block_api::GroestlLongVarCore::new(size).expect("size checked"),
            size,
        )
    })
}
