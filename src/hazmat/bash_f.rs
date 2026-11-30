use bash_f::STATE_WORDS;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::template;

/// bash-f sponge permutation from STB 34.101.77-2020.
#[pyclass(
    name = "BASH_F",
    module = "oxcrypto.hazmat.permutation.bash_f",
    frozen,
    eq,
    hash
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum BashF {
    #[pyo3(name = "BASH_F")]
    BashF,
}

#[pymethods]
impl BashF {
    /// Permute a state of 24 little-endian 64-bit words and return the new state.
    #[pyo3(signature = (state, /))]
    fn permute<'py>(&self, state: &Bound<'py, PyBytes>) -> PyResult<Bound<'py, PyBytes>> {
        template::permute::<u64, STATE_WORDS>(state, bash_f::bash_f)
    }
}
