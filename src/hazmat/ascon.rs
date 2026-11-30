use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::template::{self, by_rounds};

/// Ascon permutation from NIST SP 800-232.
#[pyclass(
    name = "ASCON",
    module = "oxcrypto.hazmat.permutation.ascon",
    frozen,
    eq,
    hash
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Ascon {
    #[pyo3(name = "ASCON")]
    Ascon,
}

#[pymethods]
impl Ascon {
    /// Permute a state of five little-endian 64-bit words with the last `rounds` rounds.
    #[pyo3(signature = (state, /, *, rounds = None))]
    fn permute<'py>(
        &self,
        state: &Bound<'py, PyBytes>,
        #[pyo3(from_py_with = crate::int::rounds)] rounds: Option<isize>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let rounds = template::rounds(rounds, 12)?;
        template::permute::<u64, 5>(
            state,
            |words| by_rounds!(rounds, R => ascon::permute::<R>(words); 1 2 3 4 5 6 7 8 9 10 11 12),
        )
    }
}
