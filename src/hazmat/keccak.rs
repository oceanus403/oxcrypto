use keccak::{F200_ROUNDS, F400_ROUNDS, F800_ROUNDS, F1600_ROUNDS, Keccak as Backend, PLEN};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::template::{self, by_rounds};

/// Keccak-f[b] permutations, or Keccak-p[b, rounds] with the last `rounds` rounds.
#[pyclass(
    name = "KECCAK",
    module = "oxcrypto.hazmat.permutation.keccak",
    frozen,
    eq,
    hash,
    rename_all = "SCREAMING_SNAKE_CASE"
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Keccak {
    KeccakF200,
    KeccakF400,
    KeccakF800,
    KeccakF1600,
}

#[pymethods]
impl Keccak {
    /// Permute a state of 25 little-endian lanes and return the new state.
    #[pyo3(signature = (state, /, *, rounds = None))]
    fn permute<'py>(
        &self,
        state: &Bound<'py, PyBytes>,
        #[pyo3(from_py_with = crate::int::rounds)] rounds: Option<isize>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let backend = Backend::new();
        match self {
            Self::KeccakF200 => {
                let rounds = template::rounds(rounds, F200_ROUNDS)?;
                template::permute::<u8, PLEN>(state, |lanes| {
                    by_rounds!(rounds, R => backend.with_p200::<R>(|f| f(lanes));
                        1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18)
                })
            }
            Self::KeccakF400 => {
                let rounds = template::rounds(rounds, F400_ROUNDS)?;
                template::permute::<u16, PLEN>(state, |lanes| {
                    by_rounds!(rounds, R => backend.with_p400::<R>(|f| f(lanes));
                        1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20)
                })
            }
            Self::KeccakF800 => {
                let rounds = template::rounds(rounds, F800_ROUNDS)?;
                template::permute::<u32, PLEN>(state, |lanes| {
                    by_rounds!(rounds, R => backend.with_p800::<R>(|f| f(lanes));
                        1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22)
                })
            }
            Self::KeccakF1600 => {
                let rounds = template::rounds(rounds, F1600_ROUNDS)?;
                template::permute::<u64, PLEN>(state, |lanes| {
                    by_rounds!(rounds, R => backend.with_p1600::<R>(|f| f(lanes));
                        1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24)
                })
            }
        }
    }
}
