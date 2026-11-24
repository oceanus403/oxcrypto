use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::{Zeroize, Zeroizing};

pub(super) trait Lane: Copy + Default + Zeroize {
    const BYTES: usize;
    fn read(bytes: &[u8]) -> Self;
    fn write(self, bytes: &mut [u8]);
}

macro_rules! lane {
    ($($lane:ty),+) => {$(
        impl Lane for $lane {
            const BYTES: usize = size_of::<$lane>();

            fn read(bytes: &[u8]) -> Self {
                Self::from_le_bytes(bytes.try_into().expect("chunk has lane size"))
            }

            fn write(self, bytes: &mut [u8]) {
                bytes.copy_from_slice(&self.to_le_bytes());
            }
        }
    )+};
}

lane!(u8, u16, u32, u64);

/// Apply `permute` to a state of `N` little-endian lanes and return the new state bytes.
pub(super) fn permute<'py, L: Lane, const N: usize>(
    state: &Bound<'py, PyBytes>,
    permute: impl FnOnce(&mut [L; N]),
) -> PyResult<Bound<'py, PyBytes>> {
    let bytes = state.as_bytes();
    let length = N * L::BYTES;
    if bytes.len() != length {
        return Err(PyValueError::new_err(format!(
            "state must be {length} bytes"
        )));
    }
    let mut lanes = Zeroizing::new([L::default(); N]);
    for (lane, chunk) in lanes.iter_mut().zip(bytes.chunks_exact(L::BYTES)) {
        *lane = L::read(chunk);
    }
    permute(&mut lanes);
    PyBytes::new_with(state.py(), length, |output| {
        for (chunk, lane) in output.chunks_exact_mut(L::BYTES).zip(lanes.iter()) {
            lane.write(chunk);
        }
        Ok(())
    })
}

pub(super) fn rounds(rounds: Option<isize>, max: usize) -> PyResult<usize> {
    match rounds.map(usize::try_from) {
        None => Ok(max),
        Some(Ok(rounds @ 1..)) if rounds <= max => Ok(rounds),
        _ => Err(PyValueError::new_err(format!(
            "rounds must be between 1 and {max}"
        ))),
    }
}

/// Dispatch a runtime round count to a const-generic permutation.
macro_rules! by_rounds {
    ($rounds:expr, $r:ident => $body:expr; $($n:literal)+) => {
        match $rounds {
            $($n => {
                const $r: usize = $n;
                $body
            })+
            _ => unreachable!("rounds are validated before dispatch"),
        }
    };
}

pub(super) use by_rounds;
