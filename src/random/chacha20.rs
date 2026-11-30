use std::sync::Mutex;

use chacha20::rand_core::{Rng, SeedableRng};
use chacha20::{ChaCha8Rng, ChaCha12Rng, ChaCha20Rng};
use pyo3::buffer::PyBuffer;
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

/// ChaCha deterministic random generators.
#[pyclass(name = "CHACHA", module = "oxcrypto.random.chacha", frozen, eq, hash)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum ChaCha {
    #[pyo3(name = "CHACHA8")]
    ChaCha8,
    #[pyo3(name = "CHACHA12")]
    ChaCha12,
    #[pyo3(name = "CHACHA20")]
    ChaCha20,
}

#[pymethods]
impl ChaCha {
    /// Create a generator from a 32-byte seed and a 64-bit stream number.
    #[pyo3(name = "new", signature = (seed, /, *, stream = 0))]
    fn seeded(
        &self,
        seed: &Bound<'_, PyBytes>,
        #[pyo3(from_py_with = crate::int::stream)] stream: i128,
    ) -> PyResult<ChaChaRng> {
        let stream = u64::try_from(stream)
            .map_err(|_| PyValueError::new_err("stream must be in [0, 2**64)"))?;
        let seed = Zeroizing::new(
            <[u8; 32]>::try_from(seed.as_bytes())
                .map_err(|_| PyValueError::new_err("seed must be 32 bytes"))?,
        );
        let rng: Box<dyn Rng + Send> = match self {
            Self::ChaCha8 => {
                let mut rng = ChaCha8Rng::from_seed(*seed);
                rng.set_stream(stream);
                Box::new(rng)
            }
            Self::ChaCha12 => {
                let mut rng = ChaCha12Rng::from_seed(*seed);
                rng.set_stream(stream);
                Box::new(rng)
            }
            Self::ChaCha20 => {
                let mut rng = ChaCha20Rng::from_seed(*seed);
                rng.set_stream(stream);
                Box::new(rng)
            }
        };
        Ok(ChaChaRng(Mutex::new(rng)))
    }
}

/// A seeded ChaCha generator. Output is the ChaCha keystream for the seed and stream.
#[pyclass(name = "ChaChaRNG", module = "oxcrypto.random.chacha", frozen)]
pub(super) struct ChaChaRng(Mutex<Box<dyn Rng + Send>>);

impl ChaChaRng {
    fn fill_bytes(&self, output: &mut [u8]) {
        self.0.lock().unwrap().fill_bytes(output);
    }
}

#[pymethods]
impl ChaChaRng {
    /// Return the next n bytes of output.
    #[pyo3(signature = (n, /))]
    fn bytes<'py>(
        &self,
        py: Python<'py>,
        #[pyo3(from_py_with = crate::int::n)] n: isize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let n = usize::try_from(n).map_err(|_| PyValueError::new_err("n must be non-negative"))?;
        PyBytes::new_with(py, n, |output| {
            py.detach(|| self.fill_bytes(output));
            Ok(())
        })
    }

    /// Fill a writable bytes-like object with the next output bytes.
    #[pyo3(signature = (buffer, /))]
    fn fill(&self, py: Python<'_>, buffer: PyBuffer<u8>) -> PyResult<()> {
        if buffer.readonly() {
            return Err(PyTypeError::new_err("buffer must be writable"));
        }
        let mut output = Zeroizing::new(vec![0; buffer.item_count()]);
        py.detach(|| self.fill_bytes(&mut output));
        buffer.copy_from_slice(py, &output)
    }
}
