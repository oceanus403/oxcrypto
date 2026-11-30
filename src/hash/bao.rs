use std::io::{self, Cursor, Read, Write};
use std::sync::{Mutex, MutexGuard};

use bao::Hash;
use bao::decode::{Decoder, SliceDecoder};
use bao::encode::{Encoder, SliceExtractor};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::data::Data;
use crate::errors::InvalidTag;

/// Bao verified streaming for BLAKE3.
#[pyclass(
    name = "BAO",
    module = "oxcrypto.hash.bao",
    frozen,
    eq,
    hash,
    rename_all = "SCREAMING_SNAKE_CASE"
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Bao {
    Bao,
}

type Encoding<'py> = (Bound<'py, PyBytes>, Bound<'py, PyBytes>);

fn root(hash: &[u8]) -> PyResult<Hash> {
    <[u8; 32]>::try_from(hash)
        .map(Hash::from)
        .map_err(|_| PyValueError::new_err("hash must be 32 bytes"))
}

fn read(py: Python<'_>, reader: impl Read + Send) -> io::Result<Bound<'_, PyBytes>> {
    let output = py.detach(|| {
        let mut reader = reader;
        let mut output = Vec::new();
        reader.read_to_end(&mut output).map(|_| output)
    })?;
    Ok(PyBytes::new(py, &output))
}

fn invalid_encoding(error: io::Error) -> PyErr {
    InvalidTag::new_err(error.to_string())
}

fn encoding<'py>(py: Python<'py>, (encoded, hash): (Vec<u8>, Hash)) -> Encoding<'py> {
    (
        PyBytes::new(py, &encoded),
        PyBytes::new(py, hash.as_bytes()),
    )
}

type InMemoryEncoder = Encoder<Cursor<Vec<u8>>>;

const FINALIZED: &str = "encoder already finalized; call reset() to reuse it";

/// Incremental Bao encoder that keeps the encoding in memory until `finalize`.
#[pyclass(name = "BaoEncoder", module = "oxcrypto.hash.bao", frozen)]
pub(super) struct BaoEncoder {
    outboard: bool,
    state: Mutex<Option<InMemoryEncoder>>,
}

impl BaoEncoder {
    fn start(outboard: bool) -> InMemoryEncoder {
        let output = Cursor::new(Vec::new());
        if outboard {
            Encoder::new_outboard(output)
        } else {
            Encoder::new(output)
        }
    }

    fn state(&self) -> MutexGuard<'_, Option<InMemoryEncoder>> {
        self.state.lock().expect("bao encoder lock poisoned")
    }
}

#[pymethods]
impl BaoEncoder {
    /// Add `data` to the content.
    #[pyo3(signature = (data, /))]
    fn update(&self, py: Python<'_>, data: Data<'_>) -> PyResult<()> {
        // The lock is taken without the GIL so a waiting thread cannot hold the GIL against it.
        py.detach(|| match self.state().as_mut() {
            Some(encoder) => encoder.write_all(&data).map_err(|error| error.to_string()),
            None => Err(FINALIZED.to_owned()),
        })
        .map_err(PyValueError::new_err)
    }

    /// Return an independent encoder with the same state.
    fn copy(&self, py: Python<'_>) -> Self {
        let state = py.detach(|| self.state().clone());
        Self {
            outboard: self.outboard,
            state: Mutex::new(state),
        }
    }

    /// Return the encoding and the 32-byte root hash; the encoder is then finished until `reset`.
    fn finalize<'py>(&self, py: Python<'py>) -> PyResult<Encoding<'py>> {
        let result = py
            .detach(|| -> Result<_, String> {
                let mut encoder = self.state().take().ok_or_else(|| FINALIZED.to_owned())?;
                let hash = encoder.finalize().map_err(|error| error.to_string())?;
                Ok((encoder.into_inner().into_inner(), hash))
            })
            .map_err(PyValueError::new_err)?;
        Ok(encoding(py, result))
    }

    /// Discard the content and start a new encoding.
    fn reset(&self, py: Python<'_>) {
        let encoder = Self::start(self.outboard);
        py.detach(|| *self.state() = Some(encoder));
    }
}

#[pymethods]
#[allow(clippy::new_ret_no_self, clippy::wrong_self_convention)]
impl Bao {
    /// Return an incremental encoder for the combined encoding, or the outboard tree.
    #[pyo3(signature = (*, outboard = false))]
    fn new(&self, outboard: bool) -> BaoEncoder {
        BaoEncoder {
            outboard,
            state: Mutex::new(Some(BaoEncoder::start(outboard))),
        }
    }

    /// Return the combined encoding of `data` and its 32-byte root hash.
    #[pyo3(signature = (data, /))]
    fn encode<'py>(&self, py: Python<'py>, data: Data<'_>) -> Encoding<'py> {
        encoding(py, py.detach(|| bao::encode::encode(&*data)))
    }

    /// Return the outboard tree of `data` and its 32-byte root hash.
    #[pyo3(signature = (data, /))]
    fn outboard<'py>(&self, py: Python<'py>, data: Data<'_>) -> Encoding<'py> {
        encoding(py, py.detach(|| bao::encode::outboard(&*data)))
    }

    /// Return the content of a combined encoding after checking it against `hash`.
    /// Raise `InvalidTag` if the encoding fails verification.
    #[pyo3(signature = (encoded, hash, /))]
    fn decode<'py>(
        &self,
        py: Python<'py>,
        encoded: &[u8],
        hash: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        read(py, Decoder::new(encoded, &root(hash)?)).map_err(invalid_encoding)
    }

    /// Return `data` after checking it and its outboard tree against `hash`.
    /// Raise `InvalidTag` if the encoding fails verification.
    #[pyo3(signature = (data, outboard, hash, /))]
    fn decode_outboard<'py>(
        &self,
        py: Python<'py>,
        data: Data<'_>,
        outboard: &[u8],
        hash: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let output = read(py, Decoder::new_outboard(&*data, outboard, &root(hash)?))
            .map_err(invalid_encoding)?;
        if output.as_bytes().len() != data.len() {
            return Err(InvalidTag::new_err(
                "data is longer than the content of the outboard tree",
            ));
        }
        Ok(output)
    }

    /// Return the slice of a combined encoding that covers `length` bytes from `start`.
    #[pyo3(signature = (encoded, /, *, start, length))]
    fn extract_slice<'py>(
        &self,
        py: Python<'py>,
        encoded: &[u8],
        #[pyo3(from_py_with = crate::int::start)] start: u64,
        #[pyo3(from_py_with = crate::int::length)] length: u64,
    ) -> PyResult<Bound<'py, PyBytes>> {
        read(py, SliceExtractor::new(Cursor::new(encoded), start, length))
            .map_err(|error| PyValueError::new_err(error.to_string()))
    }

    /// Return the slice of `data` and its outboard tree that covers `length` bytes from `start`.
    #[pyo3(signature = (data, outboard, /, *, start, length))]
    fn extract_slice_outboard<'py>(
        &self,
        py: Python<'py>,
        data: Data<'_>,
        outboard: &[u8],
        #[pyo3(from_py_with = crate::int::start)] start: u64,
        #[pyo3(from_py_with = crate::int::length)] length: u64,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let extractor =
            SliceExtractor::new_outboard(Cursor::new(&*data), Cursor::new(outboard), start, length);
        read(py, extractor).map_err(|error| PyValueError::new_err(error.to_string()))
    }

    /// Return the content of a slice after checking it against `hash`.
    /// Raise `InvalidTag` if the encoding fails verification.
    #[pyo3(signature = (slice, hash, /, *, start, length))]
    fn decode_slice<'py>(
        &self,
        py: Python<'py>,
        slice: &[u8],
        hash: &[u8],
        #[pyo3(from_py_with = crate::int::start)] start: u64,
        #[pyo3(from_py_with = crate::int::length)] length: u64,
    ) -> PyResult<Bound<'py, PyBytes>> {
        read(py, SliceDecoder::new(slice, &root(hash)?, start, length)).map_err(invalid_encoding)
    }
}
