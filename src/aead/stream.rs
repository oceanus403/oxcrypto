use std::ops::Sub;
use std::sync::Mutex;

use aead::AeadInOut;
use aead::array::ArraySize;
use aead_stream::{Decryptor, Encryptor, NonceSize, StreamPrimitive};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

use crate::errors::InvalidTag;

/// One direction of an `aead-stream` STREAM, erased over its AEAD and counter.
pub(crate) trait Stream: Send {
    fn next(&mut self, associated_data: &[u8], buffer: &mut Vec<u8>) -> aead::Result<()>;
    fn last(self: Box<Self>, associated_data: &[u8], buffer: &mut Vec<u8>) -> aead::Result<()>;
}

macro_rules! stream {
    ($object:ident, $next:ident, $last:ident) => {
        impl<A, S> Stream for $object<A, S>
        where
            A: AeadInOut,
            S: StreamPrimitive<A> + Send,
            S::Counter: Send,
            A::NonceSize: Sub<S::NonceOverhead>,
            NonceSize<A, S>: ArraySize,
        {
            fn next(&mut self, associated_data: &[u8], buffer: &mut Vec<u8>) -> aead::Result<()> {
                self.$next(associated_data, buffer)
            }

            fn last(
                self: Box<Self>,
                associated_data: &[u8],
                buffer: &mut Vec<u8>,
            ) -> aead::Result<()> {
                (*self).$last(associated_data, buffer)
            }
        }
    };
}

stream!(Encryptor, encrypt_next_in_place, encrypt_last_in_place);
stream!(Decryptor, decrypt_next_in_place, decrypt_last_in_place);

/// Single-use state: the last segment, or any failure, finishes the stream.
struct State(Mutex<Option<Box<dyn Stream>>>);

impl State {
    fn process<'py>(
        &self,
        py: Python<'py>,
        data: &[u8],
        associated_data: &[u8],
        last: bool,
        failure: fn() -> PyErr,
    ) -> PyResult<Bound<'py, PyBytes>> {
        // Taken out of the lock so the GIL is never awaited while holding it.
        let stream = self
            .0
            .lock()
            .map_err(|_| PyValueError::new_err("stream is unusable"))?
            .take()
            .ok_or_else(|| PyValueError::new_err("stream is finished or in use"))?;
        let mut buffer = Zeroizing::new(data.to_vec());
        let (result, stream) = py.detach(|| {
            if last {
                (stream.last(associated_data, &mut buffer), None)
            } else {
                let mut stream = stream;
                let result = stream.next(associated_data, &mut buffer);
                (result, Some(stream))
            }
        });
        match result {
            Ok(()) => {
                if let Some(stream) = stream {
                    *self
                        .0
                        .lock()
                        .map_err(|_| PyValueError::new_err("stream is unusable"))? = Some(stream);
                }
                Ok(PyBytes::new(py, &buffer))
            }
            Err(_) => Err(failure()),
        }
    }
}

fn encryption_failure() -> PyErr {
    PyValueError::new_err("STREAM counter exhausted or segment too long")
}

fn decryption_failure() -> PyErr {
    InvalidTag::new_err("authentication failed")
}

/// Encrypts a sequence of segments with the STREAM construction.
#[pyclass(module = "oxcrypto.aead.stream", frozen)]
pub(crate) struct StreamEncryptor(State);

impl StreamEncryptor {
    pub(crate) fn new(stream: Box<dyn Stream>) -> Self {
        Self(State(Mutex::new(Some(stream))))
    }
}

#[pymethods]
impl StreamEncryptor {
    /// Encrypt a segment that is not the last one.
    #[pyo3(signature = (plaintext, /, *, associated_data = crate::data::Data::EMPTY))]
    fn encrypt_next<'py>(
        &self,
        py: Python<'py>,
        plaintext: crate::data::Data<'_>,
        associated_data: crate::data::Data<'_>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.0
            .process(py, &plaintext, &associated_data, false, encryption_failure)
    }

    /// Encrypt the last segment and finish the stream.
    #[pyo3(signature = (plaintext, /, *, associated_data = crate::data::Data::EMPTY))]
    fn encrypt_last<'py>(
        &self,
        py: Python<'py>,
        plaintext: crate::data::Data<'_>,
        associated_data: crate::data::Data<'_>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.0
            .process(py, &plaintext, &associated_data, true, encryption_failure)
    }
}

/// Decrypts a sequence of segments with the STREAM construction.
#[pyclass(module = "oxcrypto.aead.stream", frozen)]
pub(crate) struct StreamDecryptor(State);

impl StreamDecryptor {
    pub(crate) fn new(stream: Box<dyn Stream>) -> Self {
        Self(State(Mutex::new(Some(stream))))
    }
}

#[pymethods]
impl StreamDecryptor {
    /// Decrypt a segment that is not the last one, raising InvalidTag if it does not verify.
    #[pyo3(signature = (ciphertext, /, *, associated_data = crate::data::Data::EMPTY))]
    fn decrypt_next<'py>(
        &self,
        py: Python<'py>,
        ciphertext: crate::data::Data<'_>,
        associated_data: crate::data::Data<'_>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.0
            .process(py, &ciphertext, &associated_data, false, decryption_failure)
    }

    /// Decrypt the last segment and finish the stream.
    #[pyo3(signature = (ciphertext, /, *, associated_data = crate::data::Data::EMPTY))]
    fn decrypt_last<'py>(
        &self,
        py: Python<'py>,
        ciphertext: crate::data::Data<'_>,
        associated_data: crate::data::Data<'_>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        self.0
            .process(py, &ciphertext, &associated_data, true, decryption_failure)
    }
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<StreamEncryptor>()?;
    module.add_class::<StreamDecryptor>()
}
