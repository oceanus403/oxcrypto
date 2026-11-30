use cipher::zeroize::ZeroizeOnDrop;
use cipher::{KeyInit, KeyIvInit, StreamCipher, StreamCipherError, StreamCipherSeek};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyInt};

/// ChaCha and Salsa20 keystream block size, used to turn a block counter into an offset.
const BLOCK_SIZE: u128 = 64;

pub(super) trait Keystream: Send {
    fn apply(&mut self, input: &[u8], output: &mut [u8]) -> Result<(), StreamCipherError>;
    fn position(&self) -> u128;
    fn seek(&mut self, offset: u128) -> Result<(), StreamCipherError>;
}

impl<C: StreamCipher + StreamCipherSeek + Send> Keystream for C {
    fn apply(&mut self, input: &[u8], output: &mut [u8]) -> Result<(), StreamCipherError> {
        self.try_apply_keystream_b2b(input, output)
    }

    fn position(&self) -> u128 {
        self.current_pos()
    }

    fn seek(&mut self, offset: u128) -> Result<(), StreamCipherError> {
        self.try_seek(offset)
    }
}

/// A cipher whose upstream crate cannot seek; only the bytes processed are counted.
struct Forward<C> {
    cipher: C,
    position: u128,
}

impl<C: StreamCipher + Send> Keystream for Forward<C> {
    fn apply(&mut self, input: &[u8], output: &mut [u8]) -> Result<(), StreamCipherError> {
        self.cipher.try_apply_keystream_b2b(input, output)?;
        self.position += input.len() as u128;
        Ok(())
    }

    fn position(&self) -> u128 {
        self.position
    }

    fn seek(&mut self, _offset: u128) -> Result<(), StreamCipherError> {
        Err(StreamCipherError)
    }
}

pub(super) type BoxedKeystream = Box<dyn Keystream>;

fn length_error<C: KeyIvInit>() -> PyErr {
    PyValueError::new_err(format!("nonce must be {} bytes", C::iv_size()))
}

/// Build a seekable cipher from a key and nonce.
pub(super) fn seekable<
    C: KeyIvInit + StreamCipher + StreamCipherSeek + ZeroizeOnDrop + Send + 'static,
>(
    key: &[u8],
    nonce: &[u8],
) -> PyResult<BoxedKeystream> {
    let cipher = C::new_from_slices(key, nonce).map_err(|_| length_error::<C>())?;
    Ok(Box::new(cipher))
}

/// Build a forward-only cipher from a key and nonce.
pub(super) fn forward<C: KeyIvInit + StreamCipher + ZeroizeOnDrop + Send + 'static>(
    key: &[u8],
    nonce: &[u8],
) -> PyResult<BoxedKeystream> {
    let cipher = C::new_from_slices(key, nonce).map_err(|_| length_error::<C>())?;
    Ok(Box::new(Forward {
        cipher,
        position: 0,
    }))
}

/// Build a forward-only cipher that takes no nonce; `nonce` must be empty.
pub(super) fn forward_key_only<C: KeyInit + StreamCipher + ZeroizeOnDrop + Send + 'static>(
    key: &[u8],
    nonce: &[u8],
) -> PyResult<BoxedKeystream> {
    if !nonce.is_empty() {
        return Err(PyValueError::new_err("nonce must be empty"));
    }
    let cipher = C::new_from_slice(key).map_err(|_| PyValueError::new_err("invalid key length"))?;
    Ok(Box::new(Forward {
        cipher,
        position: 0,
    }))
}

/// Return `data` XORed with the keystream, releasing the GIL while the cipher runs.
pub(super) fn xor<'py>(
    py: Python<'py>,
    data: &[u8],
    apply: impl FnOnce(&[u8], &mut [u8]) -> Result<(), StreamCipherError> + Send,
) -> PyResult<Bound<'py, PyBytes>> {
    PyBytes::new_with(py, data.len(), |output| {
        py.detach(|| apply(data, output))
            .map_err(|_| PyValueError::new_err("keystream exhausted"))
    })
}

fn non_negative(value: &Bound<'_, PyInt>, name: &str) -> PyResult<u128> {
    value
        .extract()
        .map_err(|_| PyValueError::new_err(format!("{name} must be between 0 and 2**128 - 1")))
}

fn beyond_end() -> PyErr {
    PyValueError::new_err("offset is beyond the end of the keystream")
}

pub(super) fn seek(keystream: &mut dyn Keystream, offset: &Bound<'_, PyInt>) -> PyResult<()> {
    let offset = non_negative(offset, "offset")?;
    keystream.seek(offset).map_err(|_| beyond_end())
}

pub(super) fn seek_block(
    keystream: &mut dyn Keystream,
    counter: &Bound<'_, PyInt>,
) -> PyResult<()> {
    let counter = non_negative(counter, "counter")?;
    let offset = counter.checked_mul(BLOCK_SIZE).ok_or_else(beyond_end)?;
    keystream.seek(offset).map_err(|_| beyond_end())
}

macro_rules! stream_cipher {
    (@selector $(#[$meta:meta])* $name:ident, $python_name:literal, $key:ident, $key_name:literal, $key_size:literal, $key_range:expr, $python_module:literal {
        $($variant:ident => $init:expr),+ $(,)?
    }) => {
        $(#[$meta])*
        #[::pyo3::pyclass(
            name = $python_name,
            module = $python_module,
            frozen,
            eq, hash,
            rename_all = "SCREAMING_SNAKE_CASE"
        )]
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub(super) enum $name {
            $($variant),+
        }

        #[::pyo3::pyclass(name = $key_name, module = $python_module, frozen)]
        pub(super) struct $key {
            algorithm: $name,
            bytes: ::zeroize::Zeroizing<Vec<u8>>,
        }

        #[::pyo3::pymethods]
        impl $name {
            /// Generate a key from the operating system CSPRNG.
            fn generate(&self) -> ::pyo3::PyResult<$key> {
                let mut bytes = ::zeroize::Zeroizing::new(vec![0; $key_size]);
                ::getrandom::fill(&mut bytes)
                    .map_err(|error| ::pyo3::exceptions::PyOSError::new_err(error.to_string()))?;
                Ok($key { algorithm: *self, bytes })
            }

            /// Import key bytes for this stream cipher.
            #[pyo3(name = "from_bytes", signature = (key, /))]
            fn key_from_bytes(&self, key: &[u8]) -> ::pyo3::PyResult<$key> {
                if !($key_range).contains(&key.len()) {
                    return Err(::pyo3::exceptions::PyValueError::new_err("invalid key length"));
                }
                Ok($key { algorithm: *self, bytes: ::zeroize::Zeroizing::new(key.to_vec()) })
            }

            /// Import key material held in Rust.
            #[pyo3(name = "from_secret", signature = (key, /))]
            fn key_from_secret(&self, key: &$crate::secret::SecretBytes) -> ::pyo3::PyResult<$key> {
                self.key_from_bytes(&key.0)
            }
        }

        impl $name {
            fn keystream(
                &self,
                key: &[u8],
                nonce: &[u8],
            ) -> ::pyo3::PyResult<$crate::stream::template::BoxedKeystream> {
                match self {
                    $(Self::$variant => $init(key, nonce)),+
                }
            }
        }
    };

    (@state $state:ident, $state_name:literal, $python_module:literal) => {
        /// Keystream state that advances with every call; it cannot be copied.
        #[::pyo3::pyclass(name = $state_name, module = $python_module, frozen)]
        pub(super) struct $state(
            ::std::sync::Mutex<$crate::stream::template::BoxedKeystream>,
        );

        impl $state {
            fn keystream(
                &self,
            ) -> ::std::sync::MutexGuard<'_, $crate::stream::template::BoxedKeystream> {
                self.0.lock().expect("keystream lock poisoned")
            }
        }
    };

    (seekable $(#[$meta:meta])* $name:ident, $python_name:literal,
        $key:ident, $key_name:literal, $key_size:literal, $key_range:expr,
        $state:ident, $state_name:literal, $python_module:literal { $($body:tt)+ }) => {
        $crate::stream::template::stream_cipher!(@selector $(#[$meta])* $name, $python_name, $key, $key_name, $key_size, $key_range, $python_module { $($body)+ });
        $crate::stream::template::stream_cipher!(@state $state, $state_name, $python_module);

        #[::pyo3::pymethods]
        #[allow(clippy::new_ret_no_self, clippy::wrong_self_convention)]
        impl $key {
            /// XOR data with the keystream, starting at 64-byte block `counter`.
            #[pyo3(signature = (nonce, data, /, *, counter = None))]
            fn apply_keystream<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                nonce: &[u8],
                data: $crate::data::Data<'_>,
                counter: Option<&::pyo3::Bound<'_, ::pyo3::types::PyInt>>,
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                let mut keystream = self.algorithm.keystream(&self.bytes, nonce)?;
                if let Some(counter) = counter {
                    $crate::stream::template::seek_block(&mut *keystream, counter)?;
                }
                $crate::stream::template::xor(py, &data, |input, output| {
                    keystream.apply(input, output)
                })
            }

            /// Create a keystream object positioned at 64-byte block `counter`.
            #[pyo3(signature = (nonce, /, *, counter = None))]
            fn new(
                &self,
                nonce: &[u8],
                counter: Option<&::pyo3::Bound<'_, ::pyo3::types::PyInt>>,
            ) -> ::pyo3::PyResult<$state> {
                let mut keystream = self.algorithm.keystream(&self.bytes, nonce)?;
                if let Some(counter) = counter {
                    $crate::stream::template::seek_block(&mut *keystream, counter)?;
                }
                Ok($state(::std::sync::Mutex::new(keystream)))
            }
        }

        #[::pyo3::pymethods]
        impl $state {
            /// XOR data with the next keystream bytes.
            #[pyo3(signature = (data, /))]
            fn apply_keystream<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                data: crate::data::Data<'_>,
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                $crate::stream::template::xor(py, &data, |input, output| {
                    self.keystream().apply(input, output)
                })
            }

            /// Move to a keystream byte offset.
            #[pyo3(signature = (offset, /))]
            fn seek(&self, offset: &::pyo3::Bound<'_, ::pyo3::types::PyInt>) -> ::pyo3::PyResult<()> {
                $crate::stream::template::seek(&mut **self.keystream(), offset)
            }

            /// Current keystream byte offset.
            #[getter]
            fn position(&self) -> u128 {
                self.keystream().position()
            }
        }
    };

    (forward $(#[$meta:meta])* $name:ident, $python_name:literal,
        $key:ident, $key_name:literal, $key_size:literal, $key_range:expr,
        $state:ident, $state_name:literal, $python_module:literal { $($body:tt)+ }) => {
        $crate::stream::template::stream_cipher!(@selector $(#[$meta])* $name, $python_name, $key, $key_name, $key_size, $key_range, $python_module { $($body)+ });
        $crate::stream::template::stream_cipher!(@state $state, $state_name, $python_module);

        #[::pyo3::pymethods]
        #[allow(clippy::new_ret_no_self, clippy::wrong_self_convention)]
        impl $key {
            /// XOR data with the keystream from its start.
            #[pyo3(signature = (nonce, data, /))]
            fn apply_keystream<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                nonce: &[u8],
                data: $crate::data::Data<'_>,
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                let mut keystream = self.algorithm.keystream(&self.bytes, nonce)?;
                $crate::stream::template::xor(py, &data, |input, output| {
                    keystream.apply(input, output)
                })
            }

            /// Create a keystream object at the start of the keystream.
            #[pyo3(signature = (nonce, /))]
            fn new(&self, nonce: &[u8]) -> ::pyo3::PyResult<$state> {
                Ok($state(::std::sync::Mutex::new(self.algorithm.keystream(&self.bytes, nonce)?)))
            }
        }

        #[::pyo3::pymethods]
        impl $state {
            /// XOR data with the next keystream bytes.
            #[pyo3(signature = (data, /))]
            fn apply_keystream<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                data: crate::data::Data<'_>,
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                $crate::stream::template::xor(py, &data, |input, output| {
                    self.keystream().apply(input, output)
                })
            }

            /// Number of keystream bytes used so far.
            #[getter]
            fn position(&self) -> u128 {
                self.keystream().position()
            }
        }
    };
}

pub(super) use stream_cipher;
