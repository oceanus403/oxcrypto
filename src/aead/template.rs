use std::ops::Sub;

use aead::array::{ArraySize, typenum::Unsigned};
use aead::consts::{U4, U5};
use aead::{AeadInOut, KeyInit, Nonce, Tag};
use aead_stream::{Decryptor, Encryptor, StreamBE32, StreamLE31};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use zeroize::Zeroizing;

use super::stream::Stream;
use crate::errors::InvalidTag;

pub(super) fn length_error(name: &str, expected: usize) -> PyErr {
    PyValueError::new_err(format!("{name} must be {expected} bytes"))
}

fn too_long(_: aead::Error) -> PyErr {
    PyValueError::new_err("plaintext or associated data length is not supported")
}

fn new_cipher<A: KeyInit>(key: &[u8]) -> PyResult<A> {
    A::new_from_slice(key).map_err(|_| length_error("key", A::KeySize::USIZE))
}

fn nonce<A: AeadInOut>(nonce: &[u8]) -> PyResult<Nonce<A>> {
    Nonce::<A>::try_from(nonce).map_err(|_| length_error("nonce", A::NonceSize::USIZE))
}

/// Never hand back plaintext from a failed decryption; dropping `buffer` wipes it.
fn authenticated(
    result: aead::Result<()>,
    buffer: Zeroizing<Vec<u8>>,
) -> PyResult<Zeroizing<Vec<u8>>> {
    result
        .map(|()| buffer)
        .map_err(|_| InvalidTag::new_err("authentication failed"))
}

/// Upstream AEAD with key and STREAM construction from bytes.
pub(super) trait Algorithm: AeadInOut + KeyInit + Send + Sync + 'static {
    fn stream(key: &[u8], nonce: &[u8], counter: &str, decrypt: bool) -> PyResult<Box<dyn Stream>>;
}

impl<A> Algorithm for A
where
    A: AeadInOut + KeyInit + Send + Sync + 'static,
    A::NonceSize: Sub<U5> + Sub<U4>,
    <A::NonceSize as Sub<U5>>::Output: ArraySize,
    <A::NonceSize as Sub<U4>>::Output: ArraySize,
{
    fn stream(key: &[u8], nonce: &[u8], counter: &str, decrypt: bool) -> PyResult<Box<dyn Stream>> {
        let cipher = new_cipher::<A>(key)?;
        let (expected, overhead) = match counter {
            "be32" => (A::NonceSize::USIZE - 5, 5),
            "le31" => (A::NonceSize::USIZE - 4, 4),
            _ => return Err(PyValueError::new_err("counter must be 'be32' or 'le31'")),
        };
        if nonce.len() != expected {
            return Err(PyValueError::new_err(format!(
                "nonce must be {expected} bytes ({} minus {overhead} for the STREAM counter)",
                A::NonceSize::USIZE
            )));
        }
        Ok(match (overhead, decrypt) {
            (5, false) => Box::new(Encryptor::<A, StreamBE32<A>>::from_aead(
                cipher,
                nonce.try_into().expect("length checked"),
            )),
            (5, true) => Box::new(Decryptor::<A, StreamBE32<A>>::from_aead(
                cipher,
                nonce.try_into().expect("length checked"),
            )),
            (_, false) => Box::new(Encryptor::<A, StreamLE31<A>>::from_aead(
                cipher,
                nonce.try_into().expect("length checked"),
            )),
            (_, true) => Box::new(Decryptor::<A, StreamLE31<A>>::from_aead(
                cipher,
                nonce.try_into().expect("length checked"),
            )),
        })
    }
}

type Crypt = fn(&[u8], &[u8], &[u8], &[u8]) -> PyResult<Zeroizing<Vec<u8>>>;
type SealDetached = fn(&[u8], &[u8], &[u8], &[u8]) -> PyResult<(Zeroizing<Vec<u8>>, Vec<u8>)>;
type OpenDetached = fn(&[u8], &[u8], &[u8], &[u8], &[u8]) -> PyResult<Zeroizing<Vec<u8>>>;
type NewStream = fn(&[u8], &[u8], &str, bool) -> PyResult<Box<dyn Stream>>;

/// Type-erased operations of one concrete AEAD.
#[derive(Clone, Copy)]
pub(super) struct Backend {
    pub key_size: usize,
    pub encrypt: Crypt,
    pub decrypt: Crypt,
    pub encrypt_detached: SealDetached,
    pub decrypt_detached: OpenDetached,
    pub stream: NewStream,
}

impl Backend {
    pub(super) fn of<A: Algorithm>() -> Self {
        Self {
            key_size: A::KeySize::USIZE,
            encrypt: |key, iv, data, aad| {
                let mut buffer = Zeroizing::new(Vec::with_capacity(data.len() + A::TagSize::USIZE));
                buffer.extend_from_slice(data);
                new_cipher::<A>(key)?
                    .encrypt_in_place(&nonce::<A>(iv)?, aad, &mut *buffer)
                    .map_err(too_long)?;
                Ok(buffer)
            },
            decrypt: |key, iv, data, aad| {
                let (cipher, iv) = (new_cipher::<A>(key)?, nonce::<A>(iv)?);
                let mut buffer = Zeroizing::new(data.to_vec());
                let result = cipher.decrypt_in_place(&iv, aad, &mut *buffer);
                authenticated(result, buffer)
            },
            encrypt_detached: |key, iv, data, aad| {
                let mut buffer = Zeroizing::new(data.to_vec());
                let tag = new_cipher::<A>(key)?
                    .encrypt_inout_detached(&nonce::<A>(iv)?, aad, buffer.as_mut_slice().into())
                    .map_err(too_long)?;
                Ok((buffer, tag.to_vec()))
            },
            decrypt_detached: |key, iv, data, tag, aad| {
                let (cipher, iv) = (new_cipher::<A>(key)?, nonce::<A>(iv)?);
                let tag = Tag::<A>::try_from(tag)
                    .map_err(|_| InvalidTag::new_err("invalid authentication tag length"))?;
                let mut buffer = Zeroizing::new(data.to_vec());
                let result =
                    cipher.decrypt_inout_detached(&iv, aad, buffer.as_mut_slice().into(), &tag);
                authenticated(result, buffer)
            },
            stream: A::stream,
        }
    }
}

macro_rules! aead_family {
    ($(#[$meta:meta])* $name:ident, $python_name:literal, $key:ident, $key_name:literal,
        $python_module:literal {
        $($(#[$vmeta:meta])* $variant:ident => $backend:ty),+ $(,)?
    }) => {
        $crate::aead::template::aead_family!(@common $(#[$meta])* $name, $python_name, $key, $key_name,
            $python_module, [$($(#[$vmeta])* $variant),+]);

        impl $name {
            fn backend(
                &self,
                _tag_length: Option<usize>,
                _nonce_length: Option<usize>,
            ) -> ::pyo3::PyResult<$crate::aead::template::Backend> {
                Ok(match self {
                    $(Self::$variant => $crate::aead::template::Backend::of::<$backend>()),+
                })
            }
        }
    };
    ($(#[$meta:meta])* $name:ident, $python_name:literal, $key:ident, $key_name:literal,
        $python_module:literal options($tag:ident = $default:literal) {
        $($(#[$vmeta:meta])* $variant:ident),+ $(,)?
    }) => {
        $crate::aead::template::aead_family!(@common $(#[$meta])* $name, $python_name, $key, $key_name,
            $python_module, [$($(#[$vmeta])* $variant),+], $tag = $default);
    };
    (@common $(#[$meta:meta])* $name:ident, $python_name:literal, $key:ident, $key_name:literal,
        $python_module:literal, [$($(#[$vmeta:meta])* $variant:ident),+] $(, $tag:ident = $default:literal)?) => {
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
            $($(#[$vmeta])* $variant),+
        }

        #[::pyo3::pymethods]
        impl $name {
            /// Generate a key from the operating system CSPRNG.
            #[pyo3(signature = ($(*, $tag = $default)?))]
            fn generate(&self, $(#[pyo3(from_py_with = $crate::int::$tag)] $tag: usize)?) -> ::pyo3::PyResult<$key> {
                let tag_length: Option<usize> = None $(.or(Some($tag)))?;
                let size = self.backend(tag_length, None)?.key_size;
                let mut key = ::zeroize::Zeroizing::new(vec![0; size]);
                ::getrandom::fill(&mut key).map_err(|error| {
                    ::pyo3::exceptions::PyOSError::new_err(error.to_string())
                })?;
                Ok($key { algorithm: *self, tag_length, key })
            }

            /// Load key material directly from a Rust-owned secret.
            #[pyo3(name = "from_secret", signature = (key, / $(, *, $tag = $default)?))]
            fn load_secret(&self, key: &$crate::secret::SecretBytes, $(#[pyo3(from_py_with = $crate::int::$tag)] $tag: usize)?) -> ::pyo3::PyResult<$key> {
                self.from_bytes(&key.0 $(, $tag)?)
            }

            /// Load a raw key.
            #[pyo3(signature = (key, / $(, *, $tag = $default)?))]
            #[allow(clippy::wrong_self_convention, reason = "selector variants build keys")]
            fn from_bytes(&self, key: &[u8], $(#[pyo3(from_py_with = $crate::int::$tag)] $tag: usize)?) -> ::pyo3::PyResult<$key> {
                let tag_length: Option<usize> = None $(.or(Some($tag)))?;
                let size = self.backend(tag_length, None)?.key_size;
                if key.len() != size {
                    return Err($crate::aead::template::length_error("key", size));
                }
                let key = ::zeroize::Zeroizing::new(key.to_vec());
                Ok($key { algorithm: *self, tag_length, key })
            }

            /// Encrypt and return the ciphertext with its tag.
            #[pyo3(signature = (key, nonce, plaintext, /, *, associated_data = crate::data::Data::EMPTY $(, $tag = $default)?))]
            fn encrypt<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                key: &::pyo3::Bound<'_, ::pyo3::PyAny>,
                nonce: &[u8],
                plaintext: crate::data::Data<'_>,
                associated_data: crate::data::Data<'_>,
                $(#[pyo3(from_py_with = $crate::int::$tag)] $tag: usize)?
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                let key = $crate::secret::key_material(key)?;
                let tag_length: Option<usize> = None $(.or(Some($tag)))?;
                let backend = self.backend(tag_length, Some(nonce.len()))?;
                let output = py.detach(|| (backend.encrypt)(key, nonce, &plaintext, &associated_data))?;
                Ok(::pyo3::types::PyBytes::new(py, &output))
            }

            /// Decrypt a ciphertext with its tag, raising InvalidTag if it does not verify.
            #[pyo3(signature = (key, nonce, ciphertext, /, *, associated_data = crate::data::Data::EMPTY $(, $tag = $default)?))]
            fn decrypt<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                key: &::pyo3::Bound<'_, ::pyo3::PyAny>,
                nonce: &[u8],
                ciphertext: crate::data::Data<'_>,
                associated_data: crate::data::Data<'_>,
                $(#[pyo3(from_py_with = $crate::int::$tag)] $tag: usize)?
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                let key = $crate::secret::key_material(key)?;
                let tag_length: Option<usize> = None $(.or(Some($tag)))?;
                let backend = self.backend(tag_length, Some(nonce.len()))?;
                let output = py.detach(|| (backend.decrypt)(key, nonce, &ciphertext, &associated_data))?;
                Ok(::pyo3::types::PyBytes::new(py, &output))
            }

            /// Encrypt and return the ciphertext and the tag separately.
            #[pyo3(signature = (key, nonce, plaintext, /, *, associated_data = crate::data::Data::EMPTY $(, $tag = $default)?))]
            fn encrypt_detached<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                key: &::pyo3::Bound<'_, ::pyo3::PyAny>,
                nonce: &[u8],
                plaintext: crate::data::Data<'_>,
                associated_data: crate::data::Data<'_>,
                $(#[pyo3(from_py_with = $crate::int::$tag)] $tag: usize)?
            ) -> ::pyo3::PyResult<(
                ::pyo3::Bound<'py, ::pyo3::types::PyBytes>,
                ::pyo3::Bound<'py, ::pyo3::types::PyBytes>,
            )> {
                let key = $crate::secret::key_material(key)?;
                let tag_length: Option<usize> = None $(.or(Some($tag)))?;
                let backend = self.backend(tag_length, Some(nonce.len()))?;
                let (output, tag) =
                    py.detach(|| (backend.encrypt_detached)(key, nonce, &plaintext, &associated_data))?;
                Ok((::pyo3::types::PyBytes::new(py, &output), ::pyo3::types::PyBytes::new(py, &tag)))
            }

            /// Decrypt a ciphertext with a separate tag, raising InvalidTag if it does not verify.
            #[pyo3(signature = (key, nonce, ciphertext, tag, /, *, associated_data = crate::data::Data::EMPTY))]
            fn decrypt_detached<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                key: &::pyo3::Bound<'_, ::pyo3::PyAny>,
                nonce: &[u8],
                ciphertext: crate::data::Data<'_>,
                tag: &[u8],
                associated_data: crate::data::Data<'_>,
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                let key = $crate::secret::key_material(key)?;
                let tag_length: Option<usize> = None $(.or(Some({ let $tag = tag.len(); $tag })))?;
                let backend = self.backend(tag_length, Some(nonce.len()))?;
                let output =
                    py.detach(|| (backend.decrypt_detached)(key, nonce, &ciphertext, tag, &associated_data))?;
                Ok(::pyo3::types::PyBytes::new(py, &output))
            }
        }

        /// A key bound to one algorithm, held in `zeroize::Zeroizing`.
        #[::pyo3::pyclass(name = $key_name, module = $python_module, frozen)]
        pub(super) struct $key {
            algorithm: $name,
            tag_length: Option<usize>,
            key: ::zeroize::Zeroizing<Vec<u8>>,
        }

        #[::pyo3::pymethods]
        impl $key {
            /// The algorithm this key belongs to.
            #[getter]
            fn algorithm(&self) -> $name {
                self.algorithm
            }

            $(
            /// The tag length in bytes.
            #[getter]
            fn $tag(&self) -> Option<usize> {
                self.tag_length
            }
            )?

            /// Return the raw key bytes.
            fn to_bytes<'py>(
                &self,
                py: ::pyo3::Python<'py>,
            ) -> ::pyo3::Bound<'py, ::pyo3::types::PyBytes> {
                ::pyo3::types::PyBytes::new(py, &self.key)
            }

            /// Encrypt and return the ciphertext with its tag.
            #[pyo3(signature = (nonce, plaintext, /, *, associated_data = crate::data::Data::EMPTY))]
            fn encrypt<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                nonce: &[u8],
                plaintext: crate::data::Data<'_>,
                associated_data: crate::data::Data<'_>,
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                let backend = self.algorithm.backend(self.tag_length, Some(nonce.len()))?;
                let output =
                    py.detach(|| (backend.encrypt)(&self.key, nonce, &plaintext, &associated_data))?;
                Ok(::pyo3::types::PyBytes::new(py, &output))
            }

            /// Decrypt a ciphertext with its tag, raising InvalidTag if it does not verify.
            #[pyo3(signature = (nonce, ciphertext, /, *, associated_data = crate::data::Data::EMPTY))]
            fn decrypt<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                nonce: &[u8],
                ciphertext: crate::data::Data<'_>,
                associated_data: crate::data::Data<'_>,
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                let backend = self.algorithm.backend(self.tag_length, Some(nonce.len()))?;
                let output =
                    py.detach(|| (backend.decrypt)(&self.key, nonce, &ciphertext, &associated_data))?;
                Ok(::pyo3::types::PyBytes::new(py, &output))
            }

            /// Encrypt and return the ciphertext and the tag separately.
            #[pyo3(signature = (nonce, plaintext, /, *, associated_data = crate::data::Data::EMPTY))]
            fn encrypt_detached<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                nonce: &[u8],
                plaintext: crate::data::Data<'_>,
                associated_data: crate::data::Data<'_>,
            ) -> ::pyo3::PyResult<(
                ::pyo3::Bound<'py, ::pyo3::types::PyBytes>,
                ::pyo3::Bound<'py, ::pyo3::types::PyBytes>,
            )> {
                let backend = self.algorithm.backend(self.tag_length, Some(nonce.len()))?;
                let (output, tag) = py.detach(|| {
                    (backend.encrypt_detached)(&self.key, nonce, &plaintext, &associated_data)
                })?;
                Ok((::pyo3::types::PyBytes::new(py, &output), ::pyo3::types::PyBytes::new(py, &tag)))
            }

            /// Decrypt a ciphertext with a separate tag, raising InvalidTag if it does not verify.
            #[pyo3(signature = (nonce, ciphertext, tag, /, *, associated_data = crate::data::Data::EMPTY))]
            fn decrypt_detached<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                nonce: &[u8],
                ciphertext: crate::data::Data<'_>,
                tag: &[u8],
                associated_data: crate::data::Data<'_>,
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                if self.tag_length.is_some_and(|expected| expected != tag.len()) {
                    return Err($crate::errors::InvalidTag::new_err("invalid authentication tag length"));
                }
                let backend = self.algorithm.backend(self.tag_length, Some(nonce.len()))?;
                let output = py.detach(|| {
                    (backend.decrypt_detached)(&self.key, nonce, &ciphertext, tag, &associated_data)
                })?;
                Ok(::pyo3::types::PyBytes::new(py, &output))
            }

            /// Start a STREAM encryptor with the given nonce prefix.
            #[pyo3(signature = (nonce, /, *, counter = "be32"))]
            fn encryptor(
                &self,
                nonce: &[u8],
                counter: &str,
            ) -> ::pyo3::PyResult<$crate::aead::stream::StreamEncryptor> {
                let length = nonce.len() + if counter == "le31" { 4 } else { 5 };
                let backend = self.algorithm.backend(self.tag_length, Some(length))?;
                (backend.stream)(&self.key, nonce, counter, false)
                    .map($crate::aead::stream::StreamEncryptor::new)
            }

            /// Start a STREAM decryptor with the given nonce prefix.
            #[pyo3(signature = (nonce, /, *, counter = "be32"))]
            fn decryptor(
                &self,
                nonce: &[u8],
                counter: &str,
            ) -> ::pyo3::PyResult<$crate::aead::stream::StreamDecryptor> {
                let length = nonce.len() + if counter == "le31" { 4 } else { 5 };
                let backend = self.algorithm.backend(self.tag_length, Some(length))?;
                (backend.stream)(&self.key, nonce, counter, true)
                    .map($crate::aead::stream::StreamDecryptor::new)
            }

            fn __eq__(&self, other: &Self) -> bool {
                use ::subtle::ConstantTimeEq;

                self.algorithm == other.algorithm
                    && self.tag_length == other.tag_length
                    && self.key.as_slice().ct_eq(other.key.as_slice()).into()
            }

            fn __repr__(&self, py: ::pyo3::Python<'_>) -> ::pyo3::PyResult<String> {
                let algorithm = ::pyo3::Py::new(py, self.algorithm)?;
                Ok(format!(concat!("<", $key_name, " {}>"), ::pyo3::prelude::PyAnyMethods::repr(algorithm.bind(py).as_any())?))
            }

            fn __reduce__(&self) -> ::pyo3::PyResult<()> {
                Err(::pyo3::exceptions::PyTypeError::new_err(concat!("cannot pickle ", $key_name)))
            }

            fn __copy__(&self) -> ::pyo3::PyResult<()> {
                Err(::pyo3::exceptions::PyTypeError::new_err(concat!("cannot copy ", $key_name)))
            }

            fn __deepcopy__(&self, _memo: &::pyo3::Bound<'_, ::pyo3::PyAny>) -> ::pyo3::PyResult<()> {
                Err(::pyo3::exceptions::PyTypeError::new_err(concat!("cannot copy ", $key_name)))
            }
        }
    };
}

pub(super) use aead_family;
