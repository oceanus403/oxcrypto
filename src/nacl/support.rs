use pyo3::exceptions::{PyOSError, PyValueError};
use pyo3::prelude::*;
use zeroize::Zeroizing;

use crate::errors::InvalidTag;

pub(super) const KEY_SIZE: usize = 32;

pub(super) fn array<const N: usize>(data: &[u8], what: &str) -> PyResult<[u8; N]> {
    data.try_into()
        .map_err(|_| PyValueError::new_err(format!("{what} must be {N} bytes")))
}

pub(super) fn secret_key(data: &[u8]) -> PyResult<Zeroizing<[u8; KEY_SIZE]>> {
    array(data, "private key").map(Zeroizing::new)
}

pub(super) fn random_key() -> PyResult<Zeroizing<[u8; KEY_SIZE]>> {
    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    getrandom::fill(key.as_mut()).map_err(|error| PyOSError::new_err(error.to_string()))?;
    Ok(key)
}

pub(super) fn aead_error<E>(_: E, encrypt: bool) -> PyErr {
    if encrypt {
        PyValueError::new_err("plaintext is too long")
    } else {
        InvalidTag::new_err("decryption failed")
    }
}

/// Defines the `PrivateKey` and `PublicKey` classes for a family of raw X25519 keys.
macro_rules! x25519_keys {
    ($module:literal, $private:literal, $public:literal, $derive:path) => {
        #[pyo3::pyclass(name = $private, module = $module, frozen, eq)]
        pub(super) struct PrivateKey {
            secret: zeroize::Zeroizing<[u8; $crate::nacl::support::KEY_SIZE]>,
            public: [u8; $crate::nacl::support::KEY_SIZE],
        }

        impl PartialEq for PrivateKey {
            /// Compare in constant time.
            fn eq(&self, other: &Self) -> bool {
                subtle::ConstantTimeEq::ct_eq(self.secret.as_slice(), other.secret.as_slice())
                    .into()
            }
        }

        impl PrivateKey {
            fn new(secret: zeroize::Zeroizing<[u8; $crate::nacl::support::KEY_SIZE]>) -> Self {
                let public = $derive(&secret);
                Self { secret, public }
            }
        }

        #[pyo3::pymethods]
        impl PrivateKey {
            /// Return the matching public key.
            fn public_key(&self) -> PublicKey {
                PublicKey(self.public)
            }

            /// Return the raw 32-byte private key.
            fn to_bytes<'py>(
                &self,
                py: pyo3::Python<'py>,
            ) -> pyo3::Bound<'py, pyo3::types::PyBytes> {
                pyo3::types::PyBytes::new(py, self.secret.as_ref())
            }
        }

        #[pyo3::pyclass(name = $public, module = $module, frozen, eq)]
        #[derive(PartialEq)]
        pub(super) struct PublicKey([u8; $crate::nacl::support::KEY_SIZE]);

        #[pyo3::pymethods]
        impl PublicKey {
            /// Return the raw 32-byte public key.
            fn to_bytes<'py>(
                &self,
                py: pyo3::Python<'py>,
            ) -> pyo3::Bound<'py, pyo3::types::PyBytes> {
                pyo3::types::PyBytes::new(py, &self.0)
            }

            fn __hash__(&self) -> u64 {
                $crate::signature::template::key_hash(&self.0)
            }
        }
    };
}

pub(super) use x25519_keys;
