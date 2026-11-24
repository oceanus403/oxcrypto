use std::fmt::Display;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

pub(super) fn length(length: u128, min: usize, max: u64) -> PyResult<usize> {
    Some(length)
        .filter(|&length| length >= min as u128 && length <= u128::from(max))
        .map(|length| length as usize)
        .ok_or_else(|| PyValueError::new_err(format!("length must be between {min} and {max}")))
}

pub(super) fn derive<'py, E: Display>(
    py: Python<'py>,
    length: usize,
    derive: impl FnOnce(&mut [u8]) -> Result<(), E> + Send,
) -> PyResult<Bound<'py, PyBytes>> {
    PyBytes::new_with(py, length, |output| {
        py.detach(|| derive(output).map_err(|error| PyValueError::new_err(error.to_string())))
    })
}

/// Selector over hash functions for a KDF exposing
/// `derive_key_into::<D>(secret, info, output)`.
macro_rules! digest_kdf {
    ($(#[$meta:meta])* $name:ident, $python_name:literal, $python_module:literal,
        $kdf:ident, $info:ident {
        $($variant:ident => $backend:ty),+ $(,)?
    }) => {
        $(#[$meta])*
        #[::pyo3::pyclass(
            name = $python_name,
            module = $python_module,
            frozen,
            eq,
            rename_all = "SCREAMING_SNAKE_CASE"
        )]
        #[derive(PartialEq)]
        pub(super) enum $name {
            $($variant),+
        }

        #[::pyo3::pymethods]
        impl $name {
            /// Derive `length` bytes of keying material from `secret`.
            #[pyo3(signature = (secret, /, *, $info = b"" as &[u8], length))]
            fn derive<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                secret: &[u8],
                $info: &[u8],
                #[pyo3(from_py_with = $crate::int::extract)] length: u128,
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                use ::digest::OutputSizeUser;
                match self {
                    $(Self::$variant => {
                        // Both standards require 1 <= length < hash_len * (2^32 - 1).
                        let max = <$backend>::output_size() as u64 * u64::from(u32::MAX) - 1;
                        let length = super::support::length(length, 1, max)?;
                        super::support::derive(py, length, |output| {
                            ::$kdf::derive_key_into::<$backend>(secret, $info, output)
                        })
                    }),+
                }
            }
        }
    };
}

pub(super) use digest_kdf;
