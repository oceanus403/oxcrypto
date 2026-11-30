use std::fmt::Display;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

pub(super) fn value_error(error: impl Display) -> PyErr {
    PyValueError::new_err(error.to_string())
}

pub(super) fn encode<'py, E: Display>(
    data: &Bound<'py, PyBytes>,
    length: usize,
    encode: impl FnOnce(&[u8], &mut [u8]) -> Result<(), E> + Send,
) -> PyResult<Bound<'py, PyBytes>> {
    let input = data.as_bytes();
    let py = data.py();
    PyBytes::new_with(py, length, |output| {
        py.detach(|| encode(input, output).map_err(value_error))
    })
}

pub(super) fn decode<'py, E: Display>(
    data: &Bound<'py, PyBytes>,
    decode: impl for<'a> FnOnce(&[u8], &'a mut [u8]) -> Result<&'a [u8], E> + Send,
) -> PyResult<Bound<'py, PyBytes>> {
    let input = data.as_bytes();
    // Decoded output is never longer than its encoding.
    let mut buffer = Zeroizing::new(vec![0; input.len()]);
    let output = data
        .py()
        .detach(|| decode(input, &mut buffer).map_err(value_error))?;
    Ok(PyBytes::new(data.py(), output))
}

macro_rules! rfc4648_encoding {
    ($(#[$meta:meta])* $name:ident, $python_name:literal, $python_module:literal, $encoding:path {
        $($(#[$variant_meta:meta])* $variant:ident => $backend:ty),+ $(,)?
    }) => {
        $(#[$meta])*
        #[::pyo3::pyclass(
            name = $python_name,
            module = $python_module,
            frozen,
            eq, hash,
            rename_all = "SCREAMING_SNAKE_CASE"
        )]
        #[derive(PartialEq, Eq, Hash)]
        pub(super) enum $name {
            $($(#[$variant_meta])* $variant),+
        }

        #[::pyo3::pymethods]
        impl $name {
            /// Encode bytes and return the ASCII encoding as bytes.
            #[pyo3(signature = (data, /))]
            fn encode<'py>(
                &self,
                data: &::pyo3::Bound<'py, ::pyo3::types::PyBytes>,
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                use ::pyo3::types::PyBytesMethods;
                use $encoding as _;

                match self {
                    $(Self::$variant => $crate::encoding::template::encode(
                        data,
                        <$backend>::encoded_len(data.as_bytes()),
                        |src, dst| <$backend>::encode(src, dst).map(drop),
                    )),+
                }
            }

            /// Decode an ASCII encoding in constant time; invalid input raises `ValueError`.
            #[pyo3(signature = (data, /))]
            fn decode<'py>(
                &self,
                data: &::pyo3::Bound<'py, ::pyo3::types::PyBytes>,
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                use $encoding as _;

                match self {
                    $(Self::$variant => $crate::encoding::template::decode(
                        data,
                        |src, dst| <$backend>::decode(src, dst),
                    )),+
                }
            }
        }
    };
}

pub(super) use rfc4648_encoding;
