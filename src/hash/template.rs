use digest::Digest;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

pub(super) fn digest_chunks<'py, D: Digest, B: AsRef<[u8]>>(
    py: Python<'py>,
    chunks: impl IntoIterator<Item = PyResult<B>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let mut hasher = D::new();
    for chunk in chunks {
        hasher.update(chunk?);
    }
    Ok(PyBytes::new(py, &hasher.finalize()))
}

macro_rules! fixed_digest {
    ($(#[$meta:meta])* $name:ident, $python_name:literal, $python_module:literal {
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
            /// Hash one bytes value and return the digest bytes.
            #[pyo3(signature = (data, /))]
            fn digest<'py>(
                &self,
                data: &::pyo3::Bound<'py, ::pyo3::types::PyBytes>,
            ) -> ::pyo3::Bound<'py, ::pyo3::types::PyBytes> {
                use ::pyo3::types::{PyBytes, PyBytesMethods};

                match self {
                    $(Self::$variant => {
                        let output = <$backend as ::digest::Digest>::digest(data.as_bytes());
                        PyBytes::new(data.py(), &output)
                    }),+
                }
            }

            /// Hash an iterable of bytes chunks in order and return the digest bytes.
            #[pyo3(signature = (chunks, /))]
            fn digest_chunks<'py>(
                &self,
                chunks: &::pyo3::Bound<'py, ::pyo3::PyAny>,
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                use ::pyo3::types::{PyAnyMethods, PyBytes};

                let bytes = chunks.try_iter()?.map(|chunk| Ok(chunk?.cast_into::<PyBytes>()?));
                match self {
                    $(Self::$variant => {
                        $crate::hash::template::digest_chunks::<$backend, _>(chunks.py(), bytes)
                    }),+
                }
            }
        }
    };
}

pub(super) use fixed_digest;
