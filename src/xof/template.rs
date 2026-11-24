use digest::{ExtendableOutput, Update, XofReader};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

pub(super) fn digest_xof<'py, D: Update + ExtendableOutput, B: AsRef<[u8]>>(
    py: Python<'py>,
    mut hasher: D,
    chunks: impl IntoIterator<Item = PyResult<B>>,
    length: usize,
) -> PyResult<Bound<'py, PyBytes>> {
    for chunk in chunks {
        hasher.update(chunk?.as_ref());
    }
    let mut reader = hasher.finalize_xof();
    PyBytes::new_with(py, length, |output| {
        reader.read(output);
        Ok(())
    })
}

macro_rules! extendable_output {
    ($(#[$meta:meta])* $name:ident, $python_name:literal, $python_module:literal
        $(options($($arg:ident : $arg_type:ty = $default:expr),+))? {
        $($variant:ident => $backend:expr),+ $(,)?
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
            /// Hash one bytes value and return length bytes of output.
            #[pyo3(signature = (data, /, length $(, *, $($arg = $default),+)?))]
            fn digest<'py>(
                &self,
                data: &::pyo3::Bound<'py, ::pyo3::types::PyBytes>,
                length: isize,
                $($($arg: $arg_type,)+)?
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                use ::pyo3::types::PyBytesMethods;

                self.digest_input(data.py(), ::std::iter::once(Ok(data.as_bytes())), length $(, $($arg),+)?)
            }

            /// Hash an iterable of bytes chunks in order and return length bytes of output.
            #[pyo3(signature = (chunks, /, length $(, *, $($arg = $default),+)?))]
            fn digest_chunks<'py>(
                &self,
                chunks: &::pyo3::Bound<'py, ::pyo3::PyAny>,
                length: isize,
                $($($arg: $arg_type,)+)?
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                use ::pyo3::types::{PyAnyMethods, PyBytes};

                let bytes = chunks
                    .try_iter()?
                    .map(|chunk| Ok(chunk?.cast_into::<PyBytes>()?));
                self.digest_input(chunks.py(), bytes, length $(, $($arg),+)?)
            }
        }

        impl $name {
            fn digest_input<'py, B: AsRef<[u8]>>(
                &self,
                py: ::pyo3::Python<'py>,
                chunks: impl IntoIterator<Item = ::pyo3::PyResult<B>>,
                length: isize,
                $($($arg: $arg_type,)+)?
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                let length = usize::try_from(length).map_err(|_| {
                    ::pyo3::exceptions::PyValueError::new_err("length must be non-negative")
                })?;
                match self {
                    $(Self::$variant => {
                        $crate::xof::template::digest_xof(py, $backend, chunks, length)
                    }),+
                }
            }
        }
    };
}

pub(super) use extendable_output;
