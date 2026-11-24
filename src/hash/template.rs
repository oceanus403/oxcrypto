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

pub(super) struct CollisionOutput {
    pub digest: Vec<u8>,
    pub status: &'static str,
}

pub(super) trait CollisionAware: ::digest::Digest {
    fn try_oneshot(data: &[u8]) -> CollisionOutput;
    fn try_finish(self) -> CollisionOutput;
}

macro_rules! fixed_digest_checked {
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

            /// Hash one bytes value and report whether a collision was detected.
            #[pyo3(signature = (data, /))]
            fn try_digest(&self, data: &::pyo3::Bound<'_, ::pyo3::types::PyBytes>) -> $crate::hash::template::CollisionResult {
                use ::pyo3::types::PyBytesMethods;

                match self {
                    $(Self::$variant => {
                        $crate::hash::template::CollisionResult::from_output(<$backend as $crate::hash::template::CollisionAware>::try_oneshot(data.as_bytes()))
                    }),+
                }
            }

            /// Hash an iterable of bytes chunks in order and report whether a collision was detected.
            #[pyo3(signature = (chunks, /))]
            fn try_digest_chunks(
                &self,
                chunks: &::pyo3::Bound<'_, ::pyo3::PyAny>,
            ) -> ::pyo3::PyResult<$crate::hash::template::CollisionResult> {
                use ::digest::Digest;
                use ::pyo3::types::{PyAnyMethods, PyBytes};

                match self {
                    $(Self::$variant => {
                        let mut hasher = <$backend as Digest>::new();
                        for chunk in chunks.try_iter()? {
                            let chunk = chunk?.cast_into::<PyBytes>()?;
                            hasher.update(::pyo3::types::PyBytesMethods::as_bytes(&chunk));
                        }
                        Ok($crate::hash::template::CollisionResult::from_output(<$backend as $crate::hash::template::CollisionAware>::try_finish(hasher)))
                    }),+
                }
            }
        }
    };
}

/// Outcome of a collision-checked digest.
#[::pyo3::pyclass(
    name = "CollisionResult",
    module = "oxcrypto.hash.sha1_checked",
    frozen
)]
pub(super) struct CollisionResult {
    digest: Vec<u8>,
    status: &'static str,
}

impl CollisionResult {
    pub(super) fn from_output(output: CollisionOutput) -> Self {
        Self {
            digest: output.digest,
            status: output.status,
        }
    }
}

#[::pyo3::pymethods]
impl CollisionResult {
    /// Digest bytes. On a detected collision this is the mitigated hash by default.
    #[getter]
    fn digest<'py>(&self, py: ::pyo3::Python<'py>) -> ::pyo3::Bound<'py, ::pyo3::types::PyBytes> {
        ::pyo3::types::PyBytes::new(py, &self.digest)
    }

    /// Collision status: `ok`, `mitigated`, or `collision`.
    #[getter]
    fn status(&self) -> &'static str {
        self.status
    }

    /// Whether a collision was detected.
    #[getter]
    fn has_collision(&self) -> bool {
        self.status != "ok"
    }
}

pub(super) use fixed_digest_checked;
