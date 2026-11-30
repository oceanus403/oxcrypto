use std::sync::{Mutex, MutexGuard};

use digest::Digest;
use digest::block_api::{Buffer, BufferKindUser, TruncSide, VariableOutputCore};
use digest::const_oid::{AssociatedOid, ObjectIdentifier};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyAnyMethods, PyBytes};

use crate::data::Data;

/// Type-erased incremental hash state.
pub(super) trait HashState: Send + Sync {
    fn update(&mut self, data: &[u8]);
    /// Write the digest of the data so far into `out`, leaving the state usable.
    fn finish(&self, out: &mut [u8]);
    fn fork(&self) -> Box<dyn HashState>;
}

impl<D: Digest + Clone + Send + Sync + 'static> HashState for D {
    fn update(&mut self, data: &[u8]) {
        Digest::update(self, data);
    }

    fn finish(&self, out: &mut [u8]) {
        out.copy_from_slice(&self.clone().finalize());
    }

    fn fork(&self) -> Box<dyn HashState> {
        Box::new(self.clone())
    }
}

/// A fresh hash state with the metadata reported by `Hasher`.
pub(super) struct HashSpec {
    pub state: Box<dyn HashState>,
    pub digest_size: usize,
    pub block_size: usize,
    pub oid: Option<ObjectIdentifier>,
}

impl HashSpec {
    pub(super) fn of<
        D: Digest + Clone + digest::block_api::BlockSizeUser + Send + Sync + 'static,
    >() -> Self {
        Self {
            state: Box::new(D::new()),
            digest_size: <D as Digest>::output_size(),
            block_size: D::block_size(),
            oid: None,
        }
    }

    pub(super) fn with_oid<
        D: Digest + Clone + digest::block_api::BlockSizeUser + AssociatedOid + Send + Sync + 'static,
    >() -> Self {
        Self {
            oid: Some(D::OID),
            ..Self::of::<D>()
        }
    }

    pub(super) fn from_state(
        state: impl HashState + 'static,
        digest_size: usize,
        block_size: usize,
    ) -> Self {
        Self {
            state: Box::new(state),
            digest_size,
            block_size,
            oid: None,
        }
    }

    /// Hash `data` with a fresh state.
    pub(super) fn digest<'py>(
        mut self,
        py: Python<'py>,
        data: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        PyBytes::new_with(py, self.digest_size, |out| {
            py.detach(|| {
                self.state.update(data);
                self.state.finish(out);
            });
            Ok(())
        })
    }

    /// Hash each item of `chunks` in order with a fresh state.
    pub(super) fn digest_chunks<'py>(
        mut self,
        chunks: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let py = chunks.py();
        for chunk in chunks.try_iter()? {
            let chunk = chunk?;
            let data: Data<'_> = chunk.extract()?;
            py.detach(|| self.state.update(&data));
        }
        self.digest(py, b"")
    }
}

/// A block-level variable-output core with an output size chosen at runtime.
#[derive(Clone)]
pub(super) struct RtVariable<C: VariableOutputCore> {
    pub core: C,
    pub buffer: Buffer<C>,
    pub size: usize,
}

impl<C: VariableOutputCore + Clone + Send + Sync + 'static> RtVariable<C>
where
    Buffer<C>: Clone + Send + Sync,
{
    pub(super) fn spec(core: C, size: usize) -> HashSpec {
        let state = Self {
            core,
            buffer: Default::default(),
            size,
        };
        HashSpec::from_state(state, size, C::block_size())
    }
}

impl<C: VariableOutputCore + Clone + Send + Sync + 'static> HashState for RtVariable<C>
where
    Buffer<C>: Clone + Send + Sync,
    C: BufferKindUser,
{
    fn update(&mut self, data: &[u8]) {
        let Self { core, buffer, .. } = self;
        buffer.digest_blocks(data, |blocks| core.update_blocks(blocks));
    }

    fn finish(&self, out: &mut [u8]) {
        let Self {
            mut core,
            mut buffer,
            size,
        } = self.clone();
        let mut full = digest::Output::<C>::default();
        core.finalize_variable_core(&mut buffer, &mut full);
        // Same truncation as digest's compile-time `CtOutWrapper`.
        match C::TRUNC_SIDE {
            TruncSide::Left => out.copy_from_slice(&full[..size]),
            TruncSide::Right => out.copy_from_slice(&full[full.len() - size..]),
        }
    }

    fn fork(&self) -> Box<dyn HashState> {
        Box::new(self.clone())
    }
}

/// Reject `digest_size` for a fixed-size variant and return its size.
pub(super) fn fixed_size(digest_size: Option<isize>, size: usize) -> PyResult<usize> {
    match digest_size {
        None => Ok(size),
        Some(_) => Err(PyValueError::new_err(
            "digest_size is only accepted by variable-length variants",
        )),
    }
}

/// Validate a caller-selected `digest_size` in `1..=max`.
pub(super) fn variable_size(
    digest_size: Option<isize>,
    default: usize,
    max: usize,
) -> PyResult<usize> {
    match digest_size {
        None => Ok(default),
        Some(size) => usize::try_from(size)
            .ok()
            .filter(|size| (1..=max).contains(size))
            .ok_or_else(|| {
                PyValueError::new_err(format!("digest_size must be between 1 and {max}"))
            }),
    }
}

/// Variant name of a hash selector, for example `SHA256`.
pub(super) fn selector_name(selector: &Bound<'_, PyAny>) -> PyResult<String> {
    let repr = selector.repr()?.to_string();
    Ok(match repr.rsplit_once('.') {
        Some((_, name)) => name.to_owned(),
        None => repr,
    })
}

/// Incremental hash object returned by `<SELECTOR>.new()`.
#[pyclass(name = "Hasher", module = "oxcrypto.hash", frozen)]
pub(super) struct Hasher {
    state: Mutex<Box<dyn HashState>>,
    initial: Box<dyn HashState>,
    name: String,
    digest_size: usize,
    block_size: usize,
    oid: Option<ObjectIdentifier>,
}

impl Hasher {
    pub(super) fn new(selector: &Bound<'_, PyAny>, spec: HashSpec) -> PyResult<Self> {
        Ok(Self {
            initial: spec.state.fork(),
            state: Mutex::new(spec.state),
            name: selector_name(selector)?,
            digest_size: spec.digest_size,
            block_size: spec.block_size,
            oid: spec.oid,
        })
    }

    fn lock(&self) -> MutexGuard<'_, Box<dyn HashState>> {
        self.state.lock().expect("hasher state poisoned")
    }
}

#[pymethods]
impl Hasher {
    /// Feed bytes into the hash state.
    #[pyo3(signature = (data, /))]
    fn update(&self, py: Python<'_>, data: Data<'_>) {
        py.detach(|| self.lock().update(&data));
    }

    /// Return an independent copy of the current state.
    fn copy(&self) -> Self {
        Self {
            state: Mutex::new(self.lock().fork()),
            initial: self.initial.fork(),
            name: self.name.clone(),
            digest_size: self.digest_size,
            block_size: self.block_size,
            oid: self.oid,
        }
    }

    /// Return the digest of the data so far without changing the state.
    fn digest<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        PyBytes::new_with(py, self.digest_size, |out| {
            py.detach(|| self.lock().finish(out));
            Ok(())
        })
    }

    /// Restore the state created by `new()`, keeping its parameters.
    fn reset(&self) {
        *self.lock() = self.initial.fork();
    }

    /// Selector variant name, for example `SHA256`.
    #[getter]
    fn name(&self) -> &str {
        &self.name
    }

    /// Digest length in bytes.
    #[getter]
    fn digest_size(&self) -> usize {
        self.digest_size
    }

    /// Internal block length in bytes.
    #[getter]
    fn block_size(&self) -> usize {
        self.block_size
    }

    /// Dotted algorithm OID where the upstream crate defines one.
    #[getter]
    fn oid(&self) -> Option<String> {
        self.oid.map(|oid| oid.to_string())
    }
}

macro_rules! fixed_digest {
    ($(#[$meta:meta])* $name:ident, $python_name:literal, $python_module:literal
        $(options($($(#[$arg_meta:meta])* $arg:ident : $arg_type:ty = $default:expr),+))? {
        $($variant:ident => $backend:expr),+ $(,)?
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
        pub(crate) enum $name {
            $($variant),+
        }

        #[::pyo3::pymethods]
        impl $name {
            /// Hash one bytes value and return the digest bytes.
            #[pyo3(signature = (data, / $(, *, $($arg = $default),+)?))]
            fn digest<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                data: $crate::data::Data<'_>,
                $($($(#[$arg_meta])* $arg: $arg_type,)+)?
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                self.spec($($($arg),+)?)?.digest(py, &data)
            }

            /// Hash an iterable of bytes chunks in order and return the digest bytes.
            #[pyo3(signature = (chunks, / $(, *, $($arg = $default),+)?))]
            fn digest_chunks<'py>(
                &self,
                chunks: &::pyo3::Bound<'py, ::pyo3::PyAny>,
                $($($(#[$arg_meta])* $arg: $arg_type,)+)?
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                self.spec($($($arg),+)?)?.digest_chunks(chunks)
            }

            /// Return an incremental hasher.
            #[allow(clippy::new_ret_no_self)]
            #[pyo3(signature = ($(*, $($arg = $default),+)?))]
            fn new(
                slf: &::pyo3::Bound<'_, Self>,
                $($($(#[$arg_meta])* $arg: $arg_type,)+)?
            ) -> ::pyo3::PyResult<$crate::hash::template::Hasher> {
                $crate::hash::template::Hasher::new(slf.as_any(), slf.get().spec($($($arg),+)?)?)
            }

            /// Selector variant name, for example `SHA256`.
            #[getter]
            fn name(slf: &::pyo3::Bound<'_, Self>) -> ::pyo3::PyResult<String> {
                $crate::hash::template::selector_name(slf.as_any())
            }

            /// Default digest length in bytes.
            #[getter]
            fn digest_size(&self) -> ::pyo3::PyResult<usize> {
                Ok(self.spec($($($default),+)?)?.digest_size)
            }

            /// Internal block length in bytes.
            #[getter]
            fn block_size(&self) -> ::pyo3::PyResult<usize> {
                Ok(self.spec($($($default),+)?)?.block_size)
            }
        }

        impl $name {
            #[allow(unused_imports)]
            fn spec(&self $($(, $arg: $arg_type)+)?) -> ::pyo3::PyResult<$crate::hash::template::HashSpec> {
                use $crate::hash::template::HashSpec;

                Ok(match self {
                    $(Self::$variant => $backend),+
                })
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
            eq, hash,
            rename_all = "SCREAMING_SNAKE_CASE"
        )]
        #[derive(PartialEq, Eq, Hash)]
        pub(super) enum $name {
            $($variant),+
        }

        #[::pyo3::pymethods]
        impl $name {
            /// Hash one bytes value and return the digest bytes.
            #[pyo3(signature = (data, /))]
            fn digest<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                data: $crate::data::Data<'_>,
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                self.spec().digest(py, &data)
            }

            /// Hash an iterable of bytes chunks in order and return the digest bytes.
            #[pyo3(signature = (chunks, /))]
            fn digest_chunks<'py>(
                &self,
                chunks: &::pyo3::Bound<'py, ::pyo3::PyAny>,
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                self.spec().digest_chunks(chunks)
            }

            /// Return an incremental hasher.
            #[allow(clippy::new_ret_no_self)]
            fn new(slf: &::pyo3::Bound<'_, Self>) -> ::pyo3::PyResult<$crate::hash::template::Hasher> {
                $crate::hash::template::Hasher::new(slf.as_any(), slf.get().spec())
            }

            /// Selector variant name.
            #[getter]
            fn name(slf: &::pyo3::Bound<'_, Self>) -> ::pyo3::PyResult<String> {
                $crate::hash::template::selector_name(slf.as_any())
            }

            /// Digest length in bytes.
            #[getter]
            fn digest_size(&self) -> usize {
                self.spec().digest_size
            }

            /// Internal block length in bytes.
            #[getter]
            fn block_size(&self) -> usize {
                self.spec().block_size
            }

            /// Hash one bytes value and report whether a collision was detected.
            #[pyo3(signature = (data, /))]
            fn try_digest(&self, py: ::pyo3::Python<'_>, data: $crate::data::Data<'_>) -> $crate::hash::template::CollisionResult {
                match self {
                    $(Self::$variant => {
                        $crate::hash::template::CollisionResult::from_output(py.detach(|| <$backend as $crate::hash::template::CollisionAware>::try_oneshot(&data)))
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
                use ::pyo3::types::PyAnyMethods;

                match self {
                    $(Self::$variant => {
                        let mut hasher = <$backend as Digest>::new();
                        for chunk in chunks.try_iter()? {
                            let chunk = chunk?;
                            let data: $crate::data::Data<'_> = chunk.extract()?;
                            chunks.py().detach(|| hasher.update(&*data));
                        }
                        Ok($crate::hash::template::CollisionResult::from_output(<$backend as $crate::hash::template::CollisionAware>::try_finish(hasher)))
                    }),+
                }
            }
        }

        impl $name {
            fn spec(&self) -> $crate::hash::template::HashSpec {
                match self {
                    $(Self::$variant => $crate::hash::template::HashSpec::with_oid::<$backend>()),+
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
