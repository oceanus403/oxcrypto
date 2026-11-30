use std::sync::{Mutex, MutexGuard, PoisonError};

use digest::{ExtendableOutput, Update, XofReader};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

/// Object-safe view of an upstream XOF state used by every selector.
pub(super) trait Xof: Send + Sync {
    fn absorb(&mut self, data: &[u8]);
    fn fork(&self) -> Box<dyn Xof>;
    fn reader(&self) -> Box<dyn XofReader + Send>;
}

impl<D> Xof for D
where
    D: Update + ExtendableOutput + Clone + Send + Sync + 'static,
    D::Reader: Send + 'static,
{
    fn absorb(&mut self, data: &[u8]) {
        self.update(data);
    }

    fn fork(&self) -> Box<dyn Xof> {
        Box::new(self.clone())
    }

    fn reader(&self) -> Box<dyn XofReader + Send> {
        Box::new(self.clone().finalize_xof())
    }
}

fn output_length(length: isize) -> PyResult<usize> {
    usize::try_from(length).map_err(|_| PyValueError::new_err("length must be non-negative"))
}

fn lock<T: ?Sized>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn read_into<'py>(
    py: Python<'py>,
    reader: &mut (dyn XofReader + Send),
    length: isize,
) -> PyResult<Bound<'py, PyBytes>> {
    let length = output_length(length)?;
    PyBytes::new_with(py, length, |output| {
        py.detach(|| reader.read(output));
        Ok(())
    })
}

pub(super) fn digest_xof<'py>(
    py: Python<'py>,
    mut hasher: Box<dyn Xof>,
    data: &[u8],
    length: isize,
) -> PyResult<Bound<'py, PyBytes>> {
    output_length(length)?;
    let mut reader = py.detach(|| {
        hasher.absorb(data);
        hasher.reader()
    });
    read_into(py, reader.as_mut(), length)
}

pub(super) fn digest_chunks<'py>(
    mut hasher: Box<dyn Xof>,
    chunks: &Bound<'py, PyAny>,
    length: isize,
) -> PyResult<Bound<'py, PyBytes>> {
    let py = chunks.py();
    output_length(length)?;
    for chunk in chunks.try_iter()? {
        let chunk = chunk?;
        let data: crate::data::Data<'_> = chunk.extract()?;
        py.detach(|| hasher.absorb(&data));
    }
    read_into(py, hasher.reader().as_mut(), length)
}

/// Incremental XOF state returned by `<SELECTOR>.new(...)`.
#[pyclass(name = "XOFHasher", module = "oxcrypto.xof", frozen)]
pub(super) struct Hasher {
    initial: Box<dyn Xof>,
    state: Mutex<Box<dyn Xof>>,
}

impl Hasher {
    pub(super) fn new(initial: Box<dyn Xof>) -> Self {
        let state = Mutex::new(initial.fork());
        Self { initial, state }
    }
}

#[pymethods]
impl Hasher {
    /// Absorb more input.
    #[pyo3(signature = (data, /))]
    fn update(&self, py: Python<'_>, data: crate::data::Data<'_>) {
        py.detach(|| lock(&self.state).absorb(&data));
    }

    /// Return an independent hasher with the same absorbed input.
    fn copy(&self) -> Self {
        Self {
            initial: self.initial.fork(),
            state: Mutex::new(lock(&self.state).fork()),
        }
    }

    /// Discard absorbed input and keep the selector options.
    fn reset(&self) {
        *lock(&self.state) = self.initial.fork();
    }

    /// Return a fresh reader over the current output; the hasher keeps its state.
    fn reader(&self) -> Reader {
        Reader {
            reader: Mutex::new(lock(&self.state).reader()),
        }
    }
}

/// Output stream returned by `XOFHasher.reader()`.
#[pyclass(name = "XOFReader", module = "oxcrypto.xof", frozen)]
pub(super) struct Reader {
    reader: Mutex<Box<dyn XofReader + Send>>,
}

#[pymethods]
impl Reader {
    /// Return the next length bytes of output.
    #[pyo3(signature = (length, /))]
    fn read<'py>(
        &self,
        py: Python<'py>,
        #[pyo3(from_py_with = crate::int::length)] length: isize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let length = output_length(length)?;
        // Lock without the GIL so a waiting reader cannot block the holder.
        PyBytes::new_with(py, length, |output| {
            py.detach(|| lock(&self.reader).read(output));
            Ok(())
        })
    }
}

macro_rules! extendable_output {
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
        pub(super) enum $name {
            $($variant),+
        }

        #[::pyo3::pymethods]
        #[allow(clippy::new_ret_no_self, clippy::wrong_self_convention)]
        impl $name {
            /// Hash one bytes value and return length bytes of output.
            #[pyo3(signature = (data, length, / $(, *, $($arg = $default),+)?))]
            fn digest<'py>(
                &self,
                py: ::pyo3::Python<'py>,
                data: $crate::data::Data<'_>,
                #[pyo3(from_py_with = $crate::int::length)] length: isize,
                $($($(#[$arg_meta])* $arg: $arg_type,)+)?
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                let hasher = self.backend($($($arg),+)?)?;
                $crate::xof::template::digest_xof(py, hasher, &data, length)
            }

            /// Hash an iterable of bytes chunks in order and return length bytes of output.
            #[pyo3(signature = (chunks, length, / $(, *, $($arg = $default),+)?))]
            fn digest_chunks<'py>(
                &self,
                chunks: &::pyo3::Bound<'py, ::pyo3::PyAny>,
                #[pyo3(from_py_with = $crate::int::length)] length: isize,
                $($($(#[$arg_meta])* $arg: $arg_type,)+)?
            ) -> ::pyo3::PyResult<::pyo3::Bound<'py, ::pyo3::types::PyBytes>> {
                let hasher = self.backend($($($arg),+)?)?;
                $crate::xof::template::digest_chunks(hasher, chunks, length)
            }

            /// Return an incremental hasher with these options.
            #[pyo3(signature = ($(*, $($arg = $default),+)?))]
            fn new(
                &self,
                $($($(#[$arg_meta])* $arg: $arg_type,)+)?
            ) -> ::pyo3::PyResult<$crate::xof::template::Hasher> {
                Ok($crate::xof::template::Hasher::new(self.backend($($($arg),+)?)?))
            }
        }

        impl $name {
            fn backend(
                &self,
                $($($arg: $arg_type,)+)?
            ) -> ::pyo3::PyResult<Box<dyn $crate::xof::template::Xof>> {
                let backend: Box<dyn $crate::xof::template::Xof> = match self {
                    $(Self::$variant => $backend),+
                };
                Ok(backend)
            }
        }
    };
}

pub(super) use extendable_output;
