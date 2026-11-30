use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes, PyString};
use tuple_hash::{
    TupleHash as Fixed, TupleHash128, TupleHash256, TupleHashXof, TupleHashXof128, TupleHashXof256,
    Xof,
};

/// NIST SP 800-185 TupleHash and TupleHashXOF.
#[pyclass(
    name = "TUPLE_HASH",
    module = "oxcrypto.xof.tuple_hash",
    frozen,
    eq,
    hash,
    rename_all = "SCREAMING_SNAKE_CASE"
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum TupleHashFunction {
    TupleHash128,
    TupleHash256,
    TupleHashXof128,
    TupleHashXof256,
}

#[pymethods]
impl TupleHashFunction {
    /// Hash an iterable of bytes values as one tuple and return length bytes of output.
    #[pyo3(signature = (items, length, /, *, customization = b"" as &[u8]))]
    fn digest<'py>(
        &self,
        items: &Bound<'py, PyAny>,
        #[pyo3(from_py_with = crate::int::length)] length: isize,
        customization: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let length = usize::try_from(length)
            .map_err(|_| PyValueError::new_err("length must be non-negative"))?;
        if items.is_instance_of::<PyBytes>()
            || items.is_instance_of::<PyByteArray>()
            || items.is_instance_of::<PyString>()
        {
            return Err(PyTypeError::new_err("items must be an iterable of bytes"));
        }
        match self {
            Self::TupleHash128 => fixed(TupleHash128::new(customization), items, length),
            Self::TupleHash256 => fixed(TupleHash256::new(customization), items, length),
            Self::TupleHashXof128 => xof(TupleHashXof128::new(customization), items, length),
            Self::TupleHashXof256 => xof(TupleHashXof256::new(customization), items, length),
        }
    }
}

fn fixed<'py, X: Xof>(
    mut hasher: Fixed<X>,
    items: &Bound<'py, PyAny>,
    length: usize,
) -> PyResult<Bound<'py, PyBytes>> {
    for item in items.try_iter()? {
        hasher.update(&item?.extract::<crate::data::Data<'_>>()?);
    }
    PyBytes::new_with(items.py(), length, |output| {
        hasher.finalize_into(output);
        Ok(())
    })
}

fn xof<'py, X: Xof>(
    mut hasher: TupleHashXof<X>,
    items: &Bound<'py, PyAny>,
    length: usize,
) -> PyResult<Bound<'py, PyBytes>> {
    for item in items.try_iter()? {
        hasher.update(&item?.extract::<crate::data::Data<'_>>()?);
    }
    PyBytes::new_with(items.py(), length, |output| {
        hasher.finalize_xof_into(output);
        Ok(())
    })
}
