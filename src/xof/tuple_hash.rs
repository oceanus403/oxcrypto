use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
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
    rename_all = "SCREAMING_SNAKE_CASE"
)]
#[derive(PartialEq)]
pub(super) enum TupleHashFunction {
    TupleHash128,
    TupleHash256,
    TupleHashXof128,
    TupleHashXof256,
}

#[pymethods]
impl TupleHashFunction {
    /// Hash an iterable of bytes values as one tuple and return length bytes of output.
    #[pyo3(signature = (items, /, length, *, customization = b"" as &[u8]))]
    fn digest<'py>(
        &self,
        items: &Bound<'py, PyAny>,
        length: isize,
        customization: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let py = items.py();
        let length = usize::try_from(length)
            .map_err(|_| PyValueError::new_err("length must be non-negative"))?;
        let items = items
            .try_iter()?
            .map(|item| Ok(item?.cast_into::<PyBytes>()?))
            .collect::<PyResult<Vec<_>>>()?;
        let items: Vec<&[u8]> = items.iter().map(|item| item.as_bytes()).collect();
        PyBytes::new_with(py, length, |output| {
            match self {
                Self::TupleHash128 => fixed(TupleHash128::new(customization), &items, output),
                Self::TupleHash256 => fixed(TupleHash256::new(customization), &items, output),
                Self::TupleHashXof128 => xof(TupleHashXof128::new(customization), &items, output),
                Self::TupleHashXof256 => xof(TupleHashXof256::new(customization), &items, output),
            }
            Ok(())
        })
    }
}

fn fixed<X: Xof>(mut hasher: Fixed<X>, items: &[&[u8]], output: &mut [u8]) {
    for item in items {
        hasher.update(item);
    }
    hasher.finalize_into(output);
}

fn xof<X: Xof>(mut hasher: TupleHashXof<X>, items: &[&[u8]], output: &mut [u8]) {
    for item in items {
        hasher.update(item);
    }
    hasher.finalize_xof_into(output);
}
