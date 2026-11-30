use std::borrow::Cow;
use std::ops::Deref;

use pyo3::buffer::PyBuffer;
use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroize;

/// Bulk input: borrowed from `bytes`, copied from any other contiguous byte buffer.
///
/// Other buffers are mutable or may be released while the GIL is detached, so they are copied
/// first; the copy is wiped on drop.
pub(crate) struct Data<'a>(Cow<'a, [u8]>);

impl<'a> Data<'a> {
    pub(crate) const EMPTY: Self = Self(Cow::Borrowed(&[]));

    pub(crate) fn list(items: &'a [Bound<'_, PyAny>]) -> PyResult<Vec<Self>> {
        items.iter().map(|item| item.extract()).collect()
    }
}

impl<'a> From<&'a [u8]> for Data<'a> {
    fn from(data: &'a [u8]) -> Self {
        Self(Cow::Borrowed(data))
    }
}

impl Deref for Data<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Data<'_> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Data<'_> {
    fn drop(&mut self) {
        if let Cow::Owned(data) = &mut self.0 {
            data.zeroize();
        }
    }
}

impl<'a, 'py> FromPyObject<'a, 'py> for Data<'a> {
    type Error = PyErr;

    fn extract(object: Borrowed<'a, 'py, PyAny>) -> PyResult<Self> {
        if object.is_instance_of::<PyBytes>() {
            return Ok(Self(Cow::Borrowed(object.extract()?)));
        }
        let py = object.py();
        match PyBuffer::<u8>::get(&object) {
            Ok(buffer) if buffer.is_c_contiguous() => Ok(Self(Cow::Owned(buffer.to_vec(py)?))),
            _ => Err(PyTypeError::new_err(format!(
                "a contiguous bytes-like object is required, not '{}'",
                object.get_type().name()?
            ))),
        }
    }
}
