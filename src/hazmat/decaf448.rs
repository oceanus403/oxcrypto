use ed448_goldilocks::{CompressedDecaf, DecafPoint, DecafScalar, DecafScalarBytes};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

/// The decaf448 prime-order group from RFC 9496.
#[pyclass(
    name = "DECAF448",
    module = "oxcrypto.hazmat.group.decaf448",
    frozen,
    eq,
    hash
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Decaf448 {
    #[pyo3(name = "DECAF448")]
    Decaf448,
}

fn element(data: &[u8]) -> PyResult<DecafPoint> {
    CompressedDecaf::try_from(data)
        .ok()
        .and_then(|compressed| compressed.decompress().into())
        .ok_or_else(|| PyValueError::new_err("invalid decaf448 element encoding"))
}

fn scalar(data: &[u8]) -> PyResult<Zeroizing<DecafScalar>> {
    let bytes = Zeroizing::new(
        DecafScalarBytes::try_from(data)
            .map_err(|_| PyValueError::new_err("decaf448 scalars are 56 bytes"))?,
    );
    Option::from(DecafScalar::from_canonical_bytes(&bytes))
        .map(Zeroizing::new)
        .ok_or_else(|| PyValueError::new_err("decaf448 scalar is not reduced"))
}

fn encode(py: Python<'_>, point: DecafPoint) -> Bound<'_, PyBytes> {
    PyBytes::new(py, point.compress().as_bytes())
}

#[pymethods]
impl Decaf448 {
    /// Return the encoding of `a + b`.
    #[pyo3(signature = (a, b, /))]
    fn add<'py>(&self, py: Python<'py>, a: &[u8], b: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        Ok(encode(py, element(a)? + element(b)?))
    }

    /// Return the encoding of `a - b`.
    #[pyo3(signature = (a, b, /))]
    fn subtract<'py>(&self, py: Python<'py>, a: &[u8], b: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        Ok(encode(py, element(a)? - element(b)?))
    }

    /// Return the encoding of `-a`.
    #[pyo3(signature = (a, /))]
    fn negate<'py>(&self, py: Python<'py>, a: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        Ok(encode(py, -element(a)?))
    }

    /// Return the encoding of `scalar * element` for a canonical 56-byte scalar.
    #[pyo3(signature = (element, scalar, /))]
    // Borrow the scalar so no copy leaves its `Zeroizing` wrapper.
    #[allow(clippy::op_ref)]
    fn multiply<'py>(
        &self,
        py: Python<'py>,
        element: &[u8],
        scalar: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let point = self::element(element)?;
        Ok(encode(py, &point * &*self::scalar(scalar)?))
    }

    /// Return the encoding of `scalar * B` for the RFC 9496 generator `B`.
    #[pyo3(signature = (scalar, /))]
    #[allow(clippy::op_ref)]
    fn multiply_base<'py>(&self, py: Python<'py>, scalar: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        Ok(encode(py, &DecafPoint::GENERATOR * &*self::scalar(scalar)?))
    }

    // Mirrors the upstream `from_uniform_bytes` name; `self` is the selector.
    #[allow(clippy::wrong_self_convention)]
    /// Map 112 uniformly random bytes to an element (RFC 9496 section 5.3.4).
    #[pyo3(signature = (data, /))]
    fn from_uniform_bytes<'py>(
        &self,
        py: Python<'py>,
        data: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let bytes = <&[u8; 112]>::try_from(data)
            .map_err(|_| PyValueError::new_err("decaf448 uniform input is 112 bytes"))?;
        Ok(encode(py, DecafPoint::from_uniform_bytes(bytes)))
    }

    /// Reduce a 112-byte little-endian integer modulo the group order (RFC 9496 section 5.4).
    #[pyo3(signature = (data, /))]
    fn reduce_scalar<'py>(&self, py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let bytes = Zeroizing::new(
            <[u8; 112]>::try_from(data)
                .map_err(|_| PyValueError::new_err("decaf448 wide scalars are 112 bytes"))?,
        );
        let scalar = Zeroizing::new(DecafScalar::from_bytes_mod_order_wide(&(*bytes).into()));
        Ok(PyBytes::new(py, &Zeroizing::new(scalar.to_bytes())[..]))
    }
}
