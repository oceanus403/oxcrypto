use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroizing;

/// The ristretto255 prime-order group from RFC 9496.
#[pyclass(
    name = "RISTRETTO255",
    module = "oxcrypto.hazmat.group.ristretto255",
    frozen,
    eq,
    hash
)]
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Ristretto255 {
    #[pyo3(name = "RISTRETTO255")]
    Ristretto255,
}

fn element(data: &[u8]) -> PyResult<RistrettoPoint> {
    CompressedRistretto::from_slice(data)
        .ok()
        .and_then(|compressed| compressed.decompress())
        .ok_or_else(|| PyValueError::new_err("invalid ristretto255 element encoding"))
}

fn scalar(data: &[u8]) -> PyResult<Zeroizing<Scalar>> {
    let bytes = Zeroizing::new(
        <[u8; 32]>::try_from(data)
            .map_err(|_| PyValueError::new_err("ristretto255 scalars are 32 bytes"))?,
    );
    Option::from(Scalar::from_canonical_bytes(*bytes))
        .map(Zeroizing::new)
        .ok_or_else(|| PyValueError::new_err("ristretto255 scalar is not reduced"))
}

fn encode(py: Python<'_>, point: RistrettoPoint) -> Bound<'_, PyBytes> {
    PyBytes::new(py, point.compress().as_bytes())
}

#[pymethods]
impl Ristretto255 {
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

    /// Return the encoding of `scalar * element` for a canonical 32-byte scalar.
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
        Ok(encode(py, point * &*self::scalar(scalar)?))
    }

    /// Return the encoding of `scalar * B` for the RFC 9496 generator `B`.
    #[pyo3(signature = (scalar, /))]
    #[allow(clippy::op_ref)]
    fn multiply_base<'py>(&self, py: Python<'py>, scalar: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        Ok(encode(
            py,
            RistrettoPoint::mul_base(&*self::scalar(scalar)?),
        ))
    }

    // Mirrors the upstream `from_uniform_bytes` name; `self` is the selector.
    #[allow(clippy::wrong_self_convention)]
    /// Map 64 uniformly random bytes to an element (RFC 9496 section 4.3.4).
    #[pyo3(signature = (data, /))]
    fn from_uniform_bytes<'py>(
        &self,
        py: Python<'py>,
        data: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let bytes = <&[u8; 64]>::try_from(data)
            .map_err(|_| PyValueError::new_err("ristretto255 uniform input is 64 bytes"))?;
        Ok(encode(py, RistrettoPoint::from_uniform_bytes(bytes)))
    }

    /// Reduce a 64-byte little-endian integer modulo the group order (RFC 9496 section 4.4).
    #[pyo3(signature = (data, /))]
    fn reduce_scalar<'py>(&self, py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let bytes = <&[u8; 64]>::try_from(data)
            .map_err(|_| PyValueError::new_err("ristretto255 wide scalars are 64 bytes"))?;
        let scalar = Zeroizing::new(Scalar::from_bytes_mod_order_wide(bytes));
        Ok(PyBytes::new(py, scalar.as_bytes()))
    }
}
