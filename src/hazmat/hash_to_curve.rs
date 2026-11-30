use elliptic_curve::sec1::ToSec1Point;
use hash2curve::GroupDigest;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

/// RFC 9380 hash-to-curve suites with an `expand_message_xmd` and simplified SWU map.
#[pyclass(
    name = "HASH_TO_CURVE",
    module = "oxcrypto.hazmat.curve.hash_to_curve",
    frozen,
    eq,
    hash,
    rename_all = "SCREAMING_SNAKE_CASE"
)]
#[derive(PartialEq, Eq, Hash)]
#[allow(clippy::enum_variant_names)] // names follow the RFC 9380 suite IDs
pub(super) enum HashToCurve {
    P256XmdSha256Sswu,
    P384XmdSha384Sswu,
    P521XmdSha512Sswu,
    Secp256k1XmdSha256Sswu,
}

macro_rules! map {
    ($self:expr, $function:ident, $msg:expr, $dst:expr, $compressed:expr) => {{
        let error = |_| PyValueError::new_err("invalid hash-to-curve input");
        match $self {
            HashToCurve::P256XmdSha256Sswu => p256::NistP256::$function(&[$msg], &[$dst])
                .map(|point| {
                    point
                        .to_affine()
                        .to_sec1_point($compressed)
                        .as_bytes()
                        .to_vec()
                })
                .map_err(error),
            HashToCurve::P384XmdSha384Sswu => p384::NistP384::$function(&[$msg], &[$dst])
                .map(|point| {
                    point
                        .to_affine()
                        .to_sec1_point($compressed)
                        .as_bytes()
                        .to_vec()
                })
                .map_err(error),
            HashToCurve::P521XmdSha512Sswu => p521::NistP521::$function(&[$msg], &[$dst])
                .map(|point| {
                    point
                        .to_affine()
                        .to_sec1_point($compressed)
                        .as_bytes()
                        .to_vec()
                })
                .map_err(error),
            HashToCurve::Secp256k1XmdSha256Sswu => k256::Secp256k1::$function(&[$msg], &[$dst])
                .map(|point| {
                    point
                        .to_affine()
                        .to_sec1_point($compressed)
                        .as_bytes()
                        .to_vec()
                })
                .map_err(error),
        }
    }};
}

#[pymethods]
impl HashToCurve {
    /// `hash_to_curve` (random-oracle `_RO_` suite): return the SEC1 point.
    #[pyo3(signature = (msg, /, *, dst, compressed = false))]
    fn hash<'py>(
        &self,
        py: Python<'py>,
        msg: &[u8],
        dst: &[u8],
        compressed: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        check_dst(dst)?;
        let point = py.detach(|| map!(self, hash_from_bytes, msg, dst, compressed))?;
        Ok(PyBytes::new(py, &point))
    }

    /// `encode_to_curve` (nonuniform `_NU_` suite): return the SEC1 point.
    #[pyo3(signature = (msg, /, *, dst, compressed = false))]
    fn encode<'py>(
        &self,
        py: Python<'py>,
        msg: &[u8],
        dst: &[u8],
        compressed: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        check_dst(dst)?;
        let point = py.detach(|| map!(self, encode_from_bytes, msg, dst, compressed))?;
        Ok(PyBytes::new(py, &point))
    }
}

// RFC 9380 section 3.1: tags MUST have nonzero length; longer than 255 bytes is
// handled upstream by section 5.3.3 oversize-DST hashing.
fn check_dst(dst: &[u8]) -> PyResult<()> {
    if dst.is_empty() {
        return Err(PyValueError::new_err("dst must not be empty"));
    }
    Ok(())
}
